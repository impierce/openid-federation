//! Signing and verifying an application's own federation artifacts under a `typ` it defines,
//! with the checks the specification's artifacts get: `typ` before decoding, the `kid` lookup in
//! the issuer's `jwks`, the signature and the time claims (OpenID Federation 1.0, Section 3.1.1;
//! RFC 8725, Section 3.11).

use jsonwebtoken::{Algorithm, EncodingKey};
use openid_federation::{sign_federation_jwt_with_typ, FederationError, InMemorySigner, Jwk, JwkSet, JwtProcessor};
use serde_json::{json, Value};

const EC_P256_DER: &[u8] = include_bytes!("data/signer/ec-p256.pkcs8.der");
const EC_P256_OTHER_DER: &[u8] = include_bytes!("data/signer/ec-p256-other.pkcs8.der");
const EC_P256_JWK: &str = include_str!("data/signer/ec-p256.public.jwk.json");
const ED25519_DER: &[u8] = include_bytes!("data/signer/ed25519.pkcs8.der");
const ED25519_JWK: &str = include_str!("data/signer/ed25519.public.jwk.json");

const LIST_TYP: &str = "example-list+jwt";

fn jwks(jwk: &str, kid: &str) -> JwkSet {
    let mut key: Jwk = serde_json::from_str(jwk).unwrap();
    key.kid = Some(kid.to_string());
    let mut jwks = JwkSet::new();
    jwks.add_key(key);
    jwks
}

fn claims() -> Value {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    json!({
        "iss": "https://ta.example.org",
        "sub": "https://ta.example.org",
        "iat": now,
        "exp": now + 3600,
        "entries": ["https://rp.example.org"]
    })
}

async fn signed(claims: &Value, typ: &str) -> String {
    let signer = InMemorySigner::from_der(Algorithm::ES256, "key", EC_P256_DER).unwrap();
    sign_federation_jwt_with_typ(claims, typ, &signer).await.unwrap()
}

fn verify(jwt: &str) -> Result<Value, FederationError> {
    JwtProcessor::new().verify_jwt_with_jwks_typ(jwt, &jwks(EC_P256_JWK, "key"), LIST_TYP)
}

/// A JWT signed under an application `typ` carries it and the signer's `kid`, and verifies
/// against the signer's `jwks`.
#[tokio::test]
async fn application_artifact_round_trips() {
    let claims = claims();
    let jwt = signed(&claims, LIST_TYP).await;
    let header = jsonwebtoken::decode_header(&jwt).unwrap();
    assert_eq!(header.typ.as_deref(), Some(LIST_TYP));
    assert_eq!(header.kid.as_deref(), Some("key"));
    assert_eq!(verify(&jwt).unwrap(), claims);
}

/// A JWT under another `typ` fails before its signature is checked; so do a missing `kid` in the
/// set, a tampered payload and a signature made with another key.
#[tokio::test]
async fn application_artifact_checks_typ_kid_and_signature() {
    let claims = claims();

    let other_typ = signed(&claims, "other-list+jwt").await;
    let error = verify(&other_typ).unwrap_err();
    assert!(matches!(error, FederationError::InvalidJwtHeaderTyp(_)), "{error:?}");

    let jwt = signed(&claims, LIST_TYP).await;
    let error = JwtProcessor::new()
        .verify_jwt_with_jwks_typ::<Value>(&jwt, &jwks(EC_P256_JWK, "other-key"), LIST_TYP)
        .unwrap_err();
    assert!(error.to_string().contains("no key in the jwks has the kid"), "{error}");

    let mut parts: Vec<String> = jwt.split('.').map(str::to_string).collect();
    let mut tampered = claims.clone();
    tampered["entries"] = json!(["https://attacker.example.org"]);
    parts[1] = base64_url(&serde_json::to_vec(&tampered).unwrap());
    assert!(verify(&parts.join(".")).is_err());

    let other_key = InMemorySigner::from_der(Algorithm::ES256, "key", EC_P256_OTHER_DER).unwrap();
    let forged = sign_federation_jwt_with_typ(&claims, LIST_TYP, &other_key)
        .await
        .unwrap();
    assert!(verify(&forged).is_err());
}

/// The `typ` of one of the specification's artifacts is refused as an application `typ`, with
/// or without the `application/` prefix and in any case, when signing and when verifying.
#[tokio::test]
async fn specification_typ_is_refused() {
    let signer = InMemorySigner::from_der(Algorithm::ES256, "key", EC_P256_DER).unwrap();
    let jwt = signed(&claims(), LIST_TYP).await;
    let key = EncodingKey::from_ed_der(ED25519_DER);
    for typ in [
        "entity-statement+jwt",
        "trust-mark+jwt",
        "resolve-response+jwt",
        "explicit-registration-response+jwt",
        "jwk-set+jwt",
        "trust-mark-delegation+jwt",
        "trust-mark-status-response+jwt",
        "application/entity-statement+jwt",
        "Trust-Mark+JWT",
        "",
    ] {
        let error = sign_federation_jwt_with_typ(&claims(), typ, &signer).await.unwrap_err();
        assert!(matches!(error, FederationError::Configuration(_)), "{typ:?}: {error:?}");
        let error = JwtProcessor::new()
            .sign_jwt_with_typ(&claims(), &key, Algorithm::EdDSA, typ, Some("key".to_string()))
            .unwrap_err();
        assert!(matches!(error, FederationError::Configuration(_)), "{typ:?}: {error:?}");
        let error = JwtProcessor::new()
            .verify_jwt_with_jwks_typ::<Value>(&jwt, &jwks(EC_P256_JWK, "key"), typ)
            .unwrap_err();
        assert!(matches!(error, FederationError::Configuration(_)), "{typ:?}: {error:?}");
    }
}

/// A Federation Entity Key SHOULD NOT be used in other protocols (Section 3.1.1), so the Request
/// Object `typ` the specification shows (Section 12.1.1.1) is refused in any case.
#[tokio::test]
async fn request_object_typ_is_refused() {
    let signer = InMemorySigner::from_der(Algorithm::ES256, "key", EC_P256_DER).unwrap();
    let jwt = signed(&claims(), LIST_TYP).await;
    let key = EncodingKey::from_ed_der(ED25519_DER);
    for typ in ["oauth-authz-req+jwt", "OAuth-Authz-Req+JWT"] {
        let error = sign_federation_jwt_with_typ(&claims(), typ, &signer).await.unwrap_err();
        assert!(error.to_string().contains("Request Object"), "{typ:?}: {error}");
        let error = JwtProcessor::new()
            .sign_jwt_with_typ(&claims(), &key, Algorithm::EdDSA, typ, Some("key".to_string()))
            .unwrap_err();
        assert!(matches!(error, FederationError::Configuration(_)), "{typ:?}: {error:?}");
        let error = JwtProcessor::new()
            .verify_jwt_with_jwks_typ::<Value>(&jwt, &jwks(EC_P256_JWK, "key"), typ)
            .unwrap_err();
        assert!(matches!(error, FederationError::Configuration(_)), "{typ:?}: {error:?}");
    }
}

/// An application `typ` is a `+jwt` media type subtype without prefix or parameters (RFC 8725
/// Section 3.11, RFC 7515 Section 4.1.9, RFC 6838 Section 4.2), so no spelling can pass for one
/// of the specification's artifacts or for a generic JWT.
#[test]
fn application_typ_is_a_jwt_media_type_subtype() {
    let key = EncodingKey::from_ed_der(ED25519_DER);
    let sign = |typ: &str| {
        JwtProcessor::new().sign_jwt_with_typ(&claims(), &key, Algorithm::EdDSA, typ, Some("key".to_string()))
    };
    let too_long = format!("{}+jwt", "a".repeat(124));
    for typ in [
        "JWT",
        "jwt",
        "application/jwt",
        "+jwt",
        "example-list",
        "example-list+json",
        "application/example-list+jwt",
        "application/application/entity-statement+jwt",
        "entity-statement+jwt; charset=utf-8",
        "entity-statement+jwt;",
        " entity-statement+jwt",
        "entity-statement+jwt ",
        "entity-statement+jwt\0",
        "-example-list+jwt",
        "   ",
        too_long.as_str(),
    ] {
        let error = sign(typ).unwrap_err();
        assert!(matches!(error, FederationError::Configuration(_)), "{typ:?}: {error:?}");
    }

    let longest = format!("{}+jwt", "a".repeat(123));
    for typ in ["example-list+jwt", "Example.List_2+JWT", "x+jwt", longest.as_str()] {
        sign(typ).unwrap_or_else(|error| panic!("{typ:?}: {error}"));
    }
}

/// `exp` is required and checked, as is `nbf`, as for the specification's artifacts. A
/// non-integer NumericDate is read as `verify_jwt` reads it.
#[tokio::test]
async fn application_artifact_checks_time_claims() {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();

    let mut expired = claims();
    expired["exp"] = json!(now - 3600);
    let error = verify(&signed(&expired, LIST_TYP).await).unwrap_err();
    assert!(error.to_string().to_lowercase().contains("expired"), "{error}");

    let mut immature = claims();
    immature["nbf"] = json!(now + 3600);
    let error = verify(&signed(&immature, LIST_TYP).await).unwrap_err();
    assert!(error.to_string().to_lowercase().contains("immature"), "{error}");

    let mut without_exp = claims();
    without_exp.as_object_mut().unwrap().remove("exp");
    let error = verify(&signed(&without_exp, LIST_TYP).await).unwrap_err();
    assert!(error.to_string().contains("exp"), "{error}");

    let mut fractional = claims();
    fractional["exp"] = json!(now as f64 + 3600.5);
    verify(&signed(&fractional, LIST_TYP).await).unwrap();
    fractional["exp"] = json!(now as f64 - 3600.5);
    assert!(verify(&signed(&fractional, LIST_TYP).await).is_err());
}

/// A processor whose validation refuses JWTs expiring within a margin refuses one that expires
/// sooner, under an application `typ` as under the specification's, and accepts one that expires
/// later.
#[tokio::test]
async fn expiry_margin_is_honoured() {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let validation = jsonwebtoken::Validation {
        leeway: 0,
        reject_tokens_expiring_in_less_than: 300,
        ..Default::default()
    };
    let processor = JwtProcessor::with_validation(validation);
    let jwks = jwks(EC_P256_JWK, "key");

    let mut soon = claims();
    soon["exp"] = json!(now + 100);
    let error = processor
        .verify_jwt_with_jwks_typ::<Value>(&signed(&soon, LIST_TYP).await, &jwks, LIST_TYP)
        .unwrap_err();
    assert!(error.to_string().to_lowercase().contains("expired"), "{error}");

    let mut later = claims();
    later["exp"] = json!(now + 1000);
    processor
        .verify_jwt_with_jwks_typ::<Value>(&signed(&later, LIST_TYP).await, &jwks, LIST_TYP)
        .unwrap();

    let signer = InMemorySigner::from_der(Algorithm::ES256, "key", EC_P256_DER).unwrap();
    let statement =
        openid_federation::sign_federation_jwt(&soon, openid_federation::JwtArtifactType::EntityStatement, &signer)
            .await
            .unwrap();
    let error = processor
        .verify_jwt_with_jwks::<Value>(&statement, &jwks, openid_federation::JwtArtifactType::EntityStatement)
        .unwrap_err();
    assert!(error.to_string().to_lowercase().contains("expired"), "{error}");
}

/// `JwtProcessor::sign_jwt_with_typ` and `verify_jwt_with_typ` do the same with keys at hand.
#[test]
fn processor_signs_and_verifies_with_keys() {
    let claims = claims();
    let processor = JwtProcessor::new();
    let jwt = processor
        .sign_jwt_with_typ(
            &claims,
            &EncodingKey::from_ed_der(ED25519_DER),
            Algorithm::EdDSA,
            LIST_TYP,
            Some("key".to_string()),
        )
        .unwrap();
    let key = jwks(ED25519_JWK, "key").keys[0].to_decoding_key().unwrap();
    let verified: Value = processor
        .verify_jwt_with_typ(&jwt, &key, Algorithm::EdDSA, LIST_TYP)
        .unwrap();
    assert_eq!(verified, claims);
    let error = processor
        .verify_jwt_with_typ::<Value>(&jwt, &key, Algorithm::EdDSA, "other-list+jwt")
        .unwrap_err();
    assert!(matches!(error, FederationError::InvalidJwtHeaderTyp(_)), "{error:?}");
    // Compared exactly: the same `typ` in another case is another `typ`.
    let error = processor
        .verify_jwt_with_typ::<Value>(&jwt, &key, Algorithm::EdDSA, &LIST_TYP.to_ascii_uppercase())
        .unwrap_err();
    assert!(matches!(error, FederationError::InvalidJwtHeaderTyp(_)), "{error:?}");

    let mut parts: Vec<String> = jwt.split('.').map(str::to_string).collect();
    let mut tampered = claims.clone();
    tampered["entries"] = json!(["https://attacker.example.org"]);
    parts[1] = base64_url(&serde_json::to_vec(&tampered).unwrap());
    assert!(processor
        .verify_jwt_with_typ::<Value>(&parts.join("."), &key, Algorithm::EdDSA, LIST_TYP)
        .is_err());

    for typ in ["entity-statement+jwt", "application/Trust-Mark+JWT", ""] {
        let error = processor
            .verify_jwt_with_typ::<Value>(&jwt, &key, Algorithm::EdDSA, typ)
            .unwrap_err();
        assert!(matches!(error, FederationError::Configuration(_)), "{typ:?}: {error:?}");
    }
}

/// A symmetric key in the `jwks` never verifies, even when the JWT is signed with it: anyone who
/// reads the set could sign with it.
#[test]
fn symmetric_key_in_jwks_is_refused() {
    let secret = b"a secret that the jwks discloses";
    let jwt = JwtProcessor::new()
        .sign_jwt_with_typ(
            &claims(),
            &EncodingKey::from_secret(secret).unwrap(),
            Algorithm::HS256,
            LIST_TYP,
            Some("hmac".to_string()),
        )
        .unwrap();
    let key: Jwk = serde_json::from_value(json!({
        "kty": "oct",
        "kid": "hmac",
        "k": base64_url(secret)
    }))
    .unwrap();
    let mut jwks = JwkSet::new();
    jwks.add_key(key);
    let error = JwtProcessor::new()
        .verify_jwt_with_jwks_typ::<Value>(&jwt, &jwks, LIST_TYP)
        .unwrap_err();
    assert!(error.to_string().contains("symmetric key"), "{error}");
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    URL_SAFE_NO_PAD.encode(bytes)
}
