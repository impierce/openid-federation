//! JWT utilities for OpenID Federation.

use crate::jwk::JwkSet;
use crate::{EntityId, FederationError, FederationResult, SignError};
use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use jsonwebtoken::{decode, encode, Algorithm, AlgorithmFamily, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;

/// JWT artifact type for OpenID Federation.
///
/// Reference: OpenID Federation 1.0 - Section 3 (various subsections)
/// Each JWT in Federation MUST have a specific `typ` header to prevent JWT confusion attacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtArtifactType {
    /// Entity Statement: `typ: "entity-statement+jwt"`
    /// Reference: Section 3.2, Step 1-3
    EntityStatement,
    /// Trust Mark: `typ: "trust-mark+jwt"`
    /// Reference: Section 7.3, Step 2
    TrustMark,
    /// Resolve Response: `typ: "resolve-response+jwt"`
    /// Reference: Section 8.3.2
    ResolveResponse,
    /// Explicit Registration Response: `typ: "explicit-registration-response+jwt"`
    /// Reference: Section 12.2.3
    ExplicitRegistrationResponse,
    /// Signed JWK Set Response: `typ: "jwk-set+jwt"`
    /// Reference: Section 15.6
    SignedJwkSet,
    /// Trust Mark Delegation: `typ: "trust-mark-delegation+jwt"`
    /// Reference: Section 15.5
    TrustMarkDelegation,
    /// Trust Mark Status Response: `typ: "trust-mark-status-response+jwt"`
    /// Reference: Section 15.7
    TrustMarkStatusResponse,
}

impl JwtArtifactType {
    /// Get the REQUIRED `typ` header value for this artifact type.
    pub fn header_value(&self) -> &str {
        match self {
            JwtArtifactType::EntityStatement => "entity-statement+jwt",
            JwtArtifactType::TrustMark => "trust-mark+jwt",
            JwtArtifactType::ResolveResponse => "resolve-response+jwt",
            JwtArtifactType::ExplicitRegistrationResponse => "explicit-registration-response+jwt",
            JwtArtifactType::SignedJwkSet => "jwk-set+jwt",
            JwtArtifactType::TrustMarkDelegation => "trust-mark-delegation+jwt",
            JwtArtifactType::TrustMarkStatusResponse => "trust-mark-status-response+jwt",
        }
    }

    /// Validate that a JWT header has the correct `typ` for this artifact type.
    ///
    /// Per RFC 7519, the `typ` claim is used to declare a media type of the JWT.
    /// OpenID Federation extends this to prevent JWT confusion attacks by requiring
    /// specific media types for each artifact.
    ///
    /// # Arguments
    /// * `header_typ` - The value from the JWT header's `typ` claim (may be None)
    ///
    /// # Returns
    /// * `Ok(())` if the `typ` matches this artifact type
    /// * `Err(FederationError)` if the `typ` is missing or does not match
    pub fn validate_header_typ(&self, header_typ: Option<&str>) -> FederationResult<()> {
        let expected = self.header_value();
        match header_typ {
            None => Err(FederationError::InvalidJwtHeaderTyp(format!(
                "JWT header missing required 'typ' claim (expected: {})",
                expected
            ))),
            Some(actual) if actual == expected => Ok(()),
            Some(actual) => Err(FederationError::InvalidJwtHeaderTyp(format!(
                "JWT 'typ' mismatch: expected '{}', got '{}'",
                expected, actual
            ))),
        }
    }
}

/// A `typ` an application defines for its own federation artifacts, such as a signed list it
/// serves at an endpoint its `federation_entity` metadata advertises.
///
/// It must be a media type subtype with the `+jwt` structured syntax suffix (RFC 8725 Section
/// 3.11), written without the `application/` prefix (RFC 7515 Section 4.1.9) and without
/// parameters: `[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]*` (RFC 6838 Section 4.2), at most 127 characters,
/// ending in `+jwt` in any case. So `JWT`, `application/jwt`, a value with parameters or spaces,
/// and any spelling of one of the specification's artifacts are refused: an application artifact
/// cannot be produced or accepted as one of them without the checks [`JwtArtifactType`] brings.
///
/// [`OTHER_PROTOCOL_TYPS`] are refused too, since a Federation Entity Key SHOULD NOT be used in
/// other protocols (Section 3.1.1).
fn application_typ(typ: &str) -> FederationResult<&str> {
    const ARTIFACTS: [JwtArtifactType; 7] = [
        JwtArtifactType::EntityStatement,
        JwtArtifactType::TrustMark,
        JwtArtifactType::ResolveResponse,
        JwtArtifactType::ExplicitRegistrationResponse,
        JwtArtifactType::SignedJwkSet,
        JwtArtifactType::TrustMarkDelegation,
        JwtArtifactType::TrustMarkStatusResponse,
    ];
    // Every variant must be in ARTIFACTS: a new one breaks this match until it is added there.
    const _: fn(JwtArtifactType) = |artifact| match artifact {
        JwtArtifactType::EntityStatement
        | JwtArtifactType::TrustMark
        | JwtArtifactType::ResolveResponse
        | JwtArtifactType::ExplicitRegistrationResponse
        | JwtArtifactType::SignedJwkSet
        | JwtArtifactType::TrustMarkDelegation
        | JwtArtifactType::TrustMarkStatusResponse => {}
    };

    let refuse = |reason: &str| {
        Err(FederationError::Configuration(format!(
            "application typ {typ:?} {reason}"
        )))
    };
    let restricted_name = typ.len() <= 127
        && typ.bytes().next().is_some_and(|first| first.is_ascii_alphanumeric())
        && typ
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&byte));
    if !restricted_name {
        return refuse(
            "is not a media type subtype: 1 to 127 of A-Z a-z 0-9 ! # $ & ^ _ . + -, starting with a letter or digit, \
             with no application/ prefix and no parameters",
        );
    }
    let lowercase = typ.to_ascii_lowercase();
    if !lowercase.ends_with("+jwt") || lowercase == "+jwt" {
        return refuse("does not end in +jwt after a name of its own");
    }
    if let Some(artifact) = ARTIFACTS.iter().find(|artifact| artifact.header_value() == lowercase) {
        return Err(FederationError::Configuration(format!(
            "typ {typ:?} is the typ of the specification's {artifact:?} artifact; use JwtArtifactType::{artifact:?}"
        )));
    }
    if let Some((_, protocol)) = OTHER_PROTOCOL_TYPS.iter().find(|(other, _)| *other == lowercase) {
        return Err(FederationError::Configuration(format!(
            "typ {typ:?} is the typ of {protocol}, which a Federation Entity Key SHOULD NOT sign (Section 3.1.1)"
        )));
    }
    Ok(typ)
}

/// `typ` values of other protocols that the specification itself shows next to federation
/// artifacts, with what they are. Other protocols' `typ` values are the application's to avoid.
const OTHER_PROTOCOL_TYPS: [(&str, &str); 1] = [(
    "oauth-authz-req+jwt",
    "a Request Object, which the RP signs with the keys of its openid_relying_party metadata (Section 12.1.1.1)",
)];

/// The `typ` a JWT is signed or verified under: one of the specification's artifacts, or an
/// application's own (checked by [`application_typ`]).
#[derive(Clone, Copy)]
enum ExpectedTyp<'a> {
    Artifact(JwtArtifactType),
    Application(&'a str),
}

impl ExpectedTyp<'_> {
    /// The `typ` header value a JWT of this kind carries.
    fn header_value(&self) -> &str {
        match self {
            Self::Artifact(artifact_type) => artifact_type.header_value(),
            Self::Application(typ) => typ,
        }
    }

    /// Check a header's `typ` against this kind, as [`JwtArtifactType::validate_header_typ`] does.
    fn validate_header_typ(&self, header_typ: Option<&str>) -> FederationResult<()> {
        match self {
            Self::Artifact(artifact_type) => artifact_type.validate_header_typ(header_typ),
            Self::Application(expected) => match header_typ {
                Some(actual) if actual == *expected => Ok(()),
                Some(actual) => Err(FederationError::InvalidJwtHeaderTyp(format!(
                    "JWT 'typ' mismatch: expected '{expected}', got '{actual}'"
                ))),
                None => Err(FederationError::InvalidJwtHeaderTyp(format!(
                    "JWT header missing required 'typ' claim (expected: {expected})"
                ))),
            },
        }
    }

    /// Whether the artifact may omit `exp`: Trust Marks and delegations without `exp` do not
    /// expire (Sections 7.1 and 7.2.1), and a Trust Mark Status Response has none (Section 8.4.2).
    fn exp_optional(&self) -> bool {
        matches!(
            self,
            Self::Artifact(
                JwtArtifactType::TrustMark
                    | JwtArtifactType::TrustMarkDelegation
                    | JwtArtifactType::TrustMarkStatusResponse
            )
        )
    }
}

/// JWT Header with federation-specific extensions.
///
/// Reference: OpenID Federation 1.0 - Section 3.1.3 Entity Statement Format
/// <https://openid.net/specs/openid-federation-1_0.html#name-entity-statement-format>
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FederationJwtHeader {
    // TODO: I think the KID and TYP fields are not optional
    pub alg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jtyp: Option<String>,
}

/// Standard JWT claims for OpenID Federation.
///
/// Reference: OpenID Federation 1.0 - Section 3.1.4 Entity Statement Claims
/// <https://openid.net/specs/openid-federation-1_0.html#name-entity-statement-claims>
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JwtClaims {
    /// Issuer
    pub iss: EntityId,
    /// Subject
    pub sub: EntityId,
    /// Audience
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<serde_json::Value>, // Can be string or array of strings
    /// Expiration timestamp (seconds since Unix epoch, per RFC 7519 §4.1.4)
    #[serde(deserialize_with = "numeric_date::deserialize")]
    pub exp: i64,
    /// Not before timestamp (seconds since Unix epoch, per RFC 7519 §4.1.5)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "numeric_date::deserialize_option"
    )]
    pub nbf: Option<i64>,
    /// Issued at timestamp (seconds since Unix epoch, per RFC 7519 §4.1.6)
    #[serde(deserialize_with = "numeric_date::deserialize")]
    pub iat: i64,
    /// JWT ID
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// Additional claims
    #[serde(flatten)]
    pub additional: HashMap<String, serde_json::Value>,
}

/// Deserialization of a NumericDate, which RFC 7519 §2 defines as any JSON number of seconds:
/// "non-integer values can be represented". Some implementations send `1.7E9`, so a
/// non-integer is accepted and rounded to whole seconds, as `jsonwebtoken` does when validating.
///
/// Read through [`serde_json::Number`], which also understands how numbers are buffered inside
/// `#[serde(flatten)]` when `serde_json`'s `arbitrary_precision` feature is enabled.
///
/// Reference: <https://www.rfc-editor.org/rfc/rfc7519#section-2>
pub(crate) mod numeric_date {
    use serde::{de, Deserialize, Deserializer};

    /// A NumericDate wrapper, so an optional claim can reuse the conversion.
    struct NumericDate(i64);

    impl<'de> Deserialize<'de> for NumericDate {
        /// Read any JSON number, rounding a non-integer to whole seconds.
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let number = serde_json::Number::deserialize(deserializer)?;
            if let Some(seconds) = number.as_i64() {
                return Ok(NumericDate(seconds));
            }
            number
                .as_f64()
                .map(f64::round)
                .filter(|seconds| seconds.is_finite() && *seconds >= i64::MIN as f64 && *seconds < i64::MAX as f64)
                .map(|seconds| NumericDate(seconds as i64))
                .ok_or_else(|| de::Error::custom(format!("NumericDate {number} is out of range")))
        }
    }

    /// Deserialize a required NumericDate claim, for `#[serde(deserialize_with)]`.
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<i64, D::Error> {
        NumericDate::deserialize(deserializer).map(|date| date.0)
    }

    /// Deserialize an optional NumericDate claim, for `#[serde(deserialize_with)]`.
    pub(crate) fn deserialize_option<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<i64>, D::Error> {
        Ok(Option::<NumericDate>::deserialize(deserializer)?.map(|date| date.0))
    }
}

/// The time claims of a JWT, read as NumericDates.
#[derive(Deserialize)]
struct TimeClaims {
    #[serde(default, deserialize_with = "numeric_date::deserialize_option")]
    exp: Option<i64>,
    #[serde(default, deserialize_with = "numeric_date::deserialize_option")]
    nbf: Option<i64>,
    #[serde(default, deserialize_with = "numeric_date::deserialize_option")]
    iat: Option<i64>,
}

impl TimeClaims {
    /// Applies `validation`'s time checks the way `jsonwebtoken` does, including its leeway and
    /// `reject_tokens_expiring_in_less_than`, which refuses a JWT that expires within that many
    /// seconds, and checks that `iat`, when present, is not later than now plus the same leeway:
    /// the current time MUST be after the time a statement was issued (Sections 3.2.1 and 10.2),
    /// and `jsonwebtoken` does not check `iat`.
    fn validate(&self, validation: &Validation) -> FederationResult<()> {
        use jsonwebtoken::errors::{Error, ErrorKind};

        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let leeway = i64::try_from(validation.leeway).unwrap_or(i64::MAX);
        let margin = i64::try_from(validation.reject_tokens_expiring_in_less_than).unwrap_or(i64::MAX);

        for (claim, value) in [("exp", self.exp), ("nbf", self.nbf)] {
            if value.is_none() && validation.required_spec_claims.contains(claim) {
                return Err(Error::from(ErrorKind::MissingRequiredClaim(claim.to_string())).into());
            }
        }
        if validation.validate_exp {
            if let Some(exp) = self.exp {
                if exp.saturating_sub(margin) < now.saturating_sub(leeway) {
                    return Err(Error::from(ErrorKind::ExpiredSignature).into());
                }
            }
        }
        if validation.validate_nbf {
            if let Some(nbf) = self.nbf {
                if nbf > now.saturating_add(leeway) {
                    return Err(Error::from(ErrorKind::ImmatureSignature).into());
                }
            }
        }
        if let Some(iat) = self.iat {
            if iat > now.saturating_add(leeway) {
                return Err(FederationError::InvalidSubordinateStatement(format!(
                    "the JWT was issued in the future: iat {iat} is later than now ({now}) plus {leeway} seconds"
                )));
            }
        }
        Ok(())
    }
}

/// The clock skew, in seconds, that the crate's time checks allow: `exp` may lie this far in the
/// past, and `nbf` and `iat` this far in the future.
pub(crate) const CLOCK_SKEW_LEEWAY: i64 = 60;

/// JWT utilities for federation operations.
pub struct JwtProcessor {
    /// Default validation settings
    validation: Validation,
}

impl JwtProcessor {
    /// Create a new JWT processor with default validation settings.
    pub fn new() -> Self {
        let validation = Validation {
            validate_exp: true,
            validate_nbf: true,
            leeway: CLOCK_SKEW_LEEWAY as u64,
            ..Validation::default()
        };

        Self { validation }
    }

    /// Create a JWT processor with custom validation settings.
    pub fn with_validation(validation: Validation) -> Self {
        Self { validation }
    }

    /// Sign a JWT with the given claims and key.
    ///
    /// This method enforces the correct `typ` header for the given artifact type,
    /// as required by OpenID Federation 1.0 to prevent JWT confusion attacks.
    ///
    /// # Arguments
    /// * `claims` - The JWT claims to encode
    /// * `key` - The signing key
    /// * `algorithm` - The signing algorithm
    /// * `artifact_type` - The federation artifact type (determines required `typ` header)
    /// * `kid` - Optional key ID header parameter
    ///
    /// # Returns
    /// A signed JWT string with correct `typ` header, or error if signing fails
    pub fn sign_jwt<T: Serialize>(
        &self,
        claims: &T,
        key: &EncodingKey,
        algorithm: Algorithm,
        artifact_type: JwtArtifactType,
        kid: Option<String>,
    ) -> FederationResult<String> {
        self.sign(claims, key, algorithm, ExpectedTyp::Artifact(artifact_type), kid)
    }

    /// [`sign_jwt`](Self::sign_jwt) under `typ`, a `typ` the application defines for its own
    /// federation artifacts, such as `example-list+jwt`.
    ///
    /// A Federation Entity Key SHOULD NOT be used in other protocols (Section 3.1.1). Signing an
    /// application's own federation artifacts with it is the application's decision; the explicit
    /// `typ` keeps them apart from the specification's artifacts, and from each other when each
    /// names its own. It does not keep the key out of other protocols: only `oauth-authz-req+jwt`,
    /// the Request Object the specification shows (Section 12.1.1.1), is refused, and other
    /// protocols' `typ` values, such as `dpop+jwt` or `at+jwt`, are the application's to avoid.
    ///
    /// Like [`sign_jwt`](Self::sign_jwt), it takes any key `jsonwebtoken` takes, a symmetric (HMAC)
    /// one included. A Federation Entity Key is asymmetric: [`sign_federation_jwt_with_typ`] signs
    /// with one.
    ///
    /// # Errors
    ///
    /// [`FederationError::Configuration`] when `typ` is not an application `typ`: not a
    /// `+jwt` media type subtype, the `typ` of one of the specification's artifacts, for which [`sign_jwt`](Self::sign_jwt) and its
    /// [`JwtArtifactType`] apply, or `oauth-authz-req+jwt`; and the errors of [`sign_jwt`](Self::sign_jwt).
    ///
    /// Reference: OpenID Federation 1.0 - Section 3.1.1
    /// (<https://openid.net/specs/openid-federation-1_0.html#section-3.1.1>) and RFC 8725
    /// Section 3.11 (<https://www.rfc-editor.org/rfc/rfc8725#section-3.11>)
    pub fn sign_jwt_with_typ<T: Serialize>(
        &self,
        claims: &T,
        key: &EncodingKey,
        algorithm: Algorithm,
        typ: &str,
        kid: Option<String>,
    ) -> FederationResult<String> {
        self.sign(
            claims,
            key,
            algorithm,
            ExpectedTyp::Application(application_typ(typ)?),
            kid,
        )
    }

    /// Sign `claims` with `key` under the `typ` of `typ`; the shared path of the `sign_jwt*` functions.
    fn sign<T: Serialize>(
        &self,
        claims: &T,
        key: &EncodingKey,
        algorithm: Algorithm,
        typ: ExpectedTyp<'_>,
        kid: Option<String>,
    ) -> FederationResult<String> {
        let mut header = Header::new(algorithm);
        header.kid = kid;
        // Set the federation-specific typ header (not the generic "JWT" value)
        header.typ = Some(typ.header_value().to_string());

        encode(&header, claims, key).map_err(FederationError::from)
    }

    /// Verify and decode a JWT using a specific key, enforcing artifact type.
    ///
    /// This method validates that the JWT has the correct `typ` header for the
    /// specified artifact type, preventing JWT confusion attacks.
    ///
    /// # Arguments
    /// * `token` - The JWT string to verify
    /// * `key` - The decoding key
    /// * `algorithm` - The expected signing algorithm
    /// * `artifact_type` - The expected federation artifact type
    ///
    /// `exp` is required unless the processor's validation says otherwise, except for Trust Marks,
    /// Trust Mark delegations and Trust Mark Status Responses, which may omit it; when present, it
    /// is checked.
    ///
    /// # Returns
    /// The decoded claims if verification and typ validation succeed
    pub fn verify_jwt<T: for<'de> Deserialize<'de>>(
        &self,
        token: &str,
        key: &DecodingKey,
        algorithm: Algorithm,
        artifact_type: JwtArtifactType,
    ) -> FederationResult<T> {
        self.verify(token, key, algorithm, ExpectedTyp::Artifact(artifact_type))
    }

    /// [`verify_jwt`](Self::verify_jwt) for a JWT under `typ`, a `typ` the application defines
    /// for its own federation artifacts. `exp` is required unless the processor's validation says
    /// otherwise, and is checked with `nbf` and `iat` as for the specification's artifacts.
    ///
    /// The header's `typ` must be exactly `typ`, as for the specification's artifacts: another
    /// case or an `application/` prefix, which RFC 7515 Section 4.1.9 lets a recipient accept, is
    /// refused.
    ///
    /// Like [`verify_jwt`](Self::verify_jwt), it takes any key `jsonwebtoken` takes, a symmetric
    /// (HMAC) one included. [`verify_jwt_with_jwks_typ`](Self::verify_jwt_with_jwks_typ) refuses a
    /// symmetric key in a `jwks`.
    ///
    /// # Errors
    ///
    /// [`FederationError::Configuration`] when `typ` is not an application `typ`: not a
    /// `+jwt` media type subtype, the `typ` of one of the specification's artifacts, or `oauth-authz-req+jwt`, and the errors of [`verify_jwt`](Self::verify_jwt), among them
    /// [`FederationError::InvalidJwtHeaderTyp`] when the header's `typ` is not exactly `typ`.
    ///
    /// Reference: OpenID Federation 1.0 - Section 3.1.1
    /// (<https://openid.net/specs/openid-federation-1_0.html#section-3.1.1>) and RFC 8725
    /// Section 3.11 (<https://www.rfc-editor.org/rfc/rfc8725#section-3.11>)
    pub fn verify_jwt_with_typ<T: for<'de> Deserialize<'de>>(
        &self,
        token: &str,
        key: &DecodingKey,
        algorithm: Algorithm,
        typ: &str,
    ) -> FederationResult<T> {
        self.verify(token, key, algorithm, ExpectedTyp::Application(application_typ(typ)?))
    }

    /// Check `typ`, the signature and the time claims; the shared path of the `verify_jwt*` functions.
    fn verify<T: for<'de> Deserialize<'de>>(
        &self,
        token: &str,
        key: &DecodingKey,
        algorithm: Algorithm,
        typ: ExpectedTyp<'_>,
    ) -> FederationResult<T> {
        // First validate the typ header before decoding
        let header = jsonwebtoken::decode_header(token)?;
        typ.validate_header_typ(header.typ.as_deref())?;

        let mut validation = self.validation.clone();
        validation.algorithms = vec![algorithm];

        // `jsonwebtoken` cannot read a non-integer NumericDate when `serde_json`'s
        // `arbitrary_precision` feature is enabled anywhere in the build, and then reports `exp` as
        // missing. It only verifies the signature here; `exp` and `nbf` are checked below instead,
        // with the same settings.
        let mut time_validation = validation.clone();
        if typ.exp_optional() {
            time_validation.required_spec_claims.remove("exp");
        }
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.required_spec_claims.remove("exp");
        validation.required_spec_claims.remove("nbf");

        let claims = decode::<T>(token, key, &validation)
            .map(|token_data| token_data.claims)
            .map_err(FederationError::from)?;

        let times: TimeClaims = extract_claims_unverified(token)?;
        times.validate(&time_validation)?;

        Ok(claims)
    }

    /// Verify and decode a JWT with the key of a JWK Set that its `kid` names, enforcing the
    /// artifact type.
    ///
    /// The header's `kid` MUST be a non-empty string that exactly matches the `kid` of a key in
    /// `jwks`, and the signature MUST validate with that key (Section 3.2.1). No other key is
    /// tried, and a `kid` is not matched by its DID URL fragment as
    /// [`JwkSet::find_key`] does.
    ///
    /// # Arguments
    /// * `token` - The JWT string to verify
    /// * `jwks` - The JWK Set containing candidate keys
    /// * `artifact_type` - The expected federation artifact type
    ///
    /// # Errors
    ///
    /// [`FederationError::InvalidSubordinateStatement`] when the header has no `kid`, an empty
    /// one, or one no key in `jwks` has, and the errors of [`verify_jwt`](Self::verify_jwt).
    ///
    /// Reference: OpenID Federation 1.0 - Section 3.2.1 Entity Statement Validation
    /// (<https://openid.net/specs/openid-federation-1_0.html#section-3.2.1>)
    pub fn verify_jwt_with_jwks<T: for<'de> Deserialize<'de>>(
        &self,
        token: &str,
        jwks: &JwkSet,
        artifact_type: JwtArtifactType,
    ) -> FederationResult<T> {
        self.verify_with_jwks(token, jwks, ExpectedTyp::Artifact(artifact_type))
    }

    /// [`verify_jwt_with_jwks`](Self::verify_jwt_with_jwks) for a JWT under `typ`, a `typ` the
    /// application defines for its own federation artifacts, such as a signed list verified
    /// against its issuer's `jwks`. The header's `typ` must be exactly `typ`, as in
    /// [`verify_jwt_with_typ`](Self::verify_jwt_with_typ).
    ///
    /// # Errors
    ///
    /// [`FederationError::Configuration`] when `typ` is not an application `typ`: not a
    /// `+jwt` media type subtype, the `typ` of one of the specification's artifacts, or `oauth-authz-req+jwt`, [`FederationError::InvalidSubordinateStatement`] when the key
    /// the `kid` names is a symmetric (`oct`) key, and the errors of
    /// [`verify_jwt_with_jwks`](Self::verify_jwt_with_jwks). The key errors share the variant of
    /// the specification's statements, though the JWT is the application's.
    ///
    /// Reference: OpenID Federation 1.0 - Section 3.1.1
    /// (<https://openid.net/specs/openid-federation-1_0.html#section-3.1.1>) and RFC 8725
    /// Section 3.11 (<https://www.rfc-editor.org/rfc/rfc8725#section-3.11>)
    pub fn verify_jwt_with_jwks_typ<T: for<'de> Deserialize<'de>>(
        &self,
        token: &str,
        jwks: &JwkSet,
        typ: &str,
    ) -> FederationResult<T> {
        self.verify_with_jwks(token, jwks, ExpectedTyp::Application(application_typ(typ)?))
    }

    /// Pick the key the header's `kid` names in `jwks` and [`verify`](Self::verify) with it; the
    /// shared path of the `verify_jwt_with_jwks*` functions.
    fn verify_with_jwks<T: for<'de> Deserialize<'de>>(
        &self,
        token: &str,
        jwks: &JwkSet,
        typ: ExpectedTyp<'_>,
    ) -> FederationResult<T> {
        // First validate the typ header before attempting key verification
        let header = jsonwebtoken::decode_header(token)?;
        typ.validate_header_typ(header.typ.as_deref())?;

        let kid = match header.kid.as_deref() {
            None => {
                return Err(FederationError::InvalidSubordinateStatement(
                    "the JWT header has no kid".to_string(),
                ))
            }
            Some("") => {
                return Err(FederationError::InvalidSubordinateStatement(
                    "the JWT header has an empty kid".to_string(),
                ))
            }
            Some(kid) => kid,
        };
        let jwk = jwks
            .keys
            .iter()
            .find(|key| key.kid.as_deref() == Some(kid))
            .ok_or_else(|| {
                FederationError::InvalidSubordinateStatement(format!("no key in the jwks has the kid {kid:?}"))
            })?;
        // A symmetric key would let anyone who reads the set sign with it, so it never verifies
        // an application artifact; a JWK Set only carries public keys (`JwkSet::validate`).
        if matches!(typ, ExpectedTyp::Application(_)) && jwk.kty == "oct" {
            return Err(FederationError::InvalidSubordinateStatement(format!(
                "the key {kid:?} is a symmetric key; a jwks may only carry public keys"
            )));
        }
        self.verify(token, &jwk.to_decoding_key()?, header.alg, typ)
    }
}

/// Extract claims from a JWT without verification (for inspection purposes only).
pub fn extract_claims_unverified<T: for<'de> Deserialize<'de>>(token: &str) -> FederationResult<T> {
    // Nothing is validated here, not even the `exp` and `nbf` claims; `T` requires the claims it
    // needs. The header is still parsed, so a token that is not a JWT is rejected.
    jsonwebtoken::dangerous::insecure_decode::<T>(token)
        .map(|token_data| token_data.claims)
        .map_err(FederationError::from)
}

impl Default for JwtProcessor {
    fn default() -> Self {
        Self::new()
    }
}

/// Produces JWS signatures with one Federation Entity Key.
///
/// A signer binds one key, its `kid` and one algorithm. The private key lives behind it, in memory
/// ([`InMemorySigner`]), an HSM or a cloud key management service, which is why signing is
/// `async`. The signature is returned in the JWS form of the algorithm: raw `r || s` for ECDSA,
/// never DER. [`sign_compact_jws`] turns it into a compact JWS.
///
/// The trait has the shape of `identity_kit::jose::Signer`, so an application that keeps its keys
/// in `identity-kit` adapts them in a few lines, without this crate depending on it (ADR 0005):
///
/// ```rust,ignore
/// struct FederationSigner<S> {
///     inner: S,
///     kid: String,
/// }
///
/// #[async_trait::async_trait]
/// impl<S: identity_kit::jose::Signer> openid_federation::Signer for FederationSigner<S> {
///     fn alg(&self) -> jsonwebtoken::Algorithm {
///         match self.inner.alg() {
///             identity_kit::jose::JwsAlgorithm::ES256 => jsonwebtoken::Algorithm::ES256,
///             identity_kit::jose::JwsAlgorithm::EdDSA => jsonwebtoken::Algorithm::EdDSA,
///             // ... one arm per algorithm the application uses
///             other => unimplemented!("{other:?} has no jsonwebtoken counterpart"),
///         }
///     }
///
///     fn kid(&self) -> &str {
///         &self.kid
///     }
///
///     async fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, openid_federation::SignError> {
///         self.inner.sign(signing_input).await.map_err(openid_federation::SignError::new)
///     }
/// }
/// ```
///
/// Reference: OpenID Federation 1.0 - Section 3 Entity Statement
/// (<https://openid.net/specs/openid-federation-1_0.html#section-3>) and Appendix A.1
/// (<https://openid.net/specs/openid-federation-1_0.html#appendix-A.1>)
#[async_trait]
pub trait Signer: Send + Sync {
    /// The algorithm every signature of this signer uses.
    fn alg(&self) -> Algorithm;

    /// The `kid` of the key, as published in the issuer's `jwks`.
    fn kid(&self) -> &str;

    /// Signs `signing_input`, the ASCII bytes of `BASE64URL(header) || '.' || BASE64URL(payload)`.
    async fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignError>;
}

/// Encodes `claims` under `header` as a compact JWS signed by `signer`.
///
/// The header is serialized as given: its `alg` must equal the signer's algorithm, and `typ` and
/// `kid` are whatever the caller set.
///
/// # Errors
///
/// [`FederationError::Configuration`] when `header.alg` differs from [`Signer::alg`], checked
/// before the signer is called; [`FederationError::Signing`] when the signer fails.
///
/// Reference: RFC 7515 Section 7.1 (<https://www.rfc-editor.org/rfc/rfc7515#section-7.1>)
pub async fn sign_compact_jws<T: Serialize + ?Sized>(
    header: &Header,
    claims: &T,
    signer: &dyn Signer,
) -> FederationResult<String> {
    if header.alg != signer.alg() {
        return Err(FederationError::Configuration(format!(
            "JWS header alg {:?} differs from the algorithm {:?} of signer {:?}",
            header.alg,
            signer.alg(),
            signer.kid()
        )));
    }
    sign_payload(header, &serde_json::to_vec(claims)?, signer).await
}

/// Encodes `payload`, already serialized, under `header` and signs it with `signer`.
async fn sign_payload(header: &Header, payload: &[u8], signer: &dyn Signer) -> FederationResult<String> {
    let mut token = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header)?);
    token.push('.');
    token.push_str(&URL_SAFE_NO_PAD.encode(payload));
    let signature = signer.sign(token.as_bytes()).await?;
    token.push('.');
    token.push_str(&URL_SAFE_NO_PAD.encode(signature));
    Ok(token)
}

/// Signs `claims` as a federation artifact of `artifact_type`: a compact JWS whose `typ` is the
/// artifact's media type and whose `kid` names the signer's key, as every federation artifact
/// requires.
///
/// This is the one signing path the artifact types share: Entity Configurations and Subordinate
/// Statements call it from their `sign` methods after their own checks.
///
/// # Errors
///
/// [`FederationError::Configuration`] when the signer has an empty `kid`, and the errors of
/// [`sign_compact_jws`].
///
/// Reference: OpenID Federation 1.0 - Section 3 Entity Statement
/// (<https://openid.net/specs/openid-federation-1_0.html#section-3>)
pub async fn sign_federation_jwt<T: Serialize + ?Sized>(
    claims: &T,
    artifact_type: JwtArtifactType,
    signer: &dyn Signer,
) -> FederationResult<String> {
    sign_with_federation_key(claims, ExpectedTyp::Artifact(artifact_type), signer).await
}

/// [`sign_federation_jwt`] under `typ`, a `typ` the application defines for its own federation
/// artifacts, such as a signed list it serves at an endpoint its `federation_entity` metadata
/// advertises. The artifact gets the same header and checks as the specification's: `kid` names
/// the signer's key, the key is asymmetric, and each claim is named once.
///
/// A Federation Entity Key SHOULD NOT be used in other protocols (Section 3.1.1). Signing an
/// application's own federation artifacts with it is the application's decision; the explicit
/// `typ` keeps them apart from the specification's artifacts, and from each other when each
/// names its own. It does not keep the key out of other protocols: only `oauth-authz-req+jwt`, the
/// Request Object the specification shows (Section 12.1.1.1), is refused, and other protocols'
/// `typ` values, such as `dpop+jwt` or `at+jwt`, are the application's to avoid.
/// [`JwtProcessor::verify_jwt_with_jwks_typ`] verifies them.
///
/// # Errors
///
/// [`FederationError::Configuration`] when `typ` is not an application `typ`: not a `+jwt`
/// media type subtype, the `typ` of one of the specification's artifacts, for which [`sign_federation_jwt`] and its [`JwtArtifactType`]
/// apply, or `oauth-authz-req+jwt`; and the errors of [`sign_federation_jwt`].
///
/// Reference: OpenID Federation 1.0 - Section 3.1.1
/// (<https://openid.net/specs/openid-federation-1_0.html#section-3.1.1>) and RFC 8725 Section 3.11
/// (<https://www.rfc-editor.org/rfc/rfc8725#section-3.11>)
pub async fn sign_federation_jwt_with_typ<T: Serialize + ?Sized>(
    claims: &T,
    typ: &str,
    signer: &dyn Signer,
) -> FederationResult<String> {
    sign_with_federation_key(claims, ExpectedTyp::Application(application_typ(typ)?), signer).await
}

/// Sign `claims` with `signer` under the `typ` of `typ`, with the signer's `alg` and `kid`; the
/// shared path of the `sign_federation_jwt*` functions.
async fn sign_with_federation_key<T: Serialize + ?Sized>(
    claims: &T,
    typ: ExpectedTyp<'_>,
    signer: &dyn Signer,
) -> FederationResult<String> {
    if signer.kid().is_empty() {
        return Err(FederationError::Configuration(
            "a federation artifact must name its signing key, but the signer's kid is empty".to_string(),
        ));
    }
    if signer.alg().family() == AlgorithmFamily::Hmac {
        return Err(FederationError::Configuration(format!(
            "{:?} is symmetric; federation artifacts are signed with a Federation Entity Key, a public/private key pair",
            signer.alg()
        )));
    }
    // The bytes checked for unique claim names are the bytes that get signed.
    let payload = serde_json::to_vec(claims)?;
    unique_top_level_members(&payload)?;
    let mut header = Header::new(signer.alg());
    header.typ = Some(typ.header_value().to_string());
    header.kid = Some(signer.kid().to_string());
    sign_payload(&header, &payload, signer).await
}

/// Checks that the JSON object `json` names each member once. A claim in an `additional` map
/// that repeats a typed claim, such as `iss`, would otherwise be serialized twice, and RFC 7519
/// Section 4 requires unique claim names.
fn unique_top_level_members(json: &[u8]) -> FederationResult<()> {
    struct UniqueMembers;

    impl<'de> serde::de::Visitor<'de> for UniqueMembers {
        type Value = ();

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("a JSON object")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            let mut seen = std::collections::HashSet::new();
            while let Some(name) = map.next_key::<String>()? {
                map.next_value::<serde::de::IgnoredAny>()?;
                if !seen.insert(name.clone()) {
                    return Err(serde::de::Error::custom(format!(
                        "claim {name:?} appears more than once"
                    )));
                }
            }
            Ok(())
        }
    }

    use serde::Deserializer as _;
    serde_json::Deserializer::from_slice(json)
        .deserialize_map(UniqueMembers)
        .map_err(|err| FederationError::Configuration(format!("cannot sign the claims: {err}")))
}

/// A [`Signer`] over a private key held in memory, signing through `jsonwebtoken`.
///
/// The key is DER-encoded, in the form `jsonwebtoken` takes it: PKCS#1 for RSA (`RS256`, `RS384`,
/// `RS512`, `PS256`, `PS384`, `PS512`), PKCS#8 for EC P-256 and P-384 (`ES256`, `ES384`) and for
/// Ed25519 (`EdDSA`). Signing runs on the crypto backend the application chose for
/// `jsonwebtoken`. Symmetric algorithms are refused: a Federation Entity Key is a public/private
/// key pair.
///
/// Reference: OpenID Federation 1.0 - Appendix A.1
/// (<https://openid.net/specs/openid-federation-1_0.html#appendix-A.1>)
pub struct InMemorySigner {
    alg: Algorithm,
    kid: String,
    key: EncodingKey,
}

impl InMemorySigner {
    /// A signer for the DER-encoded private key `der`, which signs with `alg` under `kid`.
    ///
    /// The key is used once here, so a malformed key, or one that does not fit `alg`, fails now
    /// rather than on the first statement.
    ///
    /// # Errors
    ///
    /// [`FederationError::Configuration`] for an empty `kid` or a symmetric algorithm, and
    /// [`FederationError::Signing`] when the key cannot sign with `alg`.
    pub fn from_der(alg: Algorithm, kid: impl Into<String>, der: &[u8]) -> FederationResult<Self> {
        let kid = kid.into();
        if kid.is_empty() {
            return Err(FederationError::Configuration(
                "a signer needs a non-empty kid".to_string(),
            ));
        }
        let key = match alg.family() {
            AlgorithmFamily::Rsa => EncodingKey::from_rsa_der(der),
            AlgorithmFamily::Ec => EncodingKey::from_ec_der(der),
            AlgorithmFamily::Ed => EncodingKey::from_ed_der(der),
            AlgorithmFamily::Hmac => {
                return Err(FederationError::Configuration(format!(
                    "{alg:?} is symmetric; a Federation Entity Key is a public/private key pair"
                )))
            }
        };
        let signer = Self { alg, kid, key };
        signer.sign_now(b"")?;
        Ok(signer)
    }

    fn sign_now(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignError> {
        let signature = jsonwebtoken::crypto::sign(signing_input, &self.key, self.alg).map_err(SignError::new)?;
        URL_SAFE_NO_PAD.decode(signature).map_err(SignError::new)
    }
}

#[async_trait]
impl Signer for InMemorySigner {
    fn alg(&self) -> Algorithm {
        self.alg
    }

    fn kid(&self) -> &str {
        &self.kid
    }

    async fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignError> {
        self.sign_now(signing_input)
    }
}

/// Shows the algorithm and `kid`, never the key.
impl fmt::Debug for InMemorySigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemorySigner")
            .field("alg", &self.alg)
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{Algorithm, EncodingKey};
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Serialize, Deserialize)]
    struct TestClaims {
        iss: String,
        sub: String,
        iat: i64,
        exp: i64,
    }

    fn create_test_claims() -> TestClaims {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        TestClaims {
            iss: "https://example.com".to_string(),
            sub: "https://example.com".to_string(),
            iat: now,
            exp: now + 3600,
        }
    }

    fn create_test_key() -> (EncodingKey, String) {
        let secret = "your-256-bit-secret-key-here-minimum-32-bytes!!!!";
        let key = EncodingKey::from_secret(secret.as_bytes()).unwrap();
        (key, secret.to_string())
    }

    #[test]
    fn test_jwt_artifact_type_header_values() {
        assert_eq!(JwtArtifactType::EntityStatement.header_value(), "entity-statement+jwt");
        assert_eq!(JwtArtifactType::TrustMark.header_value(), "trust-mark+jwt");
        assert_eq!(JwtArtifactType::ResolveResponse.header_value(), "resolve-response+jwt");
        assert_eq!(
            JwtArtifactType::ExplicitRegistrationResponse.header_value(),
            "explicit-registration-response+jwt"
        );
        assert_eq!(JwtArtifactType::SignedJwkSet.header_value(), "jwk-set+jwt");
        assert_eq!(
            JwtArtifactType::TrustMarkDelegation.header_value(),
            "trust-mark-delegation+jwt"
        );
        assert_eq!(
            JwtArtifactType::TrustMarkStatusResponse.header_value(),
            "trust-mark-status-response+jwt"
        );
    }

    /// Signs `claims` as an Entity Statement and verifies them again.
    fn verify_entity_statement(claims: serde_json::Value) -> FederationResult<serde_json::Value> {
        let (key, secret) = create_test_key();
        let processor = JwtProcessor::new();
        let token = processor
            .sign_jwt(&claims, &key, Algorithm::HS256, JwtArtifactType::EntityStatement, None)
            .unwrap();
        processor.verify_jwt(
            &token,
            &DecodingKey::from_secret(secret.as_bytes()).unwrap(),
            Algorithm::HS256,
            JwtArtifactType::EntityStatement,
        )
    }

    fn time_error(result: FederationResult<serde_json::Value>) -> jsonwebtoken::errors::ErrorKind {
        match result {
            Err(FederationError::Jwt(err)) => err.into_kind(),
            other => panic!("expected a JWT error, got {other:?}"),
        }
    }

    #[test]
    fn test_verify_jwt_accepts_a_non_integer_exp() {
        let exp = time::OffsetDateTime::now_utc().unix_timestamp() as f64 + 3600.5;

        assert!(verify_entity_statement(serde_json::json!({ "exp": exp })).is_ok());
    }

    #[test]
    fn test_verify_jwt_accepts_an_exp_within_the_leeway() {
        let exp = time::OffsetDateTime::now_utc().unix_timestamp() - 30;

        assert!(verify_entity_statement(serde_json::json!({ "exp": exp })).is_ok());
    }

    #[test]
    fn test_verify_jwt_rejects_an_expired_jwt() {
        let exp = time::OffsetDateTime::now_utc().unix_timestamp() - 120;

        assert_eq!(
            time_error(verify_entity_statement(serde_json::json!({ "exp": exp }))),
            jsonwebtoken::errors::ErrorKind::ExpiredSignature
        );
    }

    #[test]
    fn test_verify_jwt_rejects_a_jwt_that_is_not_yet_valid() {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();

        assert_eq!(
            time_error(verify_entity_statement(
                serde_json::json!({ "exp": now + 3600, "nbf": now + 120 })
            )),
            jsonwebtoken::errors::ErrorKind::ImmatureSignature
        );
    }

    #[test]
    fn test_verify_jwt_requires_exp() {
        assert_eq!(
            time_error(verify_entity_statement(
                serde_json::json!({ "iss": "https://example.com" })
            )),
            jsonwebtoken::errors::ErrorKind::MissingRequiredClaim("exp".to_string())
        );
    }

    #[test]
    fn test_validate_header_typ_valid() {
        let artifact_type = JwtArtifactType::EntityStatement;
        assert!(artifact_type.validate_header_typ(Some("entity-statement+jwt")).is_ok());
    }

    #[test]
    fn test_validate_header_typ_missing() {
        let artifact_type = JwtArtifactType::EntityStatement;
        let result = artifact_type.validate_header_typ(None);
        assert!(result.is_err());
        let err_msg = format!("{}", result.unwrap_err());
        assert!(err_msg.contains("missing required 'typ'"));
    }

    #[test]
    fn test_validate_header_typ_wrong() {
        let artifact_type = JwtArtifactType::EntityStatement;
        let result = artifact_type.validate_header_typ(Some("trust-mark+jwt"));
        assert!(result.is_err());
        let err_msg = format!("{}", result.unwrap_err());
        assert!(err_msg.contains("typ' mismatch"));
        assert!(err_msg.contains("entity-statement+jwt"));
        assert!(err_msg.contains("trust-mark+jwt"));
    }

    #[test]
    fn test_sign_jwt_with_correct_typ() {
        let processor = JwtProcessor::new();
        let claims = create_test_claims();
        let (key, _) = create_test_key();

        let token = processor
            .sign_jwt(&claims, &key, Algorithm::HS256, JwtArtifactType::EntityStatement, None)
            .expect("Should sign JWT");

        // Extract header to verify typ
        let header = jsonwebtoken::decode_header(&token).expect("Should decode header");
        assert_eq!(header.typ, Some("entity-statement+jwt".to_string()));
    }

    #[test]
    fn test_sign_different_artifact_types_have_different_typ() {
        let processor = JwtProcessor::new();
        let claims = create_test_claims();
        let (key, _) = create_test_key();

        let entity_statement_token = processor
            .sign_jwt(&claims, &key, Algorithm::HS256, JwtArtifactType::EntityStatement, None)
            .expect("Should sign JWT");

        let trust_mark_token = processor
            .sign_jwt(&claims, &key, Algorithm::HS256, JwtArtifactType::TrustMark, None)
            .expect("Should sign JWT");

        let entity_stmt_header = jsonwebtoken::decode_header(&entity_statement_token).unwrap();
        let trust_mark_header = jsonwebtoken::decode_header(&trust_mark_token).unwrap();

        assert_ne!(entity_stmt_header.typ, trust_mark_header.typ);
        assert_eq!(entity_stmt_header.typ, Some("entity-statement+jwt".to_string()));
        assert_eq!(trust_mark_header.typ, Some("trust-mark+jwt".to_string()));
    }

    #[test]
    fn test_verify_jwt_wrong_typ_rejected() {
        let processor = JwtProcessor::new();
        let claims = create_test_claims();
        let (key, secret) = create_test_key();

        // Sign as Entity Statement
        let token = processor
            .sign_jwt(&claims, &key, Algorithm::HS256, JwtArtifactType::EntityStatement, None)
            .expect("Should sign JWT");

        // Try to verify as Trust Mark (wrong type)
        let decoding_key = DecodingKey::from_secret(secret.as_bytes()).unwrap();
        let result: Result<TestClaims, _> = processor.verify_jwt(
            &token,
            &decoding_key,
            Algorithm::HS256,
            JwtArtifactType::TrustMark, // Wrong type
        );

        assert!(result.is_err());
        let err_msg = format!("{}", result.unwrap_err());
        assert!(err_msg.contains("typ' mismatch") || err_msg.contains("expected: 'trust-mark+jwt'"));
    }

    #[test]
    fn test_verify_jwt_correct_typ_accepted() {
        let processor = JwtProcessor::new();
        let claims = create_test_claims();
        let (key, secret) = create_test_key();

        // Sign as Entity Statement
        let token = processor
            .sign_jwt(&claims, &key, Algorithm::HS256, JwtArtifactType::EntityStatement, None)
            .expect("Should sign JWT");

        // Verify as Entity Statement (correct type)
        let decoding_key = DecodingKey::from_secret(secret.as_bytes()).unwrap();
        let result: Result<TestClaims, _> = processor.verify_jwt(
            &token,
            &decoding_key,
            Algorithm::HS256,
            JwtArtifactType::EntityStatement, // Correct type
        );

        assert!(result.is_ok());
        let verified_claims = result.unwrap();
        assert_eq!(verified_claims.iss, "https://example.com");
    }

    #[test]
    fn test_verify_all_artifact_types_with_correct_typ() {
        let processor = JwtProcessor::new();
        let claims = create_test_claims();
        let (key, secret) = create_test_key();
        let decoding_key = DecodingKey::from_secret(secret.as_bytes()).unwrap();

        let artifact_types = vec![
            JwtArtifactType::EntityStatement,
            JwtArtifactType::TrustMark,
            JwtArtifactType::ResolveResponse,
            JwtArtifactType::ExplicitRegistrationResponse,
            JwtArtifactType::SignedJwkSet,
            JwtArtifactType::TrustMarkDelegation,
            JwtArtifactType::TrustMarkStatusResponse,
        ];

        for artifact_type in artifact_types {
            let token = processor
                .sign_jwt(&claims, &key, Algorithm::HS256, artifact_type, None)
                .expect("Should sign JWT");

            let result: Result<TestClaims, _> =
                processor.verify_jwt(&token, &decoding_key, Algorithm::HS256, artifact_type);

            assert!(result.is_ok(), "Failed to verify {:?}", artifact_type);
            let verified = result.unwrap();
            assert_eq!(verified.iss, "https://example.com");
        }
    }

    #[test]
    fn test_jwt_confusion_attack_prevention() {
        // Demonstrates prevention of JWT confusion attacks:
        // A JWT signed as EntityStatement cannot be accepted as a TrustMark
        let processor = JwtProcessor::new();
        let claims = create_test_claims();
        let (key, secret) = create_test_key();

        let entity_stmt_token = processor
            .sign_jwt(&claims, &key, Algorithm::HS256, JwtArtifactType::EntityStatement, None)
            .expect("Should sign JWT");

        let decoding_key = DecodingKey::from_secret(secret.as_bytes()).unwrap();

        // Attempt 1: Verify as correct type (should succeed)
        let result1: Result<TestClaims, _> = processor.verify_jwt(
            &entity_stmt_token,
            &decoding_key,
            Algorithm::HS256,
            JwtArtifactType::EntityStatement,
        );
        assert!(result1.is_ok());

        // Attempt 2: Verify as wrong type (should fail)
        let result2: Result<TestClaims, _> = processor.verify_jwt(
            &entity_stmt_token,
            &decoding_key,
            Algorithm::HS256,
            JwtArtifactType::TrustMark,
        );
        assert!(result2.is_err());

        // Attempt 3: Verify as another wrong type (should fail)
        let result3: Result<TestClaims, _> = processor.verify_jwt(
            &entity_stmt_token,
            &decoding_key,
            Algorithm::HS256,
            JwtArtifactType::ResolveResponse,
        );
        assert!(result3.is_err());
    }

    #[test]
    fn test_kid_preserved_in_signed_jwt() {
        let processor = JwtProcessor::new();
        let claims = create_test_claims();
        let (key, _) = create_test_key();

        let token = processor
            .sign_jwt(
                &claims,
                &key,
                Algorithm::HS256,
                JwtArtifactType::EntityStatement,
                Some("my-key-id".to_string()),
            )
            .expect("Should sign JWT");

        let header = jsonwebtoken::decode_header(&token).expect("Should decode header");
        assert_eq!(header.kid, Some("my-key-id".to_string()));
        assert_eq!(header.typ, Some("entity-statement+jwt".to_string()));
    }
}
