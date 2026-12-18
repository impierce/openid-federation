//! Trust Chain structures and validation logic.
//!
//! This module provides both Push and Pull methods for trust chain construction:
//! - **Push method**: Validates a pre-compiled trust chain (provided inline)
//! - **Pull method**: Dynamically resolves a trust chain via `FederationClient::discover_trust_chain`

use crate::metadata::entity_type_identifier;
use crate::policy::apply_metadata_policy_to_json;
use crate::utils::require_https;
use crate::{
    extract_claims_unverified, resolve_metadata_policy, EntityConfiguration, EntityId, EntityMetadata,
    FederationEntityMetadata, FederationError, FederationResult, JwtArtifactType, JwtClaims, JwtProcessor,
    StatementMetadata, SubordinateStatement,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::OffsetDateTime;

/// Trust Chain as defined in the OpenID Federation specification: statements whose signatures,
/// links and rules [`try_new`](Self::try_new) checked, and the Resolved Metadata of the subject.
///
/// Only [`try_new`](Self::try_new) makes one, so its [`metadata`](Self::metadata) is always the
/// result of a successful resolution and may be used.
///
/// Reference: OpenID Federation 1.0 - Section 4 Trust Chains
/// <https://openid.net/specs/openid-federation-1_0.html#name-trust-chains>
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TrustChain {
    /// The statements as JWTs: first the subject's Entity Configuration, then the Subordinate
    /// Statements from the subject's Immediate Superior up, last the Trust Anchor's Entity
    /// Configuration.
    pub(crate) chain: Vec<String>,
    /// The subject's Resolved Metadata (Section 6.1.4).
    pub(crate) metadata: EntityMetadata,
    /// The subject's Trust Marks that verified under the chain's Trust Anchor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) trust_marks: Option<Vec<crate::TrustMark>>,
}

impl TrustChain {
    /// The statements as JWTs: first the subject's Entity Configuration, then the Subordinate
    /// Statements from the subject's Immediate Superior up, last the Trust Anchor's Entity
    /// Configuration.
    ///
    /// Reference: OpenID Federation 1.0 - Section 4 Trust Chain
    /// <https://openid.net/specs/openid-federation-1_0.html#section-4>
    pub fn chain(&self) -> &[String] {
        &self.chain
    }

    /// The subject's Resolved Metadata: its Entity Configuration's metadata with its Immediate
    /// Superior's `metadata`, the chain's `allowed_entity_types` constraints and the chain's
    /// merged metadata policy applied (Section 6.1.4).
    ///
    /// Reference: OpenID Federation 1.0 - Section 6.1.4 Resolving the Metadata Policy
    /// <https://openid.net/specs/openid-federation-1_0.html#section-6.1.4>
    pub fn metadata(&self) -> &EntityMetadata {
        &self.metadata
    }

    /// The subject's Trust Marks that verified under the chain's Trust Anchor, filled by
    /// [`FederationClient::verify_chain_trust_marks`](crate::FederationClient::verify_chain_trust_marks).
    /// `None` until then, since discovery does not verify Trust Marks by itself.
    ///
    /// Reference: OpenID Federation 1.0 - Section 7 Trust Marks
    /// <https://openid.net/specs/openid-federation-1_0.html#section-7>
    pub fn trust_marks(&self) -> Option<&[crate::TrustMark]> {
        self.trust_marks.as_deref()
    }
}

impl TrustChain {
    /// Calculate the minimum expiration timestamp across all JWT statements in the chain.
    ///
    /// Reference: OpenID Federation 1.0 - Section 10.4 Calculating Trust Chain Expiration
    /// <https://openid.net/specs/openid-federation-1_0.html#name-calculating-trust-chain-expi>
    ///
    /// # Returns
    /// The UNIX timestamp (seconds) when the trust chain expires (the minimum of all exp claims).
    pub fn expiration_timestamp(&self) -> FederationResult<i64> {
        if self.chain.is_empty() {
            return Err(FederationError::TrustChainValidation(
                "Cannot calculate expiration of empty trust chain".to_string(),
            ));
        }

        let mut min_exp: Option<i64> = None;

        for jwt_string in &self.chain {
            // Extract exp claim without verification (we just need the timestamp)
            let claims: crate::JwtClaims = extract_claims_unverified(jwt_string)?;

            let exp = claims.exp;
            min_exp = Some(match min_exp {
                None => exp,
                Some(current_min) => current_min.min(exp),
            });
        }

        min_exp.ok_or_else(|| {
            FederationError::TrustChainValidation("No valid expiration time found in trust chain".to_string())
        })
    }

    /// Check if the trust chain is expired at a given point in time.
    ///
    /// # Arguments
    /// * `now` - The reference time to check expiration against
    ///
    /// # Returns
    /// `true` if the chain's minimum expiration time has passed, `false` otherwise.
    pub fn is_expired_at(&self, now: OffsetDateTime) -> FederationResult<bool> {
        let min_exp_timestamp = self.expiration_timestamp()?;
        Ok(now.unix_timestamp() >= min_exp_timestamp)
    }

    /// Check if the trust chain is expired at the current time.
    ///
    /// This is a convenience wrapper that uses the current UTC time.
    pub fn is_expired(&self) -> FederationResult<bool> {
        self.is_expired_at(OffsetDateTime::now_utc())
    }
}

/// Validated entity statement (either a configuration or a subordinate statement).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum EntityStatement {
    /// Entity Configuration (self-signed, only at leaf or trust anchor)
    Configuration(EntityConfiguration),
    /// Subordinate Statement (signed by another entity, only between leaf and anchor)
    SubordinateStatement(SubordinateStatement),
}

impl From<EntityConfiguration> for EntityStatement {
    fn from(config: EntityConfiguration) -> Self {
        Self::Configuration(config)
    }
}

impl From<SubordinateStatement> for EntityStatement {
    fn from(statement: SubordinateStatement) -> Self {
        Self::SubordinateStatement(statement)
    }
}

impl TrustChain {
    /// Get the number of statements in the chain.
    /// This struct should only be created via `try_new`, which validates it's at least 2 (leaf + anchor).
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.chain.len()
    }

    /// Validate and construct a validated trust chain from raw JWT statements.
    ///
    /// The chain is authenticated from the Trust Anchor down to the leaf, so that every signature
    /// is verified with keys that were themselves endorsed by the statement above:
    ///
    /// 1. The last statement must be the Trust Anchor's Entity Configuration, self-signed with a key
    ///    from its own `jwks`. Those keys are the root of trust for the rest of the chain. Whether
    ///    this Trust Anchor is one the caller trusts is a separate decision; discovery binds the
    ///    configuration to the entity identifier it was fetched from, and callers of this
    ///    constructor must compare the anchor's entity identifier against their own trust list.
    /// 2. Each Subordinate Statement, walking downwards, must be issued by the entity whose keys
    ///    were just authenticated (`iss` equals the previous `sub`) and must be signed with one of
    ///    those keys. Its `jwks` then becomes the set of authenticated keys for its `sub`.
    /// 3. The first statement must be the leaf's Entity Configuration about the entity endorsed by
    ///    the lowest Subordinate Statement, signed with a key endorsed there, and self-signed with
    ///    a key from its own `jwks`.
    ///
    /// Structural checks (`exp`, `nbf`, `iat`, non-empty `jwks`, JWT `typ` header, a `kid` that
    /// names the signing key, `iss`/`sub` rules) are applied to every statement as well, and every
    /// claim a statement lists in `crit` must be one of `understood_claims`, the extension claims
    /// the caller understands and processes (Section 13.4); pass `&[]` when it understands none.
    ///
    /// Every `iss` and `sub`, and every federation endpoint in a statement's `metadata`, must use
    /// `https`, before any metadata policy applies: a policy cannot make an `http` endpoint
    /// acceptable. No location in the subject's Resolved Metadata may use `http` either, such as
    /// an RP's `redirect_uris` (see [`apply_metadata_policy`](crate::apply_metadata_policy)).
    /// Only a [`FederationClient`](crate::FederationClient) built with
    /// [`allow_insecure_http`](crate::FederationClient::allow_insecure_http) builds chains that
    /// use `http`.
    ///
    /// Reference: OpenID Federation 1.0 - Section 10.2 Validating a Trust Chain
    /// <https://openid.net/specs/openid-federation-1_0.html#name-validating-a-trust-chain>
    pub fn try_new(trust_chain: Vec<String>, understood_claims: &[&str]) -> FederationResult<Self> {
        Self::verify(trust_chain, understood_claims, false)
    }

    /// [`try_new`](Self::try_new), accepting `http` as well where it requires `https` when
    /// `allow_insecure_http` is set.
    pub(crate) fn verify(
        trust_chain: Vec<String>,
        understood_claims: &[&str],
        allow_insecure_http: bool,
    ) -> FederationResult<Self> {
        let chain_len = trust_chain.len();

        if chain_len < 2 {
            return Err(FederationError::TrustChainValidation(
                "Trust chain must contain at least 2 statements".to_string(),
            ));
        }

        // Step 1: the Trust Anchor's Entity Configuration is the root of trust for this chain.
        let anchor_jwt = &trust_chain[chain_len - 1];
        let anchor_unverified: EntityConfiguration = extract_claims_unverified(anchor_jwt)?;
        let anchor =
            EntityConfiguration::from_verified_jwt(anchor_jwt, &anchor_unverified.claims.sub, understood_claims)
                .map_err(|err| {
                    FederationError::TrustChainValidation(format!("Invalid trust anchor entity configuration: {}", err))
                })?;
        require_https_statement(&anchor.claims, anchor.metadata.as_ref(), allow_insecure_http)?;

        // The entity whose keys are currently authenticated, and those keys.
        let mut endorsed_entity = anchor.claims.sub.clone();
        let mut endorsed_keys = anchor.jwks.clone();
        // The Subordinate Statements in Trust Anchor to subject order, for resolving the metadata.
        let mut statements: Vec<SubordinateStatement> = Vec::with_capacity(chain_len - 2);

        // Step 2: walk the Subordinate Statements from the anchor towards the leaf. Each one must be
        // issued by `endorsed_entity` and signed with `endorsed_keys`; it then endorses its subject.
        for jwt_string in trust_chain[1..chain_len - 1].iter().rev() {
            let unverified: SubordinateStatement = extract_claims_unverified(jwt_string)?;

            if unverified.claims.iss != endorsed_entity {
                return Err(FederationError::TrustChainValidation(format!(
                    "Trust chain is not properly linked: expected a subordinate statement issued by {}, got one issued by {}",
                    endorsed_entity, unverified.claims.iss
                )));
            }

            let statement = SubordinateStatement::from_verified_jwt(
                jwt_string,
                &endorsed_entity,
                &unverified.claims.sub,
                &endorsed_keys,
                understood_claims,
            )
            .map_err(|err| FederationError::TrustChainValidation(format!("Invalid subordinate statement: {}", err)))?;
            require_https_statement(&statement.claims, statement.metadata.as_ref(), allow_insecure_http)?;

            endorsed_entity = statement.claims.sub.clone();
            endorsed_keys = statement.jwks.clone();
            statements.push(statement);
        }

        // Step 3: the leaf's Entity Configuration must be about the entity endorsed by the lowest
        // Subordinate Statement and signed with a key that statement endorses.
        let leaf_jwt = &trust_chain[0];
        let leaf_unverified: EntityConfiguration = extract_claims_unverified(leaf_jwt)?;

        if leaf_unverified.claims.sub != endorsed_entity {
            return Err(FederationError::TrustChainValidation(format!(
                "Trust chain subject mismatch: leaf entity configuration is about {}, but the chain endorses {}",
                leaf_unverified.claims.sub, endorsed_entity
            )));
        }

        // Self-signed with its own keys, and identity-consistent.
        let leaf =
            EntityConfiguration::from_verified_jwt(leaf_jwt, &endorsed_entity, understood_claims).map_err(|err| {
                FederationError::TrustChainValidation(format!("Invalid leaf entity configuration: {}", err))
            })?;
        require_https_statement(&leaf.claims, leaf.metadata.as_ref(), allow_insecure_http)?;

        // Signed with a key endorsed by its superior, so key substitution by the leaf is rejected.
        JwtProcessor::new()
            .verify_jwt_with_jwks::<EntityConfiguration>(leaf_jwt, &endorsed_keys, JwtArtifactType::EntityStatement)
            .map_err(|err| {
                FederationError::TrustChainValidation(format!(
                    "Leaf entity configuration of {} is not signed with a key endorsed by its superior: {}",
                    endorsed_entity, err
                ))
            })?;

        // Resolving the subject's metadata is part of validation: a chain whose metadata does not
        // resolve is invalid (Sections 6.1.1 and 10.2).
        let metadata = resolve_subject_metadata(&leaf, &statements, allow_insecure_http).map_err(|err| {
            FederationError::TrustChainValidation(format!(
                "The metadata of {} does not resolve: {}",
                endorsed_entity, err
            ))
        })?;

        Ok(Self {
            chain: trust_chain,
            metadata,
            trust_marks: None,
        })
    }

    /// Get the leaf entity ID and leaf configuration as a tuple.
    pub fn leaf_entity_id_and_configuration(&self) -> FederationResult<(EntityId, EntityConfiguration)> {
        let Some(jwt) = self.chain.first() else {
            return Err(FederationError::TrustChainValidation(
                "Cannot retrieve leaf entity from empty trust chain".to_string(),
            ));
        };

        let config: EntityConfiguration = extract_claims_unverified(jwt)?;
        Ok((config.claims.sub.clone(), config))
    }

    /// Get the trust anchor entity ID and trust anchor configuration as a tuple.
    pub fn trust_anchor_entity_id_and_configuration(&self) -> FederationResult<(EntityId, EntityConfiguration)> {
        let Some(jwt) = self.chain.last() else {
            return Err(FederationError::TrustChainValidation(
                "Cannot retrieve trust anchor from empty trust chain".to_string(),
            ));
        };

        let config: EntityConfiguration = extract_claims_unverified(jwt)?;
        Ok((config.claims.iss.clone(), config))
    }
}

/// Resolves the metadata of a Trust Chain's subject from its Entity Configuration and the
/// chain's Subordinate Statements, in Trust Anchor to subject order (Section 6.1.4):
///
/// 1. The `metadata` of the Immediate Superior's Subordinate Statement overrides the subject's
///    parameters of the same name, only for Entity Types the subject declares (Section 3.1.1).
/// 2. Every `allowed_entity_types` constraint in the chain removes the Entity Types it does not
///    list; `federation_entity` stays (Section 6.2.3).
/// 3. The chain's metadata policies are merged and applied (Sections 6.1.4.1 and 6.1.4.2).
///
/// The metadata may be incomplete until the last step: a Superior's metadata or policy may
/// supply what the subject's Entity Configuration leaves out. The result must be complete.
fn resolve_subject_metadata(
    subject: &EntityConfiguration,
    statements: &[SubordinateStatement],
    allow_insecure_http: bool,
) -> FederationResult<EntityMetadata> {
    let mut metadata: Map<String, Value> = subject
        .metadata
        .as_ref()
        .map(StatementMetadata::to_json)
        .unwrap_or_default();

    if let Some(stated) = statements.last().and_then(|superior| superior.metadata.as_ref()) {
        for (entity_type, parameters) in stated.to_json() {
            if let (Some(Value::Object(declared)), Value::Object(parameters)) =
                (metadata.get_mut(&entity_type), parameters)
            {
                declared.extend(parameters);
            }
        }
    }

    for allowed in statements
        .iter()
        .filter_map(|statement| statement.constraints.as_ref()?.allowed_entity_types.as_ref())
    {
        let allowed: Vec<String> = allowed.iter().map(entity_type_identifier).collect();
        metadata.retain(|entity_type, _| entity_type == "federation_entity" || allowed.contains(entity_type));
    }

    let policy = resolve_metadata_policy(statements)?.unwrap_or_default();
    apply_metadata_policy_to_json(metadata, &policy, allow_insecure_http)
}

/// Refuses a statement whose `iss`, `sub` or a federation endpoint in its `metadata` does not use
/// `https`, or with `allow_insecure_http` not `http` either.
///
/// Reference: OpenID Federation 1.0 - Section 1.2 Terminology (Entity Identifier) and Section
/// 5.1.1 Federation Entity (<https://openid.net/specs/openid-federation-1_0.html#section-5.1.1>)
fn require_https_statement(
    claims: &JwtClaims,
    metadata: Option<&StatementMetadata>,
    allow_insecure_http: bool,
) -> FederationResult<()> {
    let entity_ids = [("iss", claims.iss.as_url()), ("sub", claims.sub.as_url())];
    let endpoints = metadata
        .and_then(StatementMetadata::federation_entity)
        .map(FederationEntityMetadata::endpoints)
        .unwrap_or_default();
    for (name, url) in entity_ids.into_iter().chain(endpoints) {
        require_https(url, allow_insecure_http).map_err(|err| {
            FederationError::TrustChainValidation(format!("{name} of the statement about {}: {err}", claims.sub))
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{extract_claims_unverified, EntityMetadata, FederationClient, JwkSet};

    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use jsonwebtoken::{Algorithm, EncodingKey};
    use time::Duration;
    use url::Url;
    use wiremock::{
        matchers::{method, path, query_param},
        Mock, MockServer, ResponseTemplate,
    };

    const TEST_SECRET: &str = "your-256-bit-secret-key-here-minimum-32-bytes!!!!";

    fn test_encoding_key() -> EncodingKey {
        EncodingKey::from_secret(TEST_SECRET.as_bytes()).unwrap()
    }

    fn test_jwk_set() -> JwkSet {
        let mut jwks = JwkSet::new();
        jwks.add_key(crate::Jwk {
            kty: "oct".to_string(),
            use_: Some("sig".to_string()),
            key_ops: None,
            alg: Some("HS256".to_string()),
            kid: Some("test-key".to_string()),
            x5u: None,
            x5c: None,
            x5t: None,
            x5t_s256: None,
            n: None,
            e: None,
            d: None,
            p: None,
            q: None,
            dp: None,
            dq: None,
            qi: None,
            crv: None,
            x: None,
            y: None,
            k: Some(URL_SAFE_NO_PAD.encode(TEST_SECRET.as_bytes())),
            additional: Default::default(),
        });
        jwks
    }

    fn future_expiration() -> i64 {
        (time::OffsetDateTime::now_utc() + Duration::hours(1)).unix_timestamp()
    }

    fn build_federation_metadata(fetch_endpoint: Url) -> EntityMetadata {
        let mut metadata = EntityMetadata::new();
        metadata.federation_entity = Some(crate::FederationEntityMetadata {
            organization_name: Some("Test Federation".to_string()),
            display_name: None,
            description: None,
            keywords: None,
            contacts: None,
            logo_uri: None,
            policy_uri: None,
            information_uri: None,
            organization_uri: None,
            federation_fetch_endpoint: Some(fetch_endpoint),
            federation_list_endpoint: None,
            federation_resolve_endpoint: None,
            federation_trust_mark_status_endpoint: None,
            federation_historical_keys_endpoint: None,
            ..Default::default()
        });
        metadata
    }

    fn build_entity_configuration(
        entity_id: &EntityId,
        authority_hints: Option<Vec<EntityId>>,
        fetch_endpoint: Option<Url>,
    ) -> EntityConfiguration {
        let mut config = EntityConfiguration::new(
            entity_id.clone(),
            test_jwk_set(),
            future_expiration(),
            time::OffsetDateTime::now_utc().unix_timestamp(),
        );

        if let Some(hints) = authority_hints {
            config.authority_hints = Some(hints);
        }

        if let Some(endpoint) = fetch_endpoint {
            config.metadata = Some(build_federation_metadata(endpoint).try_into().unwrap());
        }

        config
    }

    fn build_subordinate_statement(issuer: &EntityId, subject: &EntityId) -> SubordinateStatement {
        SubordinateStatement::new(
            issuer.clone(),
            subject.clone(),
            future_expiration(),
            time::OffsetDateTime::now_utc().unix_timestamp(),
            test_jwk_set(),
        )
    }

    fn build_fetch_endpoint(entity_id: &EntityId) -> Url {
        let mut endpoint = entity_id.as_url().clone();
        endpoint.set_path("/federation_fetch_endpoint");
        endpoint.set_query(None);
        endpoint
    }

    fn encode_entity_configuration(config: &EntityConfiguration) -> String {
        let processor = JwtProcessor::new();
        processor
            .sign_jwt(
                config,
                &test_encoding_key(),
                Algorithm::HS256,
                JwtArtifactType::EntityStatement,
                Some("test-key".to_string()),
            )
            .expect("entity configuration JWT should sign")
    }

    fn encode_entity_statement(statement: &SubordinateStatement) -> String {
        let processor = JwtProcessor::new();
        processor
            .sign_jwt(
                statement,
                &test_encoding_key(),
                Algorithm::HS256,
                JwtArtifactType::EntityStatement,
                Some("test-key".to_string()),
            )
            .expect("entity statement JWT should sign")
    }

    async fn mock_entity_configuration(server: &MockServer, jwt: String) {
        Mock::given(method("GET"))
            .and(path("/.well-known/openid-federation"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(jwt)
                    .insert_header("content-type", "application/entity-statement+jwt"),
            )
            .mount(server)
            .await;
    }

    async fn mock_subordinate_statement(server: &MockServer, subject: &EntityId, jwt: String) {
        Mock::given(method("GET"))
            .and(path("/federation_fetch_endpoint"))
            .and(query_param("sub", subject.as_str()))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(jwt)
                    .insert_header("content-type", "application/entity-statement+jwt"),
            )
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn resolve_trust_chain_with_two_intermediates() {
        let leaf_server = MockServer::start().await;
        let intermediate_one_server = MockServer::start().await;
        let intermediate_two_server = MockServer::start().await;
        let trust_anchor_server = MockServer::start().await;

        let leaf_url = EntityId::parse(&format!("http://{}", leaf_server.address())).unwrap();
        let intermediate_one_url = EntityId::parse(&format!("http://{}", intermediate_one_server.address())).unwrap();
        let intermediate_two_url = EntityId::parse(&format!("http://{}", intermediate_two_server.address())).unwrap();
        let trust_anchor_url = EntityId::parse(&format!("http://{}", trust_anchor_server.address())).unwrap();

        let intermediate_one_fetch_endpoint = build_fetch_endpoint(&intermediate_one_url);
        let intermediate_two_fetch_endpoint = build_fetch_endpoint(&intermediate_two_url);
        let trust_anchor_fetch_endpoint = build_fetch_endpoint(&trust_anchor_url);

        let leaf_config = build_entity_configuration(&leaf_url, Some(vec![intermediate_one_url.clone()]), None);
        let intermediate_one_config = build_entity_configuration(
            &intermediate_one_url,
            Some(vec![intermediate_two_url.clone()]),
            Some(intermediate_one_fetch_endpoint.clone()),
        );
        let intermediate_two_config = build_entity_configuration(
            &intermediate_two_url,
            Some(vec![trust_anchor_url.clone()]),
            Some(intermediate_two_fetch_endpoint.clone()),
        );
        let trust_anchor_config =
            build_entity_configuration(&trust_anchor_url, None, Some(trust_anchor_fetch_endpoint));

        mock_entity_configuration(&leaf_server, encode_entity_configuration(&leaf_config)).await;
        mock_entity_configuration(
            &intermediate_one_server,
            encode_entity_configuration(&intermediate_one_config),
        )
        .await;
        mock_entity_configuration(
            &intermediate_two_server,
            encode_entity_configuration(&intermediate_two_config),
        )
        .await;
        mock_entity_configuration(&trust_anchor_server, encode_entity_configuration(&trust_anchor_config)).await;

        mock_subordinate_statement(
            &intermediate_one_server,
            &leaf_url,
            encode_entity_statement(&build_subordinate_statement(&intermediate_one_url, &leaf_url)),
        )
        .await;
        mock_subordinate_statement(
            &intermediate_two_server,
            &intermediate_one_url,
            encode_entity_statement(&build_subordinate_statement(
                &intermediate_two_url,
                &intermediate_one_url,
            )),
        )
        .await;
        mock_subordinate_statement(
            &trust_anchor_server,
            &intermediate_two_url,
            encode_entity_statement(&build_subordinate_statement(&trust_anchor_url, &intermediate_two_url)),
        )
        .await;

        let fed_client = FederationClient::new().allow_insecure_http();

        let validated_trustchain = fed_client
            .discover_trust_chain(&leaf_url, Some(&[trust_anchor_url]))
            .await
            .expect("trust chain should resolve");

        // Pedantic checks: only the leaf and trust anchor are configurations.
        assert_eq!(
            validated_trustchain.chain.len(),
            5,
            "Chain must have 5 statements (leaf config + 3 subordinate statements + anchor config)"
        );
        let leaf = extract_claims_unverified::<EntityConfiguration>(&validated_trustchain.chain[0]).unwrap();
        assert_eq!(leaf.claims.sub, leaf.claims.iss);
        for statement in validated_trustchain.chain.iter().take(4).skip(1) {
            let statement = extract_claims_unverified::<SubordinateStatement>(statement).unwrap();
            assert_ne!(statement.claims.sub, statement.claims.iss);
        }
        let anchor = extract_claims_unverified::<EntityConfiguration>(&validated_trustchain.chain[4]).unwrap();
        assert_eq!(anchor.claims.sub, anchor.claims.iss);
        for statement in validated_trustchain.chain.iter() {
            let statement = extract_claims_unverified::<EntityStatement>(statement).unwrap();
            match statement {
                EntityStatement::Configuration(config) => {
                    assert!(!config.jwks.keys.is_empty(), "Configuration must have non-empty JWKS");
                }
                EntityStatement::SubordinateStatement(statement) => {
                    assert!(
                        !statement.jwks.keys.is_empty(),
                        "Subordinate statement must have non-empty JWKS"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn resolve_trust_chain_with_leaf_and_trust_anchor_only() {
        let leaf_server = MockServer::start().await;
        let trust_anchor_server = MockServer::start().await;

        let leaf_url = EntityId::parse(&format!("http://{}", leaf_server.address())).unwrap();
        let trust_anchor_url = EntityId::parse(&format!("http://{}", trust_anchor_server.address())).unwrap();

        let leaf_config = build_entity_configuration(&leaf_url, Some(vec![trust_anchor_url.clone()]), None);
        let trust_anchor_config =
            build_entity_configuration(&trust_anchor_url, None, Some(build_fetch_endpoint(&trust_anchor_url)));

        mock_entity_configuration(&leaf_server, encode_entity_configuration(&leaf_config)).await;
        mock_entity_configuration(&trust_anchor_server, encode_entity_configuration(&trust_anchor_config)).await;
        mock_subordinate_statement(
            &trust_anchor_server,
            &leaf_url,
            encode_entity_statement(&build_subordinate_statement(&trust_anchor_url, &leaf_url)),
        )
        .await;

        let fed_client = FederationClient::new().allow_insecure_http();

        let validated_trustchain = fed_client
            .discover_trust_chain(&leaf_url, Some(&[trust_anchor_url]))
            .await
            .expect("trust chain should resolve");

        // Must be exactly 3 statements: leaf config + subordinate statement + anchor config
        assert_eq!(
            validated_trustchain.chain.len(),
            3,
            "Minimal chain must have 3 statements"
        );
        let leaf = extract_claims_unverified::<EntityConfiguration>(&validated_trustchain.chain[0]).unwrap();
        assert_eq!(leaf.claims.sub, leaf.claims.iss);
        let statement = extract_claims_unverified::<SubordinateStatement>(&validated_trustchain.chain[1]).unwrap();
        assert_ne!(statement.claims.sub, statement.claims.iss);
        let anchor = extract_claims_unverified::<EntityConfiguration>(&validated_trustchain.chain[2]).unwrap();
        assert_eq!(anchor.claims.sub, anchor.claims.iss);
        for statement in validated_trustchain.chain.iter() {
            let statement = extract_claims_unverified::<EntityStatement>(statement).unwrap();
            match statement {
                EntityStatement::Configuration(config) => {
                    assert!(!config.jwks.keys.is_empty(), "Configuration must have non-empty JWKS");
                }
                EntityStatement::SubordinateStatement(statement) => {
                    assert!(
                        !statement.jwks.keys.is_empty(),
                        "Subordinate statement must have non-empty JWKS"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn resolve_trust_chain_fails_when_sub_query_param_is_wrong() {
        let leaf_server = MockServer::start().await;
        let intermediate_server = MockServer::start().await;
        let trust_anchor_server = MockServer::start().await;

        let leaf_url = EntityId::parse(&format!("http://{}", leaf_server.address())).unwrap();
        let intermediate_url = EntityId::parse(&format!("http://{}", intermediate_server.address())).unwrap();
        let trust_anchor_url = EntityId::parse(&format!("http://{}", trust_anchor_server.address())).unwrap();

        let leaf_config = build_entity_configuration(&leaf_url, Some(vec![intermediate_url.clone()]), None);
        let intermediate_config = build_entity_configuration(
            &intermediate_url,
            Some(vec![trust_anchor_url.clone()]),
            Some(build_fetch_endpoint(&intermediate_url)),
        );
        let trust_anchor_config =
            build_entity_configuration(&trust_anchor_url, None, Some(build_fetch_endpoint(&trust_anchor_url)));

        mock_entity_configuration(&leaf_server, encode_entity_configuration(&leaf_config)).await;
        mock_entity_configuration(&intermediate_server, encode_entity_configuration(&intermediate_config)).await;
        mock_entity_configuration(&trust_anchor_server, encode_entity_configuration(&trust_anchor_config)).await;

        // Deliberately register a mismatching `sub` to prove the resolver must send the exact query.
        let wrong_subject = EntityId::parse("https://wrong.example.test").unwrap();
        mock_subordinate_statement(
            &intermediate_server,
            &wrong_subject,
            encode_entity_statement(&build_subordinate_statement(&intermediate_url, &leaf_url)),
        )
        .await;
        mock_subordinate_statement(
            &trust_anchor_server,
            &intermediate_url,
            encode_entity_statement(&build_subordinate_statement(&trust_anchor_url, &intermediate_url)),
        )
        .await;

        let fed_client = FederationClient::new().allow_insecure_http();

        let err = fed_client
            .discover_trust_chain(&leaf_url, Some(&[trust_anchor_url]))
            .await
            .unwrap_err();

        match err {
            FederationError::EntityResolution(message) => {
                assert!(message.contains("No superior for"));
            }
            other => panic!("expected EntityResolution error, got: {:?}", other),
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Regression tests for signature and identity binding. Every entity below uses its own key so
    // that a chain only validates when each statement is signed with keys endorsed from the anchor.
    // ---------------------------------------------------------------------------------------------

    const LEAF_SECRET: &str = "leaf-secret-key-0123456789-0123456789-0123456789";
    const INTERMEDIATE_SECRET: &str = "intermediate-secret-key-0123456789-0123456789";
    const ANCHOR_SECRET: &str = "anchor-secret-key-0123456789-0123456789-01234";
    const ATTACKER_SECRET: &str = "attacker-secret-key-0123456789-0123456789-012";

    fn keyed_jwk_set(secret: &str, kid: &str) -> JwkSet {
        let mut jwks = JwkSet::new();
        jwks.add_key(crate::Jwk {
            kty: "oct".to_string(),
            use_: Some("sig".to_string()),
            key_ops: None,
            alg: Some("HS256".to_string()),
            kid: Some(kid.to_string()),
            x5u: None,
            x5c: None,
            x5t: None,
            x5t_s256: None,
            n: None,
            e: None,
            d: None,
            p: None,
            q: None,
            dp: None,
            dq: None,
            qi: None,
            crv: None,
            x: None,
            y: None,
            k: Some(URL_SAFE_NO_PAD.encode(secret.as_bytes())),
            additional: Default::default(),
        });
        jwks
    }

    fn sign_with<T: serde::Serialize>(claims: &T, secret: &str, kid: &str) -> String {
        JwtProcessor::new()
            .sign_jwt(
                claims,
                &EncodingKey::from_secret(secret.as_bytes()).unwrap(),
                Algorithm::HS256,
                JwtArtifactType::EntityStatement,
                Some(kid.to_string()),
            )
            .expect("JWT should sign")
    }

    fn keyed_configuration(
        entity_id: &EntityId,
        jwks: JwkSet,
        authority_hints: Option<Vec<EntityId>>,
        fetch_endpoint: Option<Url>,
    ) -> EntityConfiguration {
        let mut config = EntityConfiguration::new(
            entity_id.clone(),
            jwks,
            future_expiration(),
            time::OffsetDateTime::now_utc().unix_timestamp(),
        );
        config.authority_hints = authority_hints;
        if let Some(endpoint) = fetch_endpoint {
            config.metadata = Some(build_federation_metadata(endpoint).try_into().unwrap());
        }
        config
    }

    fn keyed_statement(issuer: &EntityId, subject: &EntityId, subject_keys: JwkSet) -> SubordinateStatement {
        SubordinateStatement::new(
            issuer.clone(),
            subject.clone(),
            future_expiration(),
            time::OffsetDateTime::now_utc().unix_timestamp(),
            subject_keys,
        )
    }

    /// A valid leaf -> intermediate -> anchor chain where every entity signs with its own key.
    /// Returns (leaf_jwt, intermediate_about_leaf_jwt, anchor_about_intermediate_jwt, anchor_jwt).
    fn distinct_key_chain() -> (String, String, String, String, EntityId, EntityId, EntityId) {
        let leaf_url = EntityId::parse("https://leaf.example.test").unwrap();
        let intermediate_url = EntityId::parse("https://intermediate.example.test").unwrap();
        let anchor_url = EntityId::parse("https://anchor.example.test").unwrap();

        let leaf_jwt = sign_with(
            &keyed_configuration(
                &leaf_url,
                keyed_jwk_set(LEAF_SECRET, "leaf-key"),
                Some(vec![intermediate_url.clone()]),
                None,
            ),
            LEAF_SECRET,
            "leaf-key",
        );
        let intermediate_about_leaf_jwt = sign_with(
            &keyed_statement(&intermediate_url, &leaf_url, keyed_jwk_set(LEAF_SECRET, "leaf-key")),
            INTERMEDIATE_SECRET,
            "intermediate-key",
        );
        let anchor_about_intermediate_jwt = sign_with(
            &keyed_statement(
                &anchor_url,
                &intermediate_url,
                keyed_jwk_set(INTERMEDIATE_SECRET, "intermediate-key"),
            ),
            ANCHOR_SECRET,
            "anchor-key",
        );
        let anchor_jwt = sign_with(
            &keyed_configuration(&anchor_url, keyed_jwk_set(ANCHOR_SECRET, "anchor-key"), None, None),
            ANCHOR_SECRET,
            "anchor-key",
        );

        (
            leaf_jwt,
            intermediate_about_leaf_jwt,
            anchor_about_intermediate_jwt,
            anchor_jwt,
            leaf_url,
            intermediate_url,
            anchor_url,
        )
    }

    #[test]
    fn try_new_accepts_chain_with_distinct_keys_per_entity() {
        let (leaf, intermediate_about_leaf, anchor_about_intermediate, anchor, leaf_url, _, anchor_url) =
            distinct_key_chain();

        let chain = TrustChain::try_new(
            vec![leaf, intermediate_about_leaf, anchor_about_intermediate, anchor],
            &[],
        )
        .expect("chain with per-entity keys should validate");

        assert_eq!(chain.leaf_entity_id_and_configuration().unwrap().0, leaf_url);
        assert_eq!(chain.trust_anchor_entity_id_and_configuration().unwrap().0, anchor_url);
    }

    #[test]
    fn try_new_accepts_direct_leaf_to_anchor_chain_with_distinct_keys() {
        let leaf_url = EntityId::parse("https://leaf.example.test").unwrap();
        let anchor_url = EntityId::parse("https://anchor.example.test").unwrap();

        let leaf = sign_with(
            &keyed_configuration(
                &leaf_url,
                keyed_jwk_set(LEAF_SECRET, "leaf-key"),
                Some(vec![anchor_url.clone()]),
                None,
            ),
            LEAF_SECRET,
            "leaf-key",
        );
        let anchor_about_leaf = sign_with(
            &keyed_statement(&anchor_url, &leaf_url, keyed_jwk_set(LEAF_SECRET, "leaf-key")),
            ANCHOR_SECRET,
            "anchor-key",
        );
        let anchor = sign_with(
            &keyed_configuration(&anchor_url, keyed_jwk_set(ANCHOR_SECRET, "anchor-key"), None, None),
            ANCHOR_SECRET,
            "anchor-key",
        );

        TrustChain::try_new(vec![leaf, anchor_about_leaf, anchor], &[]).expect("direct chain should validate");
    }

    #[test]
    fn try_new_rejects_subordinate_statement_signed_with_unrelated_key() {
        let (leaf, intermediate_about_leaf, _, anchor, _, intermediate_url, anchor_url) = distinct_key_chain();

        // Claims are well formed and name the real anchor as issuer, but the signature was made
        // with an attacker key. Reusing the anchor's `kid` makes sure the signature itself is checked.
        let forged_anchor_about_intermediate = sign_with(
            &keyed_statement(
                &anchor_url,
                &intermediate_url,
                keyed_jwk_set(INTERMEDIATE_SECRET, "intermediate-key"),
            ),
            ATTACKER_SECRET,
            "anchor-key",
        );

        let err = TrustChain::try_new(
            vec![leaf, intermediate_about_leaf, forged_anchor_about_intermediate, anchor],
            &[],
        )
        .expect_err("subordinate statement with an unrelated signature must be rejected");
        assert!(
            matches!(err, FederationError::TrustChainValidation(_)),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn try_new_rejects_tampered_subordinate_statement_payload() {
        let (leaf, intermediate_about_leaf, anchor_about_intermediate, anchor, _, _, _) = distinct_key_chain();

        // Replace the payload of a correctly signed statement with a modified one, keeping the
        // original signature. The claims still link structurally.
        let mut parts: Vec<&str> = anchor_about_intermediate.split('.').collect();
        assert_eq!(parts.len(), 3);
        let payload_json = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
        let mut payload: serde_json::Value = serde_json::from_slice(&payload_json).unwrap();
        payload["exp"] = serde_json::Value::from(future_expiration() + 3600);
        let tampered_payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        parts[1] = &tampered_payload;
        let tampered = parts.join(".");

        TrustChain::try_new(vec![leaf, intermediate_about_leaf, tampered, anchor], &[])
            .expect_err("tampered subordinate statement must be rejected");
    }

    #[test]
    fn try_new_rejects_leaf_key_not_endorsed_by_superior() {
        let (leaf, _, anchor_about_intermediate, anchor, leaf_url, intermediate_url, _) = distinct_key_chain();

        // The intermediate's statement about the leaf is correctly signed, but endorses a key that is
        // not the one the leaf used to sign its configuration.
        let intermediate_about_leaf_wrong_keys = sign_with(
            &keyed_statement(&intermediate_url, &leaf_url, keyed_jwk_set(ATTACKER_SECRET, "leaf-key")),
            INTERMEDIATE_SECRET,
            "intermediate-key",
        );

        let err = TrustChain::try_new(
            vec![
                leaf,
                intermediate_about_leaf_wrong_keys,
                anchor_about_intermediate,
                anchor,
            ],
            &[],
        )
        .expect_err("leaf signed with a key its superior did not endorse must be rejected");
        assert!(
            err.to_string()
                .contains("not signed with a key endorsed by its superior"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn try_new_rejects_subordinate_statement_from_unexpected_issuer() {
        let (leaf, intermediate_about_leaf, _, anchor, _, intermediate_url, _) = distinct_key_chain();
        let other_url = EntityId::parse("https://other.example.test").unwrap();

        // Signed with the anchor's key, but claims to be issued by someone else than the anchor.
        let wrong_issuer = sign_with(
            &keyed_statement(
                &other_url,
                &intermediate_url,
                keyed_jwk_set(INTERMEDIATE_SECRET, "intermediate-key"),
            ),
            ANCHOR_SECRET,
            "anchor-key",
        );

        let err = TrustChain::try_new(vec![leaf, intermediate_about_leaf, wrong_issuer, anchor], &[])
            .expect_err("subordinate statement from an unexpected issuer must be rejected");
        assert!(
            err.to_string().contains("not properly linked"),
            "unexpected error: {err}"
        );
    }

    /// The combined L/S/V scenario from the bug report: an attacker-controlled leaf and superior
    /// where the superior serves a configuration claiming the real anchor's identity.
    #[tokio::test]
    async fn all_chains_discovery_rejects_superior_claiming_another_anchors_identity() {
        let leaf_server = MockServer::start().await;
        let superior_server = MockServer::start().await;

        let leaf_url = EntityId::parse(&format!("http://{}", leaf_server.address())).unwrap();
        let superior_url = EntityId::parse(&format!("http://{}", superior_server.address())).unwrap();
        // The victim anchor is never contacted; only its identifier is claimed.
        let victim_url = EntityId::parse("https://victim-anchor.example.test").unwrap();

        let leaf_config = keyed_configuration(
            &leaf_url,
            keyed_jwk_set(LEAF_SECRET, "leaf-key"),
            Some(vec![superior_url.clone()]),
            None,
        );
        mock_entity_configuration(&leaf_server, sign_with(&leaf_config, LEAF_SECRET, "leaf-key")).await;

        // Served by S, but claims iss = sub = V, self-signed with attacker keys, terminal.
        let forged_victim_config = keyed_configuration(
            &victim_url,
            keyed_jwk_set(ATTACKER_SECRET, "attacker-key"),
            None,
            Some(build_fetch_endpoint(&superior_url)),
        );
        mock_entity_configuration(
            &superior_server,
            sign_with(&forged_victim_config, ATTACKER_SECRET, "attacker-key"),
        )
        .await;

        // The fetch endpoint on S returns "V says L is a subordinate", signed with the attacker key.
        mock_subordinate_statement(
            &superior_server,
            &leaf_url,
            sign_with(
                &keyed_statement(&victim_url, &leaf_url, keyed_jwk_set(LEAF_SECRET, "leaf-key")),
                ATTACKER_SECRET,
                "attacker-key",
            ),
        )
        .await;

        let client = FederationClient::new().allow_insecure_http();

        let err = client
            .discover_all_trust_chains(&leaf_url)
            .await
            .expect_err("forged anchor identity must not yield a trust chain");
        assert!(
            matches!(err, FederationError::EntityResolution(_)),
            "unexpected error: {err:?}"
        );

        // Sanity check: the raw document S serves does claim V and is internally consistent, so the
        // rejection comes from binding it to the requested identity.
        let raw = client.fetch_entity_configuration(&superior_url).await.unwrap();
        let claimed: EntityConfiguration = extract_claims_unverified(&raw).unwrap();
        assert_eq!(claimed.claims.iss, victim_url);
        assert!(EntityConfiguration::from_verified_jwt(&raw, &victim_url, &[]).is_ok());
        assert!(EntityConfiguration::from_verified_jwt(&raw, &superior_url, &[]).is_err());
    }

    #[tokio::test]
    async fn anchored_discovery_rejects_start_configuration_claiming_another_identity() {
        let leaf_server = MockServer::start().await;
        let anchor_server = MockServer::start().await;

        let leaf_url = EntityId::parse(&format!("http://{}", leaf_server.address())).unwrap();
        let anchor_url = EntityId::parse(&format!("http://{}", anchor_server.address())).unwrap();
        let other_url = EntityId::parse("https://other-leaf.example.test").unwrap();

        // Served from the leaf server, but claims to be `other`.
        let impostor_config = keyed_configuration(
            &other_url,
            keyed_jwk_set(LEAF_SECRET, "leaf-key"),
            Some(vec![anchor_url.clone()]),
            None,
        );
        mock_entity_configuration(&leaf_server, sign_with(&impostor_config, LEAF_SECRET, "leaf-key")).await;

        let anchor_config = keyed_configuration(
            &anchor_url,
            keyed_jwk_set(ANCHOR_SECRET, "anchor-key"),
            None,
            Some(build_fetch_endpoint(&anchor_url)),
        );
        mock_entity_configuration(&anchor_server, sign_with(&anchor_config, ANCHOR_SECRET, "anchor-key")).await;
        mock_subordinate_statement(
            &anchor_server,
            &other_url,
            sign_with(
                &keyed_statement(&anchor_url, &other_url, keyed_jwk_set(LEAF_SECRET, "leaf-key")),
                ANCHOR_SECRET,
                "anchor-key",
            ),
        )
        .await;

        let client = FederationClient::new().allow_insecure_http();

        let err = client
            .discover_trust_chain(&leaf_url, Some(std::slice::from_ref(&anchor_url)))
            .await
            .expect_err("start configuration with a foreign identity must be rejected");
        assert!(err.to_string().contains("identity mismatch"), "unexpected error: {err}");

        client
            .discover_all_trust_chains(&leaf_url)
            .await
            .expect_err("all-chains discovery must reject it as well");
    }

    #[tokio::test]
    async fn anchored_discovery_rejects_subordinate_statement_signed_with_unrelated_key() {
        let leaf_server = MockServer::start().await;
        let anchor_server = MockServer::start().await;

        let leaf_url = EntityId::parse(&format!("http://{}", leaf_server.address())).unwrap();
        let anchor_url = EntityId::parse(&format!("http://{}", anchor_server.address())).unwrap();

        let leaf_config = keyed_configuration(
            &leaf_url,
            keyed_jwk_set(LEAF_SECRET, "leaf-key"),
            Some(vec![anchor_url.clone()]),
            None,
        );
        mock_entity_configuration(&leaf_server, sign_with(&leaf_config, LEAF_SECRET, "leaf-key")).await;

        let anchor_config = keyed_configuration(
            &anchor_url,
            keyed_jwk_set(ANCHOR_SECRET, "anchor-key"),
            None,
            Some(build_fetch_endpoint(&anchor_url)),
        );
        mock_entity_configuration(&anchor_server, sign_with(&anchor_config, ANCHOR_SECRET, "anchor-key")).await;

        // Well-formed claims, but not signed by the anchor.
        mock_subordinate_statement(
            &anchor_server,
            &leaf_url,
            sign_with(
                &keyed_statement(&anchor_url, &leaf_url, keyed_jwk_set(LEAF_SECRET, "leaf-key")),
                ATTACKER_SECRET,
                "anchor-key",
            ),
        )
        .await;

        let client = FederationClient::new().allow_insecure_http();

        let err = client
            .discover_trust_chain(&leaf_url, Some(&[anchor_url]))
            .await
            .expect_err("unverifiable subordinate statement must be rejected");
        assert!(
            err.to_string().contains("does not verify with an authenticated key"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn all_chains_discovery_returns_only_authenticated_branches() {
        let leaf_server = MockServer::start().await;
        let good_anchor_server = MockServer::start().await;
        let bad_anchor_server = MockServer::start().await;

        let leaf_url = EntityId::parse(&format!("http://{}", leaf_server.address())).unwrap();
        let good_anchor_url = EntityId::parse(&format!("http://{}", good_anchor_server.address())).unwrap();
        let bad_anchor_url = EntityId::parse(&format!("http://{}", bad_anchor_server.address())).unwrap();

        let leaf_config = keyed_configuration(
            &leaf_url,
            keyed_jwk_set(LEAF_SECRET, "leaf-key"),
            Some(vec![bad_anchor_url.clone(), good_anchor_url.clone()]),
            None,
        );
        mock_entity_configuration(&leaf_server, sign_with(&leaf_config, LEAF_SECRET, "leaf-key")).await;

        // Good branch: properly signed everywhere.
        let good_anchor_config = keyed_configuration(
            &good_anchor_url,
            keyed_jwk_set(ANCHOR_SECRET, "anchor-key"),
            None,
            Some(build_fetch_endpoint(&good_anchor_url)),
        );
        mock_entity_configuration(
            &good_anchor_server,
            sign_with(&good_anchor_config, ANCHOR_SECRET, "anchor-key"),
        )
        .await;
        mock_subordinate_statement(
            &good_anchor_server,
            &leaf_url,
            sign_with(
                &keyed_statement(&good_anchor_url, &leaf_url, keyed_jwk_set(LEAF_SECRET, "leaf-key")),
                ANCHOR_SECRET,
                "anchor-key",
            ),
        )
        .await;

        // Bad branch: the anchor's statement about the leaf endorses a key the leaf does not use.
        let bad_anchor_config = keyed_configuration(
            &bad_anchor_url,
            keyed_jwk_set(INTERMEDIATE_SECRET, "bad-anchor-key"),
            None,
            Some(build_fetch_endpoint(&bad_anchor_url)),
        );
        mock_entity_configuration(
            &bad_anchor_server,
            sign_with(&bad_anchor_config, INTERMEDIATE_SECRET, "bad-anchor-key"),
        )
        .await;
        mock_subordinate_statement(
            &bad_anchor_server,
            &leaf_url,
            sign_with(
                &keyed_statement(&bad_anchor_url, &leaf_url, keyed_jwk_set(ATTACKER_SECRET, "leaf-key")),
                INTERMEDIATE_SECRET,
                "bad-anchor-key",
            ),
        )
        .await;

        let client = FederationClient::new().allow_insecure_http();

        let chains = client
            .discover_all_trust_chains(&leaf_url)
            .await
            .expect("the valid sibling branch should still be discovered");

        assert_eq!(chains.len(), 1, "only the authenticated branch may be returned");
        assert_eq!(
            chains[0].trust_anchor_entity_id_and_configuration().unwrap().0,
            good_anchor_url
        );
        assert_eq!(chains[0].leaf_entity_id_and_configuration().unwrap().0, leaf_url);
    }

    /// Serves `anchor_url`'s configuration from `server`, signed with `secret`, and its statement
    /// about `leaf_url` endorsing `leaf_keys`.
    async fn mock_anchor_endorsing(
        server: &MockServer,
        anchor_url: &EntityId,
        secret: &str,
        leaf_url: &EntityId,
        leaf_keys: JwkSet,
    ) {
        let anchor_config = keyed_configuration(
            anchor_url,
            keyed_jwk_set(secret, "anchor-key"),
            None,
            Some(build_fetch_endpoint(anchor_url)),
        );
        mock_entity_configuration(server, sign_with(&anchor_config, secret, "anchor-key")).await;
        mock_subordinate_statement(
            server,
            leaf_url,
            sign_with(&keyed_statement(anchor_url, leaf_url, leaf_keys), secret, "anchor-key"),
        )
        .await;
    }

    #[tokio::test]
    async fn all_chains_discovery_reports_every_skipped_branch() {
        let leaf_server = MockServer::start().await;
        let good_anchor_server = MockServer::start().await;
        let unreachable_server = MockServer::start().await;
        let no_fetch_endpoint_server = MockServer::start().await;
        let no_statement_server = MockServer::start().await;
        let unendorsed_server = MockServer::start().await;

        let url_of = |server: &MockServer| EntityId::parse(&format!("http://{}", server.address())).unwrap();
        let leaf_url = url_of(&leaf_server);
        let good_anchor_url = url_of(&good_anchor_server);
        let unreachable_url = url_of(&unreachable_server);
        let no_fetch_endpoint_url = url_of(&no_fetch_endpoint_server);
        let no_statement_url = url_of(&no_statement_server);
        let unendorsed_url = url_of(&unendorsed_server);

        let leaf_keys = || keyed_jwk_set(LEAF_SECRET, "leaf-key");
        let leaf_config = keyed_configuration(
            &leaf_url,
            leaf_keys(),
            Some(vec![
                unreachable_url.clone(),
                no_fetch_endpoint_url.clone(),
                no_statement_url.clone(),
                unendorsed_url.clone(),
                good_anchor_url.clone(),
            ]),
            None,
        );
        mock_entity_configuration(&leaf_server, sign_with(&leaf_config, LEAF_SECRET, "leaf-key")).await;

        mock_anchor_endorsing(
            &good_anchor_server,
            &good_anchor_url,
            ANCHOR_SECRET,
            &leaf_url,
            leaf_keys(),
        )
        .await;

        // `unreachable_server` serves nothing.

        let no_fetch_endpoint_config = keyed_configuration(
            &no_fetch_endpoint_url,
            keyed_jwk_set(ANCHOR_SECRET, "anchor-key"),
            None,
            None,
        );
        mock_entity_configuration(
            &no_fetch_endpoint_server,
            sign_with(&no_fetch_endpoint_config, ANCHOR_SECRET, "anchor-key"),
        )
        .await;

        // Has a fetch endpoint, but no statement about the leaf.
        let no_statement_config = keyed_configuration(
            &no_statement_url,
            keyed_jwk_set(ANCHOR_SECRET, "anchor-key"),
            None,
            Some(build_fetch_endpoint(&no_statement_url)),
        );
        mock_entity_configuration(
            &no_statement_server,
            sign_with(&no_statement_config, ANCHOR_SECRET, "anchor-key"),
        )
        .await;

        // Correctly signed statement, but it endorses a key the leaf does not sign with.
        mock_anchor_endorsing(
            &unendorsed_server,
            &unendorsed_url,
            INTERMEDIATE_SECRET,
            &leaf_url,
            keyed_jwk_set(ATTACKER_SECRET, "leaf-key"),
        )
        .await;

        let client = FederationClient::new().allow_insecure_http();

        let discovery = client
            .discover_all_trust_chains_with_failures(&leaf_url)
            .await
            .expect("the leaf itself is resolvable");

        assert_eq!(discovery.chains.len(), 1);
        assert_eq!(
            discovery.chains[0]
                .trust_anchor_entity_id_and_configuration()
                .unwrap()
                .0,
            good_anchor_url
        );

        let failure_for = |entity_id: &EntityId| {
            let failures: Vec<_> = discovery
                .failures
                .iter()
                .filter(|failure| &failure.entity_id == entity_id)
                .collect();
            assert_eq!(
                failures.len(),
                1,
                "expected one failure for {entity_id}: {:?}",
                discovery.failures
            );
            failures[0].error.to_string()
        };
        assert_eq!(discovery.failures.len(), 4, "failures: {:?}", discovery.failures);
        assert!(failure_for(&unreachable_url).contains("HTTP 404"));
        assert!(failure_for(&no_fetch_endpoint_url).contains("has no federation_fetch_endpoint"));
        assert!(failure_for(&no_statement_url).contains("federation_fetch_endpoint?sub="));
        assert!(failure_for(&unendorsed_url).contains("not signed with a key endorsed by its superior"));

        let chains = client
            .discover_all_trust_chains(&leaf_url)
            .await
            .expect("all-chains discovery still returns the valid branch");
        assert_eq!(chains.len(), 1);
    }

    /// Serves the configurations of a leaf, a Trust Anchor that has a Superior of its own, and that
    /// Superior. The Trust Anchor endorses the leaf; the Superior endorses the Trust Anchor only if
    /// `superior_endorses_anchor`.
    async fn mock_trust_anchor_with_superior(superior_endorses_anchor: bool) -> (MockServer, MockServer, MockServer) {
        let leaf_server = MockServer::start().await;
        let anchor_server = MockServer::start().await;
        let superior_server = MockServer::start().await;

        let url_of = |server: &MockServer| EntityId::parse(&format!("http://{}", server.address())).unwrap();
        let (leaf_url, anchor_url, superior_url) =
            (url_of(&leaf_server), url_of(&anchor_server), url_of(&superior_server));

        let leaf_config = build_entity_configuration(&leaf_url, Some(vec![anchor_url.clone()]), None);
        mock_entity_configuration(&leaf_server, encode_entity_configuration(&leaf_config)).await;

        let anchor_config = build_entity_configuration(
            &anchor_url,
            Some(vec![superior_url.clone()]),
            Some(build_fetch_endpoint(&anchor_url)),
        );
        mock_entity_configuration(&anchor_server, encode_entity_configuration(&anchor_config)).await;
        mock_subordinate_statement(
            &anchor_server,
            &leaf_url,
            encode_entity_statement(&build_subordinate_statement(&anchor_url, &leaf_url)),
        )
        .await;

        let superior_config =
            build_entity_configuration(&superior_url, None, Some(build_fetch_endpoint(&superior_url)));
        mock_entity_configuration(&superior_server, encode_entity_configuration(&superior_config)).await;
        if superior_endorses_anchor {
            mock_subordinate_statement(
                &superior_server,
                &anchor_url,
                encode_entity_statement(&build_subordinate_statement(&superior_url, &anchor_url)),
            )
            .await;
        }

        (leaf_server, anchor_server, superior_server)
    }

    fn trust_anchor_ids(chains: &[TrustChain]) -> Vec<EntityId> {
        chains
            .iter()
            .map(|chain| chain.trust_anchor_entity_id_and_configuration().unwrap().0)
            .collect()
    }

    /// Section 4.1: "there are situations in which the Trust Chain will end with a Trust Anchor
    /// that nonetheless has Superior Entities."
    #[tokio::test]
    async fn all_chains_discovery_ends_a_chain_at_a_trust_anchor_with_a_superior() {
        let (leaf_server, anchor_server, superior_server) = mock_trust_anchor_with_superior(true).await;
        let url_of = |server: &MockServer| EntityId::parse(&format!("http://{}", server.address())).unwrap();

        let discovery = FederationClient::new()
            .allow_insecure_http()
            .discover_all_trust_chains_with_failures(&url_of(&leaf_server))
            .await
            .expect("the leaf itself is resolvable");

        assert!(discovery.failures.is_empty(), "failures: {:?}", discovery.failures);
        assert_eq!(
            trust_anchor_ids(&discovery.chains),
            vec![url_of(&anchor_server), url_of(&superior_server)]
        );
        assert_eq!(discovery.chains[0].len(), 3);
        assert_eq!(discovery.chains[1].len(), 4);
    }

    #[tokio::test]
    async fn all_chains_discovery_keeps_the_chain_to_a_trust_anchor_whose_superior_does_not_endorse_it() {
        let (leaf_server, anchor_server, superior_server) = mock_trust_anchor_with_superior(false).await;
        let url_of = |server: &MockServer| EntityId::parse(&format!("http://{}", server.address())).unwrap();

        let discovery = FederationClient::new()
            .allow_insecure_http()
            .discover_all_trust_chains_with_failures(&url_of(&leaf_server))
            .await
            .expect("the leaf itself is resolvable");

        assert_eq!(trust_anchor_ids(&discovery.chains), vec![url_of(&anchor_server)]);
        assert_eq!(discovery.failures.len(), 1, "failures: {:?}", discovery.failures);
        assert_eq!(discovery.failures[0].entity_id, url_of(&superior_server));
    }

    #[tokio::test]
    async fn all_chains_discovery_reports_failures_when_no_chain_is_found() {
        let leaf_server = MockServer::start().await;
        let unreachable_server = MockServer::start().await;

        let leaf_url = EntityId::parse(&format!("http://{}", leaf_server.address())).unwrap();
        let unreachable_url = EntityId::parse(&format!("http://{}", unreachable_server.address())).unwrap();

        let leaf_config = keyed_configuration(
            &leaf_url,
            keyed_jwk_set(LEAF_SECRET, "leaf-key"),
            Some(vec![unreachable_url.clone()]),
            None,
        );
        mock_entity_configuration(&leaf_server, sign_with(&leaf_config, LEAF_SECRET, "leaf-key")).await;

        let client = FederationClient::new().allow_insecure_http();

        let discovery = client
            .discover_all_trust_chains_with_failures(&leaf_url)
            .await
            .expect("the leaf itself is resolvable");
        assert!(discovery.chains.is_empty());
        assert_eq!(discovery.failures.len(), 1, "failures: {:?}", discovery.failures);
        assert_eq!(discovery.failures[0].entity_id, unreachable_url);

        client
            .discover_all_trust_chains(&leaf_url)
            .await
            .expect_err("all-chains discovery keeps failing without chains");
    }

    #[tokio::test]
    async fn all_chains_discovery_with_failures_fails_for_unresolvable_start_entity() {
        let unreachable_server = MockServer::start().await;
        let unreachable_url = EntityId::parse(&format!("http://{}", unreachable_server.address())).unwrap();

        FederationClient::new()
            .allow_insecure_http()
            .discover_all_trust_chains_with_failures(&unreachable_url)
            .await
            .expect_err("the start entity must be resolvable");
    }

    /// A superior's fetch endpoint may compare `sub` as a string, so discovery asks about an entity
    /// under the identifier the entity publishes, not under the spelling of the authority hint or
    /// start identifier that led to it. The servers publish their identifiers without a trailing
    /// `/`; the leaf's authority hint and the identifier discovery starts from carry one.
    #[tokio::test]
    async fn discovery_asks_superiors_about_the_identifier_the_entity_publishes() {
        let leaf_server = MockServer::start().await;
        let superior_server = MockServer::start().await;

        let leaf_id = EntityId::parse(&format!("http://{}", leaf_server.address())).unwrap();
        let superior_id = EntityId::parse(&format!("http://{}", superior_server.address())).unwrap();
        let with_slash = |entity_id: &EntityId| EntityId::parse(&format!("{entity_id}/")).unwrap();

        let leaf_config = build_entity_configuration(&leaf_id, Some(vec![with_slash(&superior_id)]), None);
        mock_entity_configuration(&leaf_server, encode_entity_configuration(&leaf_config)).await;
        let superior_config = build_entity_configuration(&superior_id, None, Some(build_fetch_endpoint(&superior_id)));
        mock_entity_configuration(&superior_server, encode_entity_configuration(&superior_config)).await;
        // Answers only `sub` spelled as the leaf publishes it.
        mock_subordinate_statement(
            &superior_server,
            &leaf_id,
            encode_entity_statement(&build_subordinate_statement(&superior_id, &leaf_id)),
        )
        .await;

        let client = FederationClient::new().allow_insecure_http();

        let discovery = client
            .discover_all_trust_chains_with_failures(&with_slash(&leaf_id))
            .await
            .expect("the leaf itself is resolvable");
        assert!(discovery.failures.is_empty(), "failures: {:?}", discovery.failures);
        assert_eq!(discovery.chains.len(), 1);
        let (anchor_id, _) = discovery.chains[0].trust_anchor_entity_id_and_configuration().unwrap();
        assert_eq!(anchor_id.as_str(), superior_id.as_str());

        client
            .discover_trust_chain(&with_slash(&leaf_id), Some(&[with_slash(&superior_id)]))
            .await
            .expect("anchored discovery asks about the published identifier too");
    }

    /// An RP's metadata, with `client_name` "B".
    fn relying_party_metadata(entity_id: &EntityId, client_name: &str) -> StatementMetadata {
        serde_json::from_value(serde_json::json!({
            "openid_relying_party": {
                "redirect_uris": [format!("{}/callback", entity_id.as_url())],
                "client_name": client_name
            }
        }))
        .unwrap()
    }

    /// A leaf under two Superiors that both name `anchor`; the first Superior's policy refuses the
    /// leaf's `client_name`. The second serves its statement about the leaf only if
    /// `second_serves_statement`. Returns the servers, which must outlive the discovery.
    async fn leaf_under_two_superiors(
        second_serves_statement: bool,
        client_name: &str,
    ) -> (Vec<MockServer>, EntityId, EntityId, EntityId, EntityId) {
        let servers = vec![
            MockServer::start().await,
            MockServer::start().await,
            MockServer::start().await,
            MockServer::start().await,
        ];
        let ids: Vec<EntityId> = servers
            .iter()
            .map(|server| EntityId::parse(&format!("http://{}", server.address())).unwrap())
            .collect();
        let (leaf_url, refusing_url, accepting_url, anchor_url) =
            (ids[0].clone(), ids[1].clone(), ids[2].clone(), ids[3].clone());

        let mut leaf_config =
            build_entity_configuration(&leaf_url, Some(vec![refusing_url.clone(), accepting_url.clone()]), None);
        leaf_config.metadata = Some(relying_party_metadata(&leaf_url, client_name));
        mock_entity_configuration(&servers[0], encode_entity_configuration(&leaf_config)).await;

        for (server, intermediate) in [(&servers[1], &refusing_url), (&servers[2], &accepting_url)] {
            let config = build_entity_configuration(
                intermediate,
                Some(vec![anchor_url.clone()]),
                Some(build_fetch_endpoint(intermediate)),
            );
            mock_entity_configuration(server, encode_entity_configuration(&config)).await;
            mock_subordinate_statement(
                &servers[3],
                intermediate,
                encode_entity_statement(&build_subordinate_statement(&anchor_url, intermediate)),
            )
            .await;
        }

        let mut refusing_statement = build_subordinate_statement(&refusing_url, &leaf_url);
        refusing_statement.metadata_policy = Some(
            serde_json::from_value(serde_json::json!({
                "openid_relying_party": { "client_name": { "one_of": ["A"] } }
            }))
            .unwrap(),
        );
        mock_subordinate_statement(&servers[1], &leaf_url, encode_entity_statement(&refusing_statement)).await;
        if second_serves_statement {
            mock_subordinate_statement(
                &servers[2],
                &leaf_url,
                encode_entity_statement(&build_subordinate_statement(&accepting_url, &leaf_url)),
            )
            .await;
        }

        let anchor_config = build_entity_configuration(&anchor_url, None, Some(build_fetch_endpoint(&anchor_url)));
        mock_entity_configuration(&servers[3], encode_entity_configuration(&anchor_config)).await;

        (servers, leaf_url, refusing_url, accepting_url, anchor_url)
    }

    /// Section 10.2: a chain whose metadata does not resolve is invalid, so anchored discovery
    /// tries the next authority hint, even when both paths end at the same Trust Anchor, whose
    /// configuration it fetches once.
    #[tokio::test]
    async fn anchored_discovery_skips_a_chain_whose_metadata_does_not_resolve() {
        let (servers, leaf_url, _, accepting_url, anchor_url) = leaf_under_two_superiors(true, "B").await;

        let client = FederationClient::new().allow_insecure_http();
        let trust_chain = client
            .discover_trust_chain(&leaf_url, Some(std::slice::from_ref(&anchor_url)))
            .await
            .expect("the path through the second Superior resolves");

        let superior = extract_claims_unverified::<SubordinateStatement>(&trust_chain.chain()[1]).unwrap();
        assert_eq!(superior.claims.iss, accepting_url);
        assert_eq!(
            trust_chain
                .metadata()
                .openid_relying_party
                .as_ref()
                .unwrap()
                .client_name
                .as_deref(),
            Some("B")
        );
        for server in &servers {
            let configuration_fetches = server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|request| request.url.path() == "/.well-known/openid-federation")
                .count();
            assert_eq!(configuration_fetches, 1, "{}", server.uri());
        }
    }

    /// When no path succeeds, the error names why each one failed, the chain that did not verify
    /// as well as a later fetch failure.
    #[tokio::test]
    async fn anchored_discovery_reports_every_failed_path() {
        let (_servers, leaf_url, refusing_url, accepting_url, anchor_url) = leaf_under_two_superiors(false, "B").await;

        let error = FederationClient::new()
            .allow_insecure_http()
            .discover_trust_chain(&leaf_url, Some(std::slice::from_ref(&anchor_url)))
            .await
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains(&format!("path through {refusing_url}")), "{message}");
        assert!(message.contains("one_of"), "{message}");
        assert!(
            message.contains(&format!("subordinate statement from {accepting_url}")),
            "{message}"
        );
    }

    /// A leaf under `levels` levels of two Superiors each, where every entity of a level lists both
    /// entities of the next level as `authority_hints`, so paths meet again at every level. The
    /// servers, as `(server, id)` per level, and the leaf's server and identifier.
    async fn converging_federation(levels_count: usize) -> (MockServer, EntityId, Vec<Vec<(MockServer, EntityId)>>) {
        let leaf_server = MockServer::start().await;
        let leaf_url = EntityId::parse(&format!("http://{}", leaf_server.address())).unwrap();
        let mut levels: Vec<Vec<(MockServer, EntityId)>> = Vec::new();
        for _ in 0..levels_count {
            let mut level = Vec::new();
            for _ in 0..2 {
                let server = MockServer::start().await;
                let id = EntityId::parse(&format!("http://{}", server.address())).unwrap();
                level.push((server, id));
            }
            levels.push(level);
        }

        let hints = |level: usize| -> Option<Vec<EntityId>> {
            levels
                .get(level)
                .map(|entities| entities.iter().map(|(_, id)| id.clone()).collect())
        };
        let leaf_config = build_entity_configuration(&leaf_url, hints(0), None);
        mock_entity_configuration(&leaf_server, encode_entity_configuration(&leaf_config)).await;
        for (level, entities) in levels.iter().enumerate() {
            let subjects: Vec<EntityId> = if level == 0 {
                vec![leaf_url.clone()]
            } else {
                hints(level - 1).unwrap()
            };
            for (server, id) in entities {
                let config = build_entity_configuration(id, hints(level + 1), Some(build_fetch_endpoint(id)));
                mock_entity_configuration(server, encode_entity_configuration(&config)).await;
                for subject in &subjects {
                    mock_subordinate_statement(
                        server,
                        subject,
                        encode_entity_statement(&build_subordinate_statement(id, subject)),
                    )
                    .await;
                }
            }
        }
        (leaf_server, leaf_url, levels)
    }

    /// No entity of the converging federation was asked for its configuration more than once or
    /// got more than three requests: its configuration and a Subordinate Statement about each
    /// subject. Every entity was asked once if `every_entity_reached`; otherwise an entity the
    /// budget kept discovery from got none.
    async fn assert_fetched_once(levels: &[Vec<(MockServer, EntityId)>], every_entity_reached: bool) {
        for (server, _) in levels.iter().flatten() {
            let requests = server.received_requests().await.unwrap();
            let configuration_fetches = requests
                .iter()
                .filter(|request| request.url.path() == "/.well-known/openid-federation")
                .count();
            let expected = if every_entity_reached { 1..=1 } else { 0..=1 };
            assert!(
                expected.contains(&configuration_fetches),
                "{}: {configuration_fetches}",
                server.uri()
            );
            assert!(requests.len() <= 3, "{}: {} requests", server.uri(), requests.len());
        }
    }

    /// Paths that meet again at shared Superiors multiply. Discovery fetches every configuration
    /// once and stops after a fixed number of tries, here through eight levels of two
    /// Superiors each, which no path leaves towards a trusted anchor.
    #[tokio::test]
    async fn anchored_discovery_bounds_converging_paths() {
        let (_leaf_server, leaf_url, levels) = converging_federation(8).await;

        let anchor = EntityId::parse("https://anchor.example.test").unwrap();
        let error = FederationClient::new()
            .allow_insecure_http()
            .discover_trust_chain(&leaf_url, Some(std::slice::from_ref(&anchor)))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("stopped after trying 256 superiors"),
            "{error}"
        );
        assert_fetched_once(&levels, true).await;
    }

    /// All-chains discovery ends a chain at every Superior, so converging paths multiply its
    /// chains as well as its fetches. It fetches every configuration once, stops after the same
    /// number of tries, and returns the chains found so far with one failure for the rest. Nine
    /// levels spend the budget deep in the first path, so that the paths still to try above it
    /// stop as well, without a failure of their own.
    #[tokio::test]
    async fn all_chains_discovery_bounds_converging_paths() {
        let (_leaf_server, leaf_url, levels) = converging_federation(9).await;

        let discovery = FederationClient::new()
            .allow_insecure_http()
            .discover_all_trust_chains_with_failures(&leaf_url)
            .await
            .unwrap();
        assert!(!discovery.chains.is_empty());
        let budget_failures: Vec<_> = discovery
            .failures
            .iter()
            .filter(|failure| failure.error.to_string().contains("stopped after trying 256 superiors"))
            .collect();
        assert_eq!(budget_failures.len(), 1, "{:?}", discovery.failures);
        assert_eq!(discovery.chains.len() + discovery.failures.len() - 1, 256);
        assert_fetched_once(&levels, false).await;
    }

    /// An entity may list any number of authority hints. Discovery charges every Superior it tries
    /// before fetching, also one that cannot be reached, and tries no further hint once the budget
    /// is spent, while its error still names every hint it tried.
    #[tokio::test]
    async fn anchored_discovery_bounds_authority_hints() {
        let leaf_server = MockServer::start().await;
        let leaf_url = EntityId::parse(&format!("http://{}", leaf_server.address())).unwrap();
        let superiors_server = MockServer::start().await;
        let hints: Vec<EntityId> = (0..300)
            .map(|index| EntityId::parse(&format!("http://{}/s{index}", superiors_server.address())).unwrap())
            .collect();
        let leaf_config = build_entity_configuration(&leaf_url, Some(hints.clone()), None);
        mock_entity_configuration(&leaf_server, encode_entity_configuration(&leaf_config)).await;

        let anchor = EntityId::parse("https://anchor.example.test").unwrap();
        let error = FederationClient::new()
            .allow_insecure_http()
            .discover_trust_chain(&leaf_url, Some(std::slice::from_ref(&anchor)))
            .await
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("stopped after trying 256 superiors"), "{message}");
        assert!(
            message.contains(&format!("superior {} configuration", hints[0])),
            "{message}"
        );
        assert!(
            message.contains(&format!("superior {} configuration", hints[255])),
            "{message}"
        );
        assert!(
            !message.contains(&format!("superior {} configuration", hints[256])),
            "{message}"
        );
        assert_eq!(superiors_server.received_requests().await.unwrap().len(), 256);
    }

    /// All-chains discovery charges every Superior it tries before fetching, as anchored discovery
    /// does, records why each one failed, and tries no further hint once the budget is spent.
    #[tokio::test]
    async fn all_chains_discovery_bounds_authority_hints() {
        let leaf_server = MockServer::start().await;
        let leaf_url = EntityId::parse(&format!("http://{}", leaf_server.address())).unwrap();
        let superiors_server = MockServer::start().await;
        let hints: Vec<EntityId> = (0..300)
            .map(|index| EntityId::parse(&format!("http://{}/s{index}", superiors_server.address())).unwrap())
            .collect();
        let leaf_config = build_entity_configuration(&leaf_url, Some(hints.clone()), None);
        mock_entity_configuration(&leaf_server, encode_entity_configuration(&leaf_config)).await;

        let discovery = FederationClient::new()
            .allow_insecure_http()
            .discover_all_trust_chains_with_failures(&leaf_url)
            .await
            .unwrap();
        assert!(discovery.chains.is_empty());
        assert_eq!(discovery.failures.len(), 257, "{:?}", discovery.failures);
        for (failure, hint) in discovery.failures.iter().zip(&hints[..256]) {
            assert_eq!(&failure.entity_id, hint);
        }
        let last = discovery.failures.last().unwrap();
        assert_eq!(last.entity_id, hints[256]);
        assert!(
            last.error.to_string().contains("stopped after trying 256 superiors"),
            "{}",
            last.error
        );
        assert_eq!(superiors_server.received_requests().await.unwrap().len(), 256);
    }

    /// A failure may quote a fetched document, here the leaf's `client_name` in the policy error.
    /// The error keeps a bounded part of every failure, so a large value cannot multiply into a
    /// large error.
    #[tokio::test]
    async fn anchored_discovery_bounds_each_failure() {
        let client_name = "B".repeat(100_000);
        let (_servers, leaf_url, refusing_url, accepting_url, anchor_url) =
            leaf_under_two_superiors(false, &client_name).await;

        let error = FederationClient::new()
            .allow_insecure_http()
            .discover_trust_chain(&leaf_url, Some(std::slice::from_ref(&anchor_url)))
            .await
            .unwrap_err();
        let message = error.to_string();
        assert!(message.len() < 4096, "{} bytes", message.len());
        assert!(message.contains(&format!("path through {refusing_url}")), "{message}");
        assert!(message.contains(" … "), "{message}");
        assert!(message.contains("is not one of"), "{message}");
        assert!(
            message.contains(&format!("subordinate statement from {accepting_url}")),
            "{message}"
        );
    }

    /// An entity may list a Superior more than once. Discovery tries it once, so its failure is
    /// not repeated in the error, nor a chain through it verified again.
    #[tokio::test]
    async fn anchored_discovery_tries_a_repeated_authority_hint_once() {
        let leaf_server = MockServer::start().await;
        let leaf_url = EntityId::parse(&format!("http://{}", leaf_server.address())).unwrap();
        let superior_server = MockServer::start().await;
        let superior = EntityId::parse(&format!("http://{}", superior_server.address())).unwrap();
        let leaf_config = build_entity_configuration(&leaf_url, Some(vec![superior.clone(); 3]), None);
        mock_entity_configuration(&leaf_server, encode_entity_configuration(&leaf_config)).await;

        let anchor = EntityId::parse("https://anchor.example.test").unwrap();
        let error = FederationClient::new()
            .allow_insecure_http()
            .discover_trust_chain(&leaf_url, Some(std::slice::from_ref(&anchor)))
            .await
            .unwrap_err();
        let message = error.to_string();
        assert_eq!(
            message.matches(&format!("superior {superior} configuration")).count(),
            1,
            "{message}"
        );
        assert_eq!(superior_server.received_requests().await.unwrap().len(), 1);
    }

    /// A leaf below one path of `superiors` Intermediate Entities, each the only Superior of the
    /// one below. Returns the leaf's server, which must outlive the discovery, the leaf and the
    /// Intermediates from the leaf's Immediate Superior up.
    async fn path_of_superiors(superiors: usize) -> (MockServer, EntityId, Vec<(MockServer, EntityId)>) {
        let leaf_server = MockServer::start().await;
        let leaf_url = EntityId::parse(&format!("http://{}", leaf_server.address())).unwrap();
        let mut spine: Vec<(MockServer, EntityId)> = Vec::new();
        for _ in 0..superiors {
            let server = MockServer::start().await;
            let id = EntityId::parse(&format!("http://{}", server.address())).unwrap();
            spine.push((server, id));
        }

        let leaf_config = build_entity_configuration(&leaf_url, Some(vec![spine[0].1.clone()]), None);
        mock_entity_configuration(&leaf_server, encode_entity_configuration(&leaf_config)).await;
        for (index, (server, id)) in spine.iter().enumerate() {
            let hints = spine.get(index + 1).map(|(_, superior)| vec![superior.clone()]);
            let config = build_entity_configuration(id, hints, Some(build_fetch_endpoint(id)));
            mock_entity_configuration(server, encode_entity_configuration(&config)).await;
            let subject = if index == 0 { &leaf_url } else { &spine[index - 1].1 };
            mock_subordinate_statement(
                server,
                subject,
                encode_entity_statement(&build_subordinate_statement(id, subject)),
            )
            .await;
        }
        (leaf_server, leaf_url, spine)
    }

    /// Discovery recurses once per Superior on a path, so a path may have at most 32 Superiors
    /// above the leaf; here a path of 40 Intermediate Entities that never meets a trusted anchor.
    #[tokio::test]
    async fn anchored_discovery_bounds_path_length() {
        let (_leaf_server, leaf_url, spine) = path_of_superiors(40).await;

        let anchor = EntityId::parse("https://anchor.example.test").unwrap();
        let error = FederationClient::new()
            .allow_insecure_http()
            .discover_trust_chain(&leaf_url, Some(std::slice::from_ref(&anchor)))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("stopped at a path of 32 superiors"),
            "{error}"
        );
        assert!(!spine[31].0.received_requests().await.unwrap().is_empty());
        assert!(spine[32].0.received_requests().await.unwrap().is_empty());
    }

    /// All-chains discovery stops a path at 32 Superiors as anchored discovery does, after
    /// ending a chain at each of them, and records where it stopped.
    #[tokio::test]
    async fn all_chains_discovery_bounds_path_length() {
        let (_leaf_server, leaf_url, spine) = path_of_superiors(40).await;

        let discovery = FederationClient::new()
            .allow_insecure_http()
            .discover_all_trust_chains_with_failures(&leaf_url)
            .await
            .unwrap();
        assert_eq!(discovery.chains.len(), 32);
        assert_eq!(discovery.failures.len(), 1, "{:?}", discovery.failures);
        assert_eq!(discovery.failures[0].entity_id, spine[31].1);
        assert!(
            discovery.failures[0]
                .error
                .to_string()
                .contains("stopped at a path of 32 superiors"),
            "{}",
            discovery.failures[0].error
        );
        assert!(spine[32].0.received_requests().await.unwrap().is_empty());
    }

    /// A Superior listed twice yields its chains and failures once.
    #[tokio::test]
    async fn all_chains_discovery_tries_a_repeated_authority_hint_once() {
        let (servers, leaf_url, refusing_url, accepting_url, _anchor_url) = leaf_under_two_superiors(true, "B").await;
        // The leaf lists each Superior twice.
        let leaf_server = &servers[0];
        leaf_server.reset().await;
        let mut leaf_config = build_entity_configuration(
            &leaf_url,
            Some(vec![
                refusing_url.clone(),
                accepting_url.clone(),
                refusing_url.clone(),
                accepting_url.clone(),
            ]),
            None,
        );
        leaf_config.metadata = Some(relying_party_metadata(&leaf_url, "B"));
        mock_entity_configuration(leaf_server, encode_entity_configuration(&leaf_config)).await;

        let discovery = FederationClient::new()
            .allow_insecure_http()
            .discover_all_trust_chains_with_failures(&leaf_url)
            .await
            .unwrap();
        // Through the accepting Superior: ending there and at the anchor. Through the refusing
        // one: both chains fail to resolve the leaf's metadata.
        assert_eq!(discovery.chains.len(), 2, "{:?}", discovery.failures);
        assert_eq!(discovery.failures.len(), 2, "{:?}", discovery.failures);
    }

    /// All-chains discovery records a bounded part of every failure, as anchored discovery
    /// does, keeping the error's kind.
    #[tokio::test]
    async fn all_chains_discovery_bounds_each_failure() {
        let client_name = "B".repeat(100_000);
        let (_servers, leaf_url, refusing_url, _, _) = leaf_under_two_superiors(true, &client_name).await;

        let discovery = FederationClient::new()
            .allow_insecure_http()
            .discover_all_trust_chains_with_failures(&leaf_url)
            .await
            .unwrap();
        assert_eq!(discovery.failures.len(), 2, "{:?}", discovery.failures);
        for failure in &discovery.failures {
            let message = failure.error.to_string();
            assert!(message.len() < 1200, "{} bytes", message.len());
            assert!(message.contains(" … "), "{message}");
            assert!(message.contains("is not one of"), "{message}");
            assert!(
                matches!(failure.error, FederationError::TrustChainValidation(_)),
                "{:?}",
                failure.error
            );
        }
        assert_eq!(discovery.failures[0].entity_id, refusing_url);
    }

    /// A Superior's error response is recorded with a bounded part of its description, still as
    /// the endpoint's error: the body of an error response may be large.
    #[tokio::test]
    async fn all_chains_discovery_bounds_a_superior_error_response() {
        let leaf_server = MockServer::start().await;
        let leaf_url = EntityId::parse(&format!("http://{}", leaf_server.address())).unwrap();
        let superior_server = MockServer::start().await;
        let superior = EntityId::parse(&format!("http://{}", superior_server.address())).unwrap();
        let leaf_config = build_entity_configuration(&leaf_url, Some(vec![superior.clone()]), None);
        mock_entity_configuration(&leaf_server, encode_entity_configuration(&leaf_config)).await;
        Mock::given(method("GET"))
            .and(path("/.well-known/openid-federation"))
            .respond_with(ResponseTemplate::new(500).set_body_json(serde_json::json!({
                "error": "server_error",
                "error_description": "X".repeat(60_000)
            })))
            .mount(&superior_server)
            .await;

        let discovery = FederationClient::new()
            .allow_insecure_http()
            .discover_all_trust_chains_with_failures(&leaf_url)
            .await
            .unwrap();
        assert_eq!(discovery.failures.len(), 1, "{:?}", discovery.failures);
        let failure = &discovery.failures[0];
        assert_eq!(failure.entity_id, superior);
        let message = failure.error.to_string();
        assert!(message.len() < 1200, "{} bytes", message.len());
        assert!(message.contains(" … "), "{message}");
        assert!(
            matches!(failure.error, FederationError::Endpoint(_)),
            "{:?}",
            failure.error
        );
    }

    /// A Superior reached on two paths that fails is recorded with the same kind of error on
    /// both, though the second lookup is answered from the discovery's cache.
    #[tokio::test]
    async fn all_chains_discovery_reports_a_cached_failure_as_the_same_kind() {
        let servers = [
            MockServer::start().await,
            MockServer::start().await,
            MockServer::start().await,
            MockServer::start().await,
        ];
        let ids: Vec<EntityId> = servers
            .iter()
            .map(|server| EntityId::parse(&format!("http://{}", server.address())).unwrap())
            .collect();
        let (leaf, first, second, unreachable) = (&ids[0], &ids[1], &ids[2], &ids[3]);

        let leaf_config = build_entity_configuration(leaf, Some(vec![first.clone(), second.clone()]), None);
        mock_entity_configuration(&servers[0], encode_entity_configuration(&leaf_config)).await;
        for (server, intermediate) in [(&servers[1], first), (&servers[2], second)] {
            let config = build_entity_configuration(
                intermediate,
                Some(vec![unreachable.clone()]),
                Some(build_fetch_endpoint(intermediate)),
            );
            mock_entity_configuration(server, encode_entity_configuration(&config)).await;
            mock_subordinate_statement(
                server,
                leaf,
                encode_entity_statement(&build_subordinate_statement(intermediate, leaf)),
            )
            .await;
        }

        let discovery = FederationClient::new()
            .allow_insecure_http()
            .discover_all_trust_chains_with_failures(leaf)
            .await
            .unwrap();
        assert_eq!(discovery.chains.len(), 2, "{:?}", discovery.failures);
        assert_eq!(discovery.failures.len(), 2, "{:?}", discovery.failures);
        for failure in &discovery.failures {
            assert_eq!(&failure.entity_id, unreachable);
            assert!(
                matches!(&failure.error, FederationError::Endpoint(error) if error.status == 404),
                "{:?}",
                failure.error
            );
        }
        assert_eq!(servers[3].received_requests().await.unwrap().len(), 1);
    }

    /// The client refuses to fetch an `http` URL unless told otherwise, before any request.
    #[tokio::test]
    async fn client_refuses_http_unless_allowed() {
        let server = MockServer::start().await;
        let entity_id = EntityId::parse(&format!("http://{}", server.address())).unwrap();
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let error = FederationClient::new()
            .fetch_entity_configuration(&entity_id)
            .await
            .unwrap_err();
        assert!(matches!(error, FederationError::Configuration(_)), "{error:?}");
        assert!(error.to_string().contains("only https is allowed"), "{error}");
    }

    /// A leaf, an anchor and the anchor's statement about the leaf, signed without the checks
    /// signing applies, so they may use `http`.
    fn unchecked_chain(
        leaf: &EntityConfiguration,
        statement: &SubordinateStatement,
        anchor: &EntityConfiguration,
    ) -> Vec<String> {
        vec![
            encode_entity_configuration(leaf),
            encode_entity_statement(statement),
            encode_entity_configuration(anchor),
        ]
    }

    /// Section 1.2: Entity Identifiers use `https`; a chain with an `http` one is refused unless
    /// `http` is allowed.
    #[test]
    fn try_new_refuses_http_entity_identifiers() {
        let leaf_url = EntityId::parse("http://leaf.example.test").unwrap();
        let anchor_url = EntityId::parse("https://anchor.example.test").unwrap();
        let chain = unchecked_chain(
            &build_entity_configuration(&leaf_url, Some(vec![anchor_url.clone()]), None),
            &build_subordinate_statement(&anchor_url, &leaf_url),
            &build_entity_configuration(&anchor_url, None, None),
        );

        let error = TrustChain::try_new(chain.clone(), &[]).unwrap_err();
        assert!(matches!(error, FederationError::TrustChainValidation(_)), "{error:?}");
        assert!(error.to_string().contains("only https is allowed"), "{error}");
        TrustChain::verify(chain, &[], true).expect("http is allowed");
    }

    /// Section 5.1.1: federation endpoints use `https`. A leaf's `http` endpoint is refused even
    /// when a Superior's policy replaces it, as are `http` endpoints in a Superior's statement and
    /// in the Trust Anchor's configuration.
    #[test]
    fn try_new_refuses_http_federation_endpoints_before_any_policy() {
        let leaf_url = EntityId::parse("https://leaf.example.test").unwrap();
        let anchor_url = EntityId::parse("https://anchor.example.test").unwrap();
        let http_endpoint = Url::parse("http://leaf.example.test/fetch").unwrap();
        let https_endpoint = Url::parse("https://leaf.example.test/fetch").unwrap();

        let mut replacing = build_subordinate_statement(&anchor_url, &leaf_url);
        replacing.metadata_policy = Some(
            serde_json::from_value(serde_json::json!({
                "federation_entity": { "federation_fetch_endpoint": { "value": https_endpoint.as_str() } }
            }))
            .unwrap(),
        );
        let mut stating = build_subordinate_statement(&anchor_url, &leaf_url);
        stating.metadata = Some(build_federation_metadata(http_endpoint.clone()).try_into().unwrap());

        let leaf_with = |endpoint: &Url| {
            build_entity_configuration(&leaf_url, Some(vec![anchor_url.clone()]), Some(endpoint.clone()))
        };
        let anchor_with = |endpoint: Option<&Url>| build_entity_configuration(&anchor_url, None, endpoint.cloned());

        for (case, chain) in [
            (
                "leaf, replaced by policy",
                unchecked_chain(&leaf_with(&http_endpoint), &replacing, &anchor_with(None)),
            ),
            (
                "superior's metadata",
                unchecked_chain(&leaf_with(&https_endpoint), &stating, &anchor_with(None)),
            ),
            (
                "trust anchor",
                unchecked_chain(
                    &leaf_with(&https_endpoint),
                    &build_subordinate_statement(&anchor_url, &leaf_url),
                    &anchor_with(Some(&http_endpoint)),
                ),
            ),
        ] {
            let error = TrustChain::try_new(chain.clone(), &[]).unwrap_err();
            assert!(
                matches!(error, FederationError::TrustChainValidation(_)),
                "{case}: {error:?}"
            );
            assert!(
                error.to_string().contains("federation_fetch_endpoint"),
                "{case}: {error}"
            );
            TrustChain::verify(chain, &[], true).unwrap_or_else(|error| panic!("{case}: {error}"));
        }

        // The same chain with an `https` endpoint passes.
        TrustChain::try_new(
            unchecked_chain(
                &leaf_with(&https_endpoint),
                &replacing,
                &anchor_with(Some(&https_endpoint)),
            ),
            &[],
        )
        .unwrap();
    }
}
