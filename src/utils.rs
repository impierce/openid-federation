//! Utility functions for OpenID Federation operations.

use crate::{
    EndpointError, EntityConfiguration, EntityId, ErrorResponse, FederationError, FederationResult,
    SubordinateStatement, TrustChain,
};
use reqwest::Client;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};
use url::Url;

use async_trait::async_trait;

/// Trait for HTTP clients used in federation operations.
///
/// This trait abstracts the HTTP layer to allow consumers to provide their own
/// HTTP client implementation (e.g., alternative HTTP libraries, mock clients for testing).
#[async_trait]
pub trait HttpClient: Send + Sync {
    /// Send a `GET` request to `url` and return the response, whatever its status.
    ///
    /// Return an error when no response arrived (a network failure, for example). An
    /// implementation may also return an error when the body of a 2xx response cannot be read;
    /// [`ReqwestHttpClient`] does, and returns an empty body for an unreadable error response.
    /// [`FederationClient`] turns a status other than 2xx into [`FederationError::Endpoint`],
    /// reading the error response of OpenID Federation 1.0,
    /// [Section 8.9](https://openid.net/specs/openid-federation-1_0.html#section-8.9), from the
    /// body.
    ///
    /// [`FederationClient`] passes only `https` URLs unless it
    /// [allows `http`](FederationClient::allow_insecure_http). An implementation that follows
    /// redirects must not follow one from `https` to another scheme, as [`ReqwestHttpClient::new`]
    /// does not.
    ///
    /// Reference: OpenID Federation 1.0 - Section 8 Federation Endpoints
    /// (<https://openid.net/specs/openid-federation-1_0.html#section-8>)
    async fn get(&self, url: Url) -> FederationResult<HttpResponse>;
}

/// A response as an [`HttpClient`] received it.
///
/// Reference: OpenID Federation 1.0 - Section 8 Federation Endpoints
/// (<https://openid.net/specs/openid-federation-1_0.html#section-8>)
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HttpResponse {
    /// The HTTP status code.
    pub status: u16,
    /// The value of the `Content-Type` header, if the response had one.
    pub content_type: Option<String>,
    /// The response body.
    pub body: String,
}

impl HttpResponse {
    /// A response with the given status, content type and body.
    ///
    /// Reference: OpenID Federation 1.0 - Section 8 Federation Endpoints
    /// (<https://openid.net/specs/openid-federation-1_0.html#section-8>)
    pub fn new(status: u16, content_type: Option<String>, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type,
            body: body.into(),
        }
    }

    /// Whether the status is 2xx.
    ///
    /// Reference: OpenID Federation 1.0 - Section 8 Federation Endpoints
    /// (<https://openid.net/specs/openid-federation-1_0.html#section-8>)
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The body of a 2xx response, or [`FederationError::Endpoint`] for any other status, with
    /// the error response the body carries if it is one (Section 8.9).
    ///
    /// The error response is read from the body whatever the content type, since Section 8.9
    /// only says the content type SHOULD be `application/json`.
    ///
    /// Reference: OpenID Federation 1.0 - Section 8.9 Error Responses
    /// (<https://openid.net/specs/openid-federation-1_0.html#section-8.9>)
    pub fn into_success_body(self, url: Url) -> FederationResult<String> {
        if self.is_success() {
            return Ok(self.body);
        }
        Err(EndpointError {
            url,
            status: self.status,
            response: serde_json::from_str::<ErrorResponse>(&self.body).ok(),
        }
        .into())
    }
}

/// Default HTTP client implementation using `reqwest`.
///
/// The body of a response with a status other than 2xx is read up to 64 KiB; a longer body, or
/// one that cannot be read, is returned empty, so [`FederationClient`] still reports the status.
///
/// [`ReqwestHttpClient::new`] gives every request a deadline of 30 seconds, from connecting until
/// the body is read, so a federation entity that stops sending cannot hold a fetch forever. It
/// follows up to 10 redirects, never one from `https` to another scheme.
pub struct ReqwestHttpClient {
    client: Client,
    timeout: Option<std::time::Duration>,
}

/// The most redirects [`ReqwestHttpClient::new`] follows, as `reqwest`'s default policy does.
const MAX_REDIRECTS: usize = 10;

/// Follows up to [`MAX_REDIRECTS`] redirects, and one to a scheme other than `https` only when the
/// request started over that scheme: a fetch that started over `https` is never downgraded.
fn no_downgrade_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        let original = attempt.previous().first();
        if attempt.previous().len() > MAX_REDIRECTS {
            attempt.error(format!("more than {MAX_REDIRECTS} redirects"))
        } else if follows_redirect(original, attempt.url()) {
            attempt.follow()
        } else {
            let error = format!("refusing to follow a redirect from https to {}", attempt.url());
            attempt.error(error)
        }
    })
}

/// Whether a request that started at `original` may be redirected to `next`: always to `https`,
/// and to another scheme only when the request started over it.
fn follows_redirect(original: Option<&Url>, next: &Url) -> bool {
    next.scheme() == "https" || original.is_some_and(|original| original.scheme() == next.scheme())
}

/// The deadline [`ReqwestHttpClient::new`] gives every request.
const DEFAULT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

impl ReqwestHttpClient {
    /// Create a new `ReqwestHttpClient` with a deadline of 30 seconds per request, body
    /// included, that follows no redirect from `https` to another scheme.
    ///
    /// # Panics
    ///
    /// When the TLS backend cannot be initialized, as [`Client::new`] does.
    pub fn new() -> Self {
        let client = Client::builder()
            .redirect(no_downgrade_redirect_policy())
            .build()
            .expect("the TLS backend initializes, as for Client::new");
        Self {
            client,
            timeout: Some(DEFAULT_TIMEOUT),
        }
    }

    /// Create a `ReqwestHttpClient` with a custom `reqwest::Client`. The client's own timeouts
    /// and redirect policy apply; no deadline is added unless
    /// [`with_timeout`](Self::with_timeout) sets one. Its redirect policy must not follow a
    /// redirect from `https` to another scheme, see [`HttpClient::get`].
    pub fn with_client(client: Client) -> Self {
        Self { client, timeout: None }
    }

    /// Give every request a deadline of `timeout`, from connecting until the body is read.
    pub fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
}

impl Default for ReqwestHttpClient {
    fn default() -> Self {
        Self::new()
    }
}

/// The most bytes [`ReqwestHttpClient`] reads from the body of a response with a status other
/// than 2xx. An error response (Section 8.9) is a short JSON object; a longer body is discarded.
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Reads the body of a response with a status other than 2xx, at most [`MAX_ERROR_BODY_BYTES`].
/// A longer body, or one that fails to read (a truncated body, for example), yields an empty
/// body, so the caller still reports the status. A truncated prefix is never returned, since it
/// could still parse as an error response.
async fn read_error_body(response: &mut reqwest::Response) -> String {
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if body.len() + chunk.len() <= MAX_ERROR_BODY_BYTES => body.extend_from_slice(&chunk),
            Ok(Some(_)) | Err(_) => return String::new(),
            Ok(None) => return String::from_utf8_lossy(&body).into_owned(),
        }
    }
}

#[async_trait]
impl HttpClient for ReqwestHttpClient {
    async fn get(&self, url: Url) -> FederationResult<HttpResponse> {
        let mut request = self.client.get(url);
        if let Some(timeout) = self.timeout {
            request = request.timeout(timeout);
        }
        let mut response = request.send().await?;
        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let body = if (200..300).contains(&status) {
            response.text().await?
        } else {
            read_error_body(&mut response).await
        };
        Ok(HttpResponse::new(status, content_type, body))
    }
}

/// Result of best-effort trust chain discovery, see
/// [`FederationClient::discover_all_trust_chains_with_failures`].
#[derive(Debug, Default)]
pub struct TrustChainDiscovery {
    /// Every authenticated trust chain that was found.
    pub chains: Vec<TrustChain>,
    /// Every branch that was skipped because it could not be resolved or authenticated.
    pub failures: Vec<TrustChainDiscoveryFailure>,
}

/// A branch skipped during best-effort trust chain discovery.
#[derive(Debug)]
pub struct TrustChainDiscoveryFailure {
    /// The entity that was being resolved when the branch failed: a superior whose configuration
    /// or subordinate statement could not be resolved, or the trust anchor of a chain that failed
    /// validation.
    pub entity_id: EntityId,
    /// Why the branch was skipped. Its message, or an error response's description, keeps the
    /// first and last 512 bytes; an error response's code is kept as sent, or the error response
    /// dropped when its code is longer than 1 KiB. A `Jwt`, `Serialization`, `Http`, `Signing` or
    /// `Store` error that a later path meets in the discovery's cache, or whose message is longer
    /// than 1 KiB, is reported as [`FederationError::EntityResolution`] with its message.
    pub error: FederationError,
}

/// HTTP client for federation operations.
///
/// This client can be instantiated with any implementation of [`HttpClient`],
/// allowing for flexibility in HTTP layer implementation (e.g., testing with mocks,
/// using alternative HTTP libraries).
///
/// The client understands no extension claims unless told so with
/// [`with_understood_claims`](Self::with_understood_claims), so a statement that lists one in
/// `crit` fails verification (Section 13.4).
///
/// The client fetches only `https` URLs, and every Trust Chain it builds must use `https`
/// Entity Identifiers and federation endpoints, unless
/// [`allow_insecure_http`](Self::allow_insecure_http) permits `http` as well.
#[derive(Clone)]
pub struct FederationClient {
    http_client: Arc<dyn HttpClient>,
    understood_claims: Vec<String>,
    allow_insecure_http: bool,
}

impl FederationClient {
    /// Create a new federation client with the default `reqwest`-backed HTTP client.
    pub fn new() -> Self {
        Self::with_boxed_http_client(Arc::new(ReqwestHttpClient::new()))
    }

    /// Create a federation client with a custom HTTP client implementation.
    pub fn with_http_client<C: HttpClient + 'static>(client: C) -> Self {
        Self::with_boxed_http_client(Arc::new(client))
    }

    /// Create a federation client with a boxed HTTP client.
    ///
    /// This is useful when you have a trait object or need to store multiple client types.
    pub fn with_boxed_http_client(client: Arc<dyn HttpClient>) -> Self {
        Self {
            http_client: client,
            understood_claims: Vec::new(),
            allow_insecure_http: false,
        }
    }

    /// Permit `http` wherever the client otherwise requires `https`: in the URLs it fetches, and
    /// in the Entity Identifiers, federation endpoints and Resolved Metadata locations of the
    /// Trust Chains it builds.
    ///
    /// OpenID Federation 1.0 requires `https` for both, so only use this for tests and local
    /// development, never against a real federation.
    ///
    /// Reference: OpenID Federation 1.0 - Section 1.2 Terminology (Entity Identifier) and
    /// Section 5.1.1 Federation Entity
    /// (<https://openid.net/specs/openid-federation-1_0.html#section-5.1.1>)
    #[must_use]
    pub fn allow_insecure_http(mut self) -> Self {
        self.allow_insecure_http = true;
        self
    }

    /// The extension claims the application understands and processes, which a statement may
    /// then list in `crit`. Every statement the client verifies is checked against them, as
    /// [`TrustChain::try_new`] does.
    ///
    /// Reference: OpenID Federation 1.0 - Section 13.4 "crit" (Critical) Claim
    /// (<https://openid.net/specs/openid-federation-1_0.html#section-13.4>)
    #[must_use]
    pub fn with_understood_claims<I, S>(mut self, claims: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.understood_claims = claims.into_iter().map(Into::into).collect();
        self
    }

    /// [`with_understood_claims`](Self::with_understood_claims) as the slice the verifiers take.
    pub(crate) fn understood_claims(&self) -> Vec<&str> {
        self.understood_claims.iter().map(String::as_str).collect()
    }

    /// Fetch an entity configuration from the well-known endpoint.
    ///
    /// Reference: OpenID Federation 1.0 - Section 9 Obtaining Federation Entity Configuration Information
    /// <https://openid.net/specs/openid-federation-1_0.html#name-obtaining-federation-entity->
    pub async fn fetch_entity_configuration(&self, entity_id: &EntityId) -> FederationResult<String> {
        self.fetch_text(entity_id.entity_configuration_url()).await
    }

    /// `GET` `url` and return the body of a 2xx response, or [`FederationError::Endpoint`].
    ///
    /// Every request of the client goes through here, so this is where a URL that is not `https`
    /// is refused, see [`allow_insecure_http`](Self::allow_insecure_http).
    async fn fetch_text(&self, url: Url) -> FederationResult<String> {
        require_https(&url, self.allow_insecure_http)?;
        self.http_client.get(url.clone()).await?.into_success_body(url)
    }

    /// Fetch and authenticate the entity configuration of `entity_id`.
    ///
    /// Unlike [`FederationClient::fetch_entity_configuration`], which returns the raw response body,
    /// this verifies that the fetched document really is `entity_id`'s configuration: it must be
    /// structurally valid, have `iss` and `sub` equal to `entity_id`, and be self-signed with a key
    /// from its own `jwks` (see [`EntityConfiguration::from_verified_jwt`]). Discovery relies on
    /// this binding before following `authority_hints` or federation endpoints.
    ///
    /// # Returns
    /// The raw JWT together with the verified configuration.
    pub async fn resolve_entity_configuration(
        &self,
        entity_id: &EntityId,
    ) -> FederationResult<(String, EntityConfiguration)> {
        let jwt = self.fetch_entity_configuration(entity_id).await?;
        let config = EntityConfiguration::from_verified_jwt(&jwt, entity_id, &self.understood_claims())?;
        Ok((jwt, config))
    }

    /// Fetch and authenticate the subordinate statement that `superior` issues about `subject`.
    ///
    /// The statement is fetched from the superior's `federation_fetch_endpoint` and verified with
    /// [`SubordinateStatement::from_verified_jwt`] against `superior_keys`, which must be keys
    /// already authenticated for the superior. During discovery those are the keys from the
    /// superior's verified entity configuration; [`TrustChain::try_new`] later re-verifies the
    /// whole chain with keys endorsed from the trust anchor downwards.
    async fn resolve_subordinate_statement(
        &self,
        superior: &EntityId,
        superior_keys: &crate::JwkSet,
        federation_fetch_endpoint: &Url,
        subject: &EntityId,
    ) -> FederationResult<(String, SubordinateStatement)> {
        let jwt = self
            .fetch_subordinate_statement(federation_fetch_endpoint, subject)
            .await?;
        let statement =
            SubordinateStatement::from_verified_jwt(&jwt, superior, subject, superior_keys, &self.understood_claims())?;
        Ok((jwt, statement))
    }

    /// Fetch an subordinate statement from a federation fetch endpoint.
    ///
    /// Reference: OpenID Federation 1.0 - Section 8.1 Fetching a Subordinate Statement
    /// <https://openid.net/specs/openid-federation-1_0.html#name-fetching-a-subordinate-sta>
    pub async fn fetch_subordinate_statement(
        &self,
        federation_fetch_endpoint: &Url,
        subject: &EntityId,
    ) -> FederationResult<String> {
        let mut url = federation_fetch_endpoint.clone();
        url.query_pairs_mut().append_pair("sub", subject.as_str());

        self.fetch_text(url).await
    }

    /// Discover a trust chain from a leaf entity to a trusted anchor.
    ///
    /// This method implements Section 10.1 of OpenID Federation 1.0: fetching entity statements
    /// to establish a trust chain. It performs a single-path discovery by:
    /// 1. Fetching the leaf entity's configuration
    /// 2. Extracting authority hints (immediate superiors)
    /// 3. For each superior, fetching their configuration and subordinate statement
    /// 4. Recursively discovering superiors until reaching a trusted anchor
    ///
    /// A superior whose path fails, including a path whose chain fails [`TrustChain::try_new`]
    /// because its metadata does not resolve, is skipped for the next authority hint.
    ///
    /// # Arguments
    /// * `start_entity_id` - Starting entity for discovery.
    /// * `trusted_anchors` - Optional set of trusted anchor entity IDs (federation roots).
    ///   If `None`, trusted anchors are read from the starting entity configuration's
    ///   `trust_anchor_hints`.
    ///
    /// # Returns
    /// A `TrustChain` containing JWTs from leaf to trusted anchor, or an error if:
    /// - No path can be found to a trusted anchor
    /// - Authority hints are missing or empty
    /// - Required endpoints are unavailable
    /// - HTTP requests fail
    /// - Loop detection identifies a cycle
    /// - Discovery tries 256 Superiors, or a path reaches 32 Superiors, without finding a chain
    ///
    /// The error names why each path failed, keeping the start and end of each failure.
    ///
    /// Reference: OpenID Federation 1.0 - Section 10.1
    /// <https://openid.net/specs/openid-federation-1_0.html#name-fetching-entity-statement>
    pub async fn discover_trust_chain(
        &self,
        start_entity_id: &EntityId,
        trusted_anchors: Option<&[EntityId]>,
    ) -> FederationResult<TrustChain> {
        let start = self.resolve_entity_configuration(start_entity_id).await?;
        let start_entity_configuration = &start.1;

        let trusted_anchors: Vec<EntityId> = if let Some(trusted_anchors) = trusted_anchors {
            trusted_anchors.to_vec()
        } else {
            let trust_anchor_hints = start_entity_configuration.trust_anchor_hints.clone().ok_or_else(|| {
                FederationError::EntityResolution(
                    "starting entity configuration has no trust_anchor_hints and no trusted anchors were provided"
                        .to_string(),
                )
            })?;

            if trust_anchor_hints.is_empty() {
                return Err(FederationError::EntityResolution(
                    "starting entity configuration has empty trust_anchor_hints and no trusted anchors were provided"
                        .to_string(),
                ));
            }

            trust_anchor_hints
        };

        let mut search = DiscoverySearch::new(&trusted_anchors);
        search.configurations.insert(start_entity_id.clone(), Ok(start));
        self.discover_recursive(start_entity_id, &mut search)
            .await
            .map(|chain| *chain)
    }

    /// Discover every authenticated trust chain reachable from a starting entity.
    ///
    /// Every returned chain passed [`TrustChain::try_new`], and every entity configuration on it
    /// was fetched from, and is bound to, the entity identifier it claims. This method does not
    /// decide which trust anchors are trustworthy; callers must compare each chain's anchor
    /// (see [`TrustChain::trust_anchor_entity_id_and_configuration`]) against their own trust list.
    ///
    /// Unlike [`FederationClient::discover_trust_chain`], this method does not take a trusted-anchor
    /// list and does not read trusted anchors from the starting entity configuration. It walks every
    /// authority-hint branch it can resolve and returns all valid chains it finds.
    ///
    /// Every superior reached ends a chain, not only one without `authority_hints`: a Trust Anchor
    /// may have Superiors of its own when it also acts as an Intermediate Entity in another
    /// federation, so an entity with Superiors may still be the caller's Trust Anchor. A leaf below
    /// an Intermediate Entity below a Trust Anchor therefore yields two chains, one ending at each.
    ///
    /// Reference: OpenID Federation 1.0 - Section 4.1 Beginning and Ending Trust Chains
    /// <https://openid.net/specs/openid-federation-1_0.html#name-beginning-and-ending-trust->
    ///
    /// Branches that cannot be resolved or authenticated are skipped silently. Use
    /// [`FederationClient::discover_all_trust_chains_with_failures`] to learn which ones.
    ///
    /// One call fetches each Entity Configuration and Subordinate Statement once, and tries at most
    /// 256 Superiors, counting a Superior once on every path that tries it, and at most 32 on one
    /// path. Chains beyond these limits are not found. Every chain found is verified in full, so a
    /// statement on several chains is verified once for each.
    pub async fn discover_all_trust_chains(&self, start_entity_id: &EntityId) -> FederationResult<Vec<TrustChain>> {
        let discovery = self.discover_all_trust_chains_with_failures(start_entity_id).await?;

        if discovery.chains.is_empty() {
            return Err(FederationError::EntityResolution("No trust chains found".to_string()));
        }

        Ok(discovery.chains)
    }

    /// Discover every authenticated trust chain reachable from a starting entity, and report each
    /// branch it tried and had to skip.
    ///
    /// Walks the same branches and returns the same chains as
    /// [`FederationClient::discover_all_trust_chains`]. In addition, each branch it tried and had
    /// to skip is recorded as a [`TrustChainDiscoveryFailure`]: a superior whose configuration,
    /// federation fetch endpoint or subordinate statement could not be resolved, a loop, a found
    /// chain that failed [`TrustChain::try_new`], or a path stopped at 32 Superiors. This lets callers tell an entity without trust chains from
    /// one whose superiors could not be reached.
    ///
    /// Once 256 Superiors were tried, counting a Superior once on every path that tries it,
    /// discovery tries no further one and records a single failure that names the first Superior
    /// it did not try; the Superiors after it are not listed. The chains and failures found until
    /// then are returned.
    ///
    /// # Returns
    /// The discovered chains and failures, which may both be empty. Fails only if the starting
    /// entity's own configuration cannot be resolved.
    pub async fn discover_all_trust_chains_with_failures(
        &self,
        start_entity_id: &EntityId,
    ) -> FederationResult<TrustChainDiscovery> {
        let mut discovery = TrustChainDiscovery::default();
        let mut search = DiscoverySearch::new(&[]);

        self.discover_all_recursive(start_entity_id, &mut search, &mut discovery)
            .await?;

        Ok(discovery)
    }

    /// Recursively discover one anchored trust chain by traversing superiors.
    ///
    /// Returns the first chain that reaches a trusted anchor and passes [`TrustChain::try_new`].
    /// A superior that cannot be resolved, or whose path ends in a chain that does not verify or
    /// whose metadata does not resolve, is skipped for the next authority hint.
    ///
    /// Keep this function separate from `discover_all_recursive`: anchored discovery stops at the
    /// first valid chain and reports why every other path failed, while the all-chains variant
    /// walks every branch and records each failure.
    ///
    /// The chain is boxed, so that every level of the recursion moves a pointer rather than the
    /// chain, which keeps the stack of one level small.
    fn discover_recursive<'a>(
        &'a self,
        entity_id: &'a EntityId,
        search: &'a mut DiscoverySearch<'_>,
    ) -> Pin<Box<dyn Future<Output = FederationResult<Box<TrustChain>>> + Send + 'a>> {
        Box::pin(async move {
            if search.visited.contains(entity_id) {
                return Err(FederationError::EntityResolution(format!(
                    "Loop detected in trust chain discovery at entity: {}",
                    entity_id
                )));
            }
            search.visited.insert(entity_id.clone());
            let entry_len = search.chain.len();

            let result = self.discover_from(entity_id, search).await;

            // Backtrack, so that a sibling path may pass through this entity again.
            search.chain.truncate(entry_len);
            search.visited.remove(entity_id);
            result
        })
    }

    /// The body of `discover_recursive` for `entity_id`, which the caller marked as visited.
    async fn discover_from(
        &self,
        entity_id: &EntityId,
        search: &mut DiscoverySearch<'_>,
    ) -> FederationResult<Box<TrustChain>> {
        let (subject_id, authority_hints) = match self.anchored_step(entity_id, search).await? {
            AnchoredStep::Anchor(trust_chain) => return Ok(trust_chain),
            AnchoredStep::Superiors {
                subject_id,
                authority_hints,
            } => (subject_id, authority_hints),
        };
        let subject_id = &subject_id;

        let mut failures: Vec<String> = Vec::new();
        let mut tried: HashSet<&EntityId> = HashSet::new();
        for superior_id in authority_hints.iter() {
            // A Superior listed twice would fail again just as it did the first time.
            if !tried.insert(superior_id) {
                continue;
            }
            // Paths that meet again at a Superior each continue above it, so their number may grow
            // with every Superior that several paths share, and an entity may list any number of
            // hints. Every try is charged before its fetches, and once the budget is spent no
            // sibling is tried either; the error still names every path tried so far.
            if search.tries_left == 0 {
                failures.push(superior_tries_spent());
                break;
            }
            search.tries_left -= 1;

            let subordinate_jwt = match self.superior_statement(superior_id, subject_id, search).await {
                Ok(jwt) => jwt,
                Err(failure) => {
                    failures.push(bounded_failure(failure.describe(superior_id)));
                    continue;
                }
            };

            let rollback_len = search.chain.len();
            search.chain.push(subordinate_jwt);

            match self.discover_recursive(superior_id, search).await {
                Ok(trust_chain) => return Ok(trust_chain),
                Err(err) => {
                    failures.push(bounded_failure(format!("path through {}: {}", superior_id, err)));
                    search.chain.truncate(rollback_len);
                }
            }
        }

        Err(FederationError::EntityResolution(format!(
            "No superior for {} could establish a path to a trusted anchor: [{}]",
            entity_id,
            failures.join("; ")
        )))
    }

    /// Ends the path at `entity_id` if it is a trusted anchor, else names the Superiors to try.
    ///
    /// Kept out of `discover_from`, which stays on the stack while discovery recurses, like
    /// `superior_statement`.
    async fn anchored_step(
        &self,
        entity_id: &EntityId,
        search: &mut DiscoverySearch<'_>,
    ) -> FederationResult<AnchoredStep> {
        // Binds the fetched document to `entity_id`, so that a trusted anchor's entry in the
        // chain is really the configuration served by (and self-signed by) that anchor.
        let (config_jwt, config) = self.cached_entity_configuration(entity_id, search).await?;
        let is_root = search.chain.is_empty();
        let is_trusted_anchor = search.trusted_anchors.contains(entity_id);
        if is_root || is_trusted_anchor {
            search.chain.push(config_jwt);
        }

        if is_trusted_anchor {
            return TrustChain::verify(
                search.chain.clone(),
                &self.understood_claims(),
                self.allow_insecure_http,
            )
            .map(|trust_chain| AnchoredStep::Anchor(Box::new(trust_chain)));
        }

        let authority_hints = config
            .authority_hints
            .ok_or_else(|| FederationError::EntityResolution(format!("Entity {} has no authority hints", entity_id)))?;

        if authority_hints.is_empty() {
            return Err(FederationError::EntityResolution(format!(
                "Entity {} has empty authority hints",
                entity_id
            )));
        }

        // Every entity on the path, `entity_id` included, is in `visited`, so a Superior of
        // `entity_id` would be the path's next Superior. Each one deepens the recursion.
        if search.visited.len() > MAX_PATH_SUPERIORS {
            return Err(FederationError::EntityResolution(path_too_long()));
        }

        Ok(AnchoredStep::Superiors {
            // Superiors are asked about the entity under the identifier it publishes, which may
            // be spelled differently from `entity_id`, e.g. from an authority hint with a
            // trailing `/`.
            subject_id: config.claims.sub,
            authority_hints,
        })
    }

    /// The subordinate statement `superior_id` publishes about `subject_id`, or why it could
    /// not be resolved.
    ///
    /// Kept out of `discover_from` and `discover_all_from`, which stay on the stack while
    /// discovery recurses above `superior_id`, so that the stack of one recursion level stays
    /// small.
    async fn superior_statement(
        &self,
        superior_id: &EntityId,
        subject_id: &EntityId,
        search: &mut DiscoverySearch<'_>,
    ) -> Result<String, SuperiorFailure> {
        let (_, superior_config) = self
            .cached_entity_configuration(superior_id, search)
            .await
            .map_err(SuperiorFailure::Configuration)?;

        let fetch_endpoint = superior_config
            .metadata
            .as_ref()
            .and_then(|m| m.federation_entity())
            .and_then(|f| f.federation_fetch_endpoint.clone())
            .ok_or(SuperiorFailure::NoFetchEndpoint)?;

        self.cached_subordinate_statement(superior_id, &superior_config.jwks, &fetch_endpoint, subject_id, search)
            .await
            .map_err(|error| SuperiorFailure::Statement { fetch_endpoint, error })
    }

    /// [`resolve_entity_configuration`](Self::resolve_entity_configuration), once per entity in
    /// one discovery. A later lookup of a failed entity gets a copy of the error, see
    /// [`cached_error`].
    async fn cached_entity_configuration(
        &self,
        entity_id: &EntityId,
        search: &mut DiscoverySearch<'_>,
    ) -> FederationResult<(String, EntityConfiguration)> {
        if let Some(cached) = search.configurations.get(entity_id) {
            return copy_result(cached);
        }
        let result = self.resolve_entity_configuration(entity_id).await;
        search.configurations.insert(
            entity_id.clone(),
            result.as_ref().map(Clone::clone).map_err(cached_error),
        );
        result
    }

    /// [`resolve_subordinate_statement`](Self::resolve_subordinate_statement), once per Superior
    /// and subject in one discovery, with the errors of later lookups as in
    /// [`cached_entity_configuration`](Self::cached_entity_configuration).
    async fn cached_subordinate_statement(
        &self,
        superior: &EntityId,
        superior_keys: &crate::JwkSet,
        federation_fetch_endpoint: &Url,
        subject: &EntityId,
        search: &mut DiscoverySearch<'_>,
    ) -> FederationResult<String> {
        let key = (superior.clone(), subject.clone());
        if let Some(cached) = search.statements.get(&key) {
            return copy_result(cached);
        }
        let result = self
            .resolve_subordinate_statement(superior, superior_keys, federation_fetch_endpoint, subject)
            .await
            .map(|(jwt, _)| jwt);
        search
            .statements
            .insert(key, result.as_ref().map(Clone::clone).map_err(cached_error));
        result
    }

    /// Recursively discover all authenticated trust chains by traversing every superior branch.
    ///
    /// Keep this function separate from `discover_recursive`: all-chains discovery is
    /// intentionally best-effort and continues exploring siblings when one branch fails,
    /// recording the failure in `discovery`, while anchored discovery stops at the first chain
    /// that verifies. Both share the fetch cache and the budget of `DiscoverySearch`.
    ///
    /// Returns an error only if `entity_id` itself cannot be resolved, closes a loop or has
    /// Superiors beyond [`MAX_PATH_SUPERIORS`]; the caller records that as a failure of its
    /// branch.
    fn discover_all_recursive<'a>(
        &'a self,
        entity_id: &'a EntityId,
        search: &'a mut DiscoverySearch<'_>,
        discovery: &'a mut TrustChainDiscovery,
    ) -> Pin<Box<dyn Future<Output = FederationResult<()>> + Send + 'a>> {
        Box::pin(async move {
            if search.visited.contains(entity_id) {
                return Err(FederationError::EntityResolution(format!(
                    "Loop detected in trust chain discovery at entity: {}",
                    entity_id
                )));
            }
            search.visited.insert(entity_id.clone());
            let entry_len = search.chain.len();

            let result = self.discover_all_from(entity_id, search, discovery).await;

            // Backtrack, so that a sibling path may pass through this entity again.
            search.chain.truncate(entry_len);
            search.visited.remove(entity_id);
            result
        })
    }

    /// The body of `discover_all_recursive` for `entity_id`, which the caller marked as visited.
    async fn discover_all_from(
        &self,
        entity_id: &EntityId,
        search: &mut DiscoverySearch<'_>,
        discovery: &mut TrustChainDiscovery,
    ) -> FederationResult<()> {
        let Some((subject_id, authority_hints)) = self.all_chains_step(entity_id, search, discovery).await? else {
            return Ok(());
        };
        let subject_id = &subject_id;

        let mut tried: HashSet<&EntityId> = HashSet::new();
        for superior_id in authority_hints.iter() {
            // A Superior listed twice would yield the same chains and failures again.
            if !tried.insert(superior_id) {
                continue;
            }
            let skip = |error| TrustChainDiscoveryFailure {
                entity_id: superior_id.clone(),
                error: bounded_error(error),
            };

            // As in anchored discovery, every try is charged before its fetches. Once the budget
            // is spent no Superior is tried on any path, and the first that is not tried records
            // why.
            if search.tries_left == 0 {
                if !search.tries_spent_recorded {
                    search.tries_spent_recorded = true;
                    discovery
                        .failures
                        .push(skip(FederationError::EntityResolution(superior_tries_spent())));
                }
                break;
            }
            search.tries_left -= 1;

            let subordinate_jwt = match self.superior_statement(superior_id, subject_id, search).await {
                Ok(jwt) => jwt,
                Err(failure) => {
                    discovery.failures.push(skip(failure.into_error(superior_id)));
                    continue;
                }
            };

            let rollback_len = search.chain.len();
            search.chain.push(subordinate_jwt);
            let branch_result = self.discover_all_recursive(superior_id, search, discovery).await;
            // Remove the subordinate statement that was added for this branch.
            search.chain.truncate(rollback_len);

            if let Err(err) = branch_result {
                discovery.failures.push(skip(err));
            }
        }

        Ok(())
    }

    /// Ends a chain at `entity_id`, unless it is the starting entity, and names the identifier
    /// its Superiors are asked about and the Superiors to try next, if it has any.
    ///
    /// Kept out of `discover_all_from`, which stays on the stack while discovery recurses, like
    /// `superior_statement`.
    async fn all_chains_step(
        &self,
        entity_id: &EntityId,
        search: &mut DiscoverySearch<'_>,
        discovery: &mut TrustChainDiscovery,
    ) -> FederationResult<Option<(EntityId, Vec<EntityId>)>> {
        // Binds the fetched document to `entity_id`; a terminal configuration that claims another
        // entity's identity is rejected here instead of becoming a chain's anchor.
        let (config_jwt, config) = self.cached_entity_configuration(entity_id, search).await?;

        if search.chain.is_empty() {
            search.chain.push(config_jwt);
        } else {
            // Every superior ends a chain, not only one without superiors of its own: a Trust
            // Anchor may also act as an Intermediate Entity in another federation (Section 4.1),
            // and which anchors to trust is the caller's decision.
            let mut trust_chain = search.chain.clone();
            trust_chain.push(config_jwt);
            match TrustChain::verify(trust_chain, &self.understood_claims(), self.allow_insecure_http) {
                Ok(trust_chain) => discovery.chains.push(trust_chain),
                Err(error) => discovery.failures.push(TrustChainDiscoveryFailure {
                    entity_id: entity_id.clone(),
                    error: bounded_error(error),
                }),
            }
        }

        let Some(authority_hints) = config.authority_hints.filter(|hints| !hints.is_empty()) else {
            return Ok(None);
        };

        // As in anchored discovery: `visited` holds the path, `entity_id` included.
        if search.visited.len() > MAX_PATH_SUPERIORS {
            return Err(FederationError::EntityResolution(path_too_long()));
        }

        // Superiors are asked about the entity under the identifier it publishes, which may be
        // spelled differently from `entity_id`, e.g. from an authority hint with a trailing `/`.
        Ok(Some((config.claims.sub, authority_hints)))
    }

    /// List entities from a federation list endpoint.
    ///
    /// Reference: OpenID Federation 1.0 - Section 8.3 Federation List Endpoint
    /// <https://openid.net/specs/openid-federation-1_0.html#name-federation-list-endpoint>
    pub async fn list_entities(&self, list_endpoint: &Url) -> FederationResult<Vec<EntityId>> {
        let response_text = self.fetch_text(list_endpoint.clone()).await?;
        let entity_list: Vec<String> = serde_json::from_str(&response_text)?;
        entity_list
            .into_iter()
            .map(|entity_id| EntityId::parse(&entity_id))
            .collect()
    }
}

impl Default for FederationClient {
    fn default() -> Self {
        Self::new()
    }
}

/// URL validation utilities.
pub struct UrlValidator;

impl UrlValidator {
    /// Validate that a URL is suitable for use as an entity identifier.
    ///
    /// Reference: OpenID Federation 1.0 - Section 2.1 Entity Identifier
    /// <https://openid.net/specs/openid-federation-1_0.html#name-entity-identifier>
    pub fn validate_entity_id(url: &Url) -> FederationResult<()> {
        // Entity ID must use HTTPS
        if url.scheme() != "https" {
            return Err(FederationError::Configuration(
                "Entity ID must use HTTPS scheme".to_string(),
            ));
        }

        // Entity ID must not have a fragment
        if url.fragment().is_some() {
            return Err(FederationError::Configuration(
                "Entity ID must not contain a fragment".to_string(),
            ));
        }

        // Entity ID must have a host
        if url.host().is_none() {
            return Err(FederationError::Configuration("Entity ID must have a host".to_string()));
        }

        Ok(())
    }

    /// Validate that a URL is suitable for use as a federation endpoint: it uses `https`, has a
    /// host and has no fragment.
    ///
    /// Reference: OpenID Federation 1.0 - Section 5.1.1 Federation Entity
    /// (<https://openid.net/specs/openid-federation-1_0.html#section-5.1.1>)
    pub fn validate_endpoint_url(url: &Url) -> FederationResult<()> {
        Self::check_endpoint_url(url, false)
    }

    /// [`validate_endpoint_url`](Self::validate_endpoint_url), accepting `http` as well when
    /// `allow_insecure_http` is set.
    pub(crate) fn check_endpoint_url(url: &Url, allow_insecure_http: bool) -> FederationResult<()> {
        // Endpoint must use HTTPS
        if !(url.scheme() == "https" || allow_insecure_http && url.scheme() == "http") {
            return Err(FederationError::Configuration(
                "Endpoint URL must use HTTPS scheme".to_string(),
            ));
        }

        // Endpoint must not have a fragment
        if url.fragment().is_some() {
            return Err(FederationError::Configuration(
                "Endpoint URL must not contain a fragment".to_string(),
            ));
        }

        // Endpoint must have a host
        if url.host().is_none() {
            return Err(FederationError::Configuration(
                "Endpoint URL must have a host".to_string(),
            ));
        }

        Ok(())
    }
}

/// Refuses `url` unless it uses `https`, or `http` while `allow_insecure_http` is set.
pub(crate) fn require_https(url: &Url, allow_insecure_http: bool) -> FederationResult<()> {
    match url.scheme() {
        "https" => Ok(()),
        "http" if allow_insecure_http => Ok(()),
        scheme => Err(FederationError::Configuration(format!(
            "{url} uses {scheme}, but only https is allowed"
        ))),
    }
}

/// The most Superiors one discovery, anchored or of all chains, tries, counting a Superior once on
/// every path that tries it. A try fetches at most a configuration and a subordinate statement, so
/// this bounds the requests of one discovery.
const MAX_SUPERIOR_TRIES: usize = 256;

/// The most Superiors on one path of a discovery, above the starting entity. Discovery recurses
/// once per Superior on the path, so this bounds the stack it needs.
const MAX_PATH_SUPERIORS: usize = 32;

/// The most bytes a discovery keeps of why one Superior failed. A failure may quote a fetched
/// document, such as a metadata value a policy refused, and a discovery records a failure for
/// every Superior tried.
const MAX_FAILURE_LEN: usize = 1024;

/// Why a Superior's subordinate statement about a subject could not be resolved.
enum SuperiorFailure {
    Configuration(FederationError),
    NoFetchEndpoint,
    Statement {
        fetch_endpoint: Url,
        error: FederationError,
    },
}

impl SuperiorFailure {
    /// The failure as anchored discovery's error names it.
    fn describe(self, superior_id: &EntityId) -> String {
        match self {
            Self::Configuration(error) => format!("superior {} configuration: {}", superior_id, error),
            Self::NoFetchEndpoint => format!("superior {} has no federation_fetch_endpoint", superior_id),
            Self::Statement { fetch_endpoint, error } => {
                format!(
                    "subordinate statement from {} via {}: {}",
                    superior_id, fetch_endpoint, error
                )
            }
        }
    }

    /// The failure as all-chains discovery records it.
    fn into_error(self, superior_id: &EntityId) -> FederationError {
        match self {
            Self::Configuration(error) | Self::Statement { error, .. } => error,
            Self::NoFetchEndpoint => {
                FederationError::EntityResolution(format!("Superior {} has no federation_fetch_endpoint", superior_id))
            }
        }
    }
}

/// Why a discovery stopped once [`MAX_SUPERIOR_TRIES`] were spent.
fn superior_tries_spent() -> String {
    format!("Trust chain discovery stopped after trying {MAX_SUPERIOR_TRIES} superiors")
}

/// Why a discovery stopped a path at [`MAX_PATH_SUPERIORS`].
fn path_too_long() -> String {
    format!("Trust chain discovery stopped at a path of {MAX_PATH_SUPERIORS} superiors")
}

/// `failure`, cut to its first and last [`MAX_FAILURE_LEN`] / 2 bytes at character boundaries.
/// The start names the Superior, and the end the innermost cause of a failed path.
fn bounded_failure(failure: String) -> String {
    if failure.len() <= MAX_FAILURE_LEN {
        return failure;
    }
    let mut head_end = MAX_FAILURE_LEN / 2;
    while !failure.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let mut tail_start = failure.len() - MAX_FAILURE_LEN / 2;
    while !failure.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    format!("{} … {}", &failure[..head_end], &failure[tail_start..])
}

/// The kind and message of `error`, for the kinds whose message is all they carry.
fn message_kind(error: &FederationError) -> Option<(ErrorKind, &str)> {
    use FederationError as E;
    let (kind, message): (ErrorKind, &String) = match error {
        E::InvalidSubordinateStatement(message) => (E::InvalidSubordinateStatement, message),
        E::TrustChainValidation(message) => (E::TrustChainValidation, message),
        E::EntityResolution(message) => (E::EntityResolution, message),
        E::MissingField(message) => (E::MissingField, message),
        E::InvalidMetadata(message) => (E::InvalidMetadata, message),
        E::InvalidTrustMark(message) => (E::InvalidTrustMark, message),
        E::Configuration(message) => (E::Configuration, message),
        E::InvalidJwtHeaderTyp(message) => (E::InvalidJwtHeaderTyp, message),
        _ => return None,
    };
    Some((kind, message))
}

/// A kind of [`FederationError`] that holds only a message.
type ErrorKind = fn(String) -> FederationError;

/// A copy of a cached fetch result: [`copy_error`] for a failure.
fn copy_result<T: Clone>(cached: &Result<T, FederationError>) -> FederationResult<T> {
    match cached {
        Ok(value) => Ok(value.clone()),
        Err(error) => Err(copy_error(error)),
    }
}

/// The copy of `error` the discovery cache keeps: [`copy_error`], [`bounded_error`].
fn cached_error(error: &FederationError) -> FederationError {
    bounded_error(copy_error(error))
}

/// A copy of `error`, of the same kind. `FederationError` cannot be cloned, since some kinds
/// wrap errors of other crates; those become [`FederationError::EntityResolution`] with their
/// message.
fn copy_error(error: &FederationError) -> FederationError {
    if let Some((kind, message)) = message_kind(error) {
        return kind(message.to_owned());
    }
    match error {
        FederationError::Url(error) => FederationError::Url(*error),
        FederationError::Endpoint(error) => FederationError::Endpoint(error.clone()),
        FederationError::TrustMarkRejected(rejection) => FederationError::TrustMarkRejected(rejection.clone()),
        other => FederationError::EntityResolution(other.to_string()),
    }
}

/// `error` with what it quotes of a fetched document cut as [`bounded_failure`] cuts a failure:
/// the message of a kind that carries only one, and an endpoint's error description. An
/// endpoint's error code is the server's machine-readable value and is never rewritten: an error
/// response whose code is too long is dropped, keeping the status. Any other kind whose message
/// is too long becomes [`FederationError::EntityResolution`] with that message cut, since it
/// cannot be cut in place.
fn bounded_error(error: FederationError) -> FederationError {
    if let Some((kind, message)) = message_kind(&error) {
        if message.len() <= MAX_FAILURE_LEN {
            return error;
        }
        return kind(bounded_failure(message.to_owned()));
    }
    match error {
        FederationError::Endpoint(mut endpoint) => {
            let code_too_long = endpoint.response.as_ref().is_some_and(
                |response| matches!(&response.error, crate::ErrorCode::Other(code) if code.len() > MAX_FAILURE_LEN),
            );
            if code_too_long {
                endpoint.response = None;
            }
            if let Some(response) = endpoint.response.as_mut() {
                response.error_description = bounded_failure(std::mem::take(&mut response.error_description));
            }
            FederationError::Endpoint(endpoint)
        }
        other => {
            let message = other.to_string();
            if message.len() <= MAX_FAILURE_LEN {
                other
            } else {
                FederationError::EntityResolution(bounded_failure(message))
            }
        }
    }
}

/// What anchored discovery does at one entity on its path.
enum AnchoredStep {
    /// The entity is a trusted anchor, and the path to it a verified Trust Chain.
    Anchor(Box<TrustChain>),
    /// The entity is not a trusted anchor; discovery tries its Superiors next.
    Superiors {
        /// The identifier the entity publishes, which its Superiors are asked about.
        subject_id: EntityId,
        authority_hints: Vec<EntityId>,
    },
}

/// The state of one discovery: the path being tried, and what was fetched, so that paths that meet
/// again at a Superior fetch and verify nothing twice.
struct DiscoverySearch<'a> {
    /// The Trust Anchors of an anchored discovery; empty for all-chains discovery.
    trusted_anchors: &'a [EntityId],
    visited: HashSet<EntityId>,
    chain: Vec<String>,
    configurations: HashMap<EntityId, Result<(String, EntityConfiguration), FederationError>>,
    statements: HashMap<(EntityId, EntityId), Result<String, FederationError>>,
    tries_left: usize,
    /// Whether all-chains discovery recorded that the budget was spent, which it does once.
    tries_spent_recorded: bool,
}

impl<'a> DiscoverySearch<'a> {
    fn new(trusted_anchors: &'a [EntityId]) -> Self {
        Self {
            trusted_anchors,
            visited: HashSet::new(),
            chain: Vec::new(),
            configurations: HashMap::new(),
            statements: HashMap::new(),
            tries_left: MAX_SUPERIOR_TRIES,
            tries_spent_recorded: false,
        }
    }
}

/// Get a timestamp that expires after the specified duration from now.
///
/// # Errors
///
/// [`FederationError::Configuration`] when the timestamp does not fit an `i64`.
pub fn expires_in(duration: Duration) -> FederationResult<i64> {
    OffsetDateTime::now_utc()
        .unix_timestamp()
        .checked_add(duration.whole_seconds())
        .ok_or_else(|| {
            FederationError::Configuration(format!("an expiry {duration} from now does not fit a Unix timestamp"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirects_never_leave_https() {
        let url = |url: &str| Url::parse(url).unwrap();
        let https = url("https://ta.example.org/fetch");
        let http = url("http://ta.example.org/fetch");
        assert!(follows_redirect(Some(&https), &url("https://other.example.org/fetch")));
        assert!(!follows_redirect(Some(&https), &http));
        assert!(!follows_redirect(Some(&https), &url("ftp://ta.example.org/fetch")));
        assert!(follows_redirect(Some(&http), &https));
        assert!(follows_redirect(Some(&http), &url("http://other.example.org/fetch")));
    }

    #[test]
    fn bounded_error_keeps_the_endpoint_error_code_as_sent() {
        let endpoint_error = |code: String, description: String| {
            FederationError::Endpoint(Box::new(EndpointError {
                url: Url::parse("https://ta.example.org/fetch").unwrap(),
                status: 400,
                response: Some(ErrorResponse::new(crate::ErrorCode::Other(code), description)),
            }))
        };

        let FederationError::Endpoint(kept) = bounded_error(endpoint_error("x".repeat(1024), "d".repeat(5000))) else {
            panic!("an endpoint error stays one");
        };
        let response = kept.response.expect("a code that fits is kept");
        assert_eq!(response.error, crate::ErrorCode::Other("x".repeat(1024)));
        assert!(response.error_description.len() < 1100);

        let FederationError::Endpoint(dropped) = bounded_error(endpoint_error("x".repeat(1025), "short".into())) else {
            panic!("an endpoint error stays one");
        };
        assert_eq!(dropped.status, 400);
        assert_eq!(dropped.response, None, "a code too long to keep is not rewritten");
    }

    #[test]
    fn bounded_error_bounds_kinds_that_wrap_other_errors() {
        let short = bounded_error(FederationError::Store(crate::StoreError::msg("unavailable")));
        assert!(matches!(short, FederationError::Store(_)), "{short:?}");

        let long = bounded_error(FederationError::Store(crate::StoreError::msg("s".repeat(5000))));
        let FederationError::EntityResolution(message) = long else {
            panic!("expected EntityResolution, got {long:?}");
        };
        assert!(message.len() < 1100, "{} bytes", message.len());
        assert!(message.contains(" … "));
    }

    #[test]
    fn bounded_failure_keeps_both_ends_at_character_boundaries() {
        let short = "path through x: refused".to_string();
        assert_eq!(bounded_failure(short.clone()), short);

        let failure = format!("start{}end", "é".repeat(1000));
        let bounded = bounded_failure(failure);
        assert!(
            bounded.len() <= MAX_FAILURE_LEN + " … ".len(),
            "{} bytes",
            bounded.len()
        );
        assert!(bounded.starts_with("startéé"), "{bounded}");
        assert!(bounded.ends_with("ééend"), "{bounded}");
        assert!(bounded.contains(" … "), "{bounded}");
    }

    #[test]
    fn expires_in_refuses_an_expiry_beyond_any_unix_timestamp() {
        let error = expires_in(Duration::MAX).unwrap_err();
        assert!(error.to_string().contains("does not fit a Unix timestamp"), "{error}");
    }

    fn well_known_url(entity_id: &str) -> String {
        EntityId::parse(entity_id)
            .unwrap()
            .entity_configuration_url()
            .to_string()
    }

    #[test]
    fn appends_the_well_known_path_to_a_host_only_entity_identifier() {
        assert_eq!(
            well_known_url("https://entity.example"),
            "https://entity.example/.well-known/openid-federation"
        );
    }

    #[test]
    fn keeps_the_path_of_an_entity_identifier() {
        assert_eq!(
            well_known_url("https://entity.example/federation"),
            "https://entity.example/federation/.well-known/openid-federation"
        );
    }

    #[test]
    fn removes_a_trailing_slash_before_appending_the_well_known_path() {
        assert_eq!(
            well_known_url("https://entity.example/federation/"),
            "https://entity.example/federation/.well-known/openid-federation"
        );
    }
}
