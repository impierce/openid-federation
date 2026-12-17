# Features

Everything `openid-federation` implements or plans to implement, in the order of the
[OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html) specification. The
architecture behind the list is in [`DESIGN.md`](DESIGN.md). Tick a row off in the pull request that
implements it; a planned row links to the GitHub issue that tracks it once one exists.

| Status | Meaning                                       |
| ------ | --------------------------------------------- |
| ✅     | Implemented on `main`, covered by tests        |
| 🚧     | In progress                                   |
| 📋     | Planned                                       |

## Entity Statements

| Feature                                                                                              | Status | Specification                                                                                                            | Issue |
| ---------------------------------------------------------------------------------------------------- | :----: | ------------------------------------------------------------------------------------------------------------------------ | ----- |
| `SubordinateStatement` and `EntityConfiguration`: data model, builders, serde                        |   ✅   | [Entity Statement](https://openid.net/specs/openid-federation-1_0.html#entity-statement)                           |       |
| Structural validation: `iss`/`sub` rules, `exp`, `nbf`, `iat` not in the future, non-empty `jwks`     |   ✅   | [Entity Statement Validation](https://openid.net/specs/openid-federation-1_0.html#ESValidation)     | #51   |
| Trust Mark entries: `trust_mark_type` matches the claim inside the Trust Mark JWT                     |   ✅   | [Entity Statement Validation](https://openid.net/specs/openid-federation-1_0.html#ESValidation)     |       |
| `from_verified_jwt`: identity binding and signature verification with endorsed keys                  |   ✅   | [Validating a Trust Chain](https://openid.net/specs/openid-federation-1_0.html#trust_chain_validation)           |       |
| Required `typ` header per artifact (`entity-statement+jwt`, `trust-mark+jwt`, …)                      |   ✅   | [Entity Statement](https://openid.net/specs/openid-federation-1_0.html#entity-statement)             |       |
| NumericDates as any JSON number, time checks with leeway done by the crate                           |   ✅   | [RFC 7519 §2](https://www.rfc-editor.org/rfc/rfc7519#section-2)                                                          |       |
| Signing Entity Configurations and Subordinate Statements with `typ` and `kid` (`sign`)               |   ✅   | [Entity Statement](https://openid.net/specs/openid-federation-1_0.html#section-3)                                        |       |
| `authority_hints` and `trust_anchor_hints` are never `[]` (`validate`)                               |   ✅   | [Entity Configurations](https://openid.net/specs/openid-federation-1_0.html#section-3.1.2)                               |       |
| Trust Anchor and Intermediate rules: hints, fetch and list endpoints (`validate_as_trust_anchor`, …) |   ✅   | [Entity Configurations](https://openid.net/specs/openid-federation-1_0.html#section-3.1.2)                               |       |
| Issuing Subordinate Statements (`SubordinateStatement::builder`): producer rules for `crit`, `metadata_policy_crit`, `source_endpoint` |   ✅   | [Subordinate Statements](https://openid.net/specs/openid-federation-1_0.html#section-3.1.3)                              | #35   |
| `crit`: reject statements whose critical claims the verifier does not understand (`understood_claims`, `FederationClient::with_understood_claims`), name a claim the specification defines, or are `[]` |   ✅   | [`crit` (Critical) Claim](https://openid.net/specs/openid-federation-1_0.html#section-13.4)                              | #51   |
| `metadata_policy_crit` across a Trust Chain (`resolve_metadata_policy`): reject a merged policy with critical operators the verifier does not understand |   ✅   | [Entity Statement Validation](https://openid.net/specs/openid-federation-1_0.html#ESValidation)     | #52   |
| Require `kid` in the JWT header and match it exactly against the issuer's `jwks` (`typ` is already required, see above) |   ✅   | [Entity Statement Validation](https://openid.net/specs/openid-federation-1_0.html#ESValidation)     | #51   |
| Separate error variant for invalid Entity Configurations (`InvalidSubordinateStatement` today)       |   📋   |                                                                                                                          |       |

## Metadata

| Feature                                                                                              | Status | Specification                                                                                                            | Issue |
| ---------------------------------------------------------------------------------------------------- | :----: | ------------------------------------------------------------------------------------------------------------------------ | ----- |
| `EntityType`: the six Entity Type Identifiers, spelled as the specification spells them               |   ✅   | [Entity Type Identifiers](https://openid.net/specs/openid-federation-1_0.html#entity_types)                         | #18   |
| `federation_entity` metadata: informational parameters, every endpoint, `*_auth_methods`, extensions |   ✅   | [Federation Entity](https://openid.net/specs/openid-federation-1_0.html#federation_entity)                               |       |
| `federation_entity` endpoints use `https` without fragment, checked when signing (`validate`)        |   ✅   | [Federation Entity](https://openid.net/specs/openid-federation-1_0.html#federation_entity)                               |       |
| `openid_provider`, `openid_relying_party`, `oauth_authorization_server` as typed structs             |   ✅   | [Metadata](https://openid.net/specs/openid-federation-1_0.html#metadata)                                           |       |
| Metadata parameters the typed structs have no field for kept in `additional` (Section 5.2 common parameters, registry parameters such as `scope` and `client_registration_types`); `issuer` kept as spelled; OP `jwks_uri` optional |   ✅   | [Common Metadata Parameters](https://openid.net/specs/openid-federation-1_0.html#section-5.2)                     | #87   |
| `oauth_resource` and `oauth_client` as typed structs (untyped JSON objects today)                     |   📋   | [Metadata](https://openid.net/specs/openid-federation-1_0.html#metadata)                                           |       |
| Metadata policy operators as a data type                                                             |   ✅   | [Metadata Policy](https://openid.net/specs/openid-federation-1_0.html#metadata_policy)                             |       |
| Validating a metadata policy (`validate_metadata_policy`, `PolicyOperators::validate`): operator values and combinations, additional operators kept, critical ones not understood refused |   ✅   | [Operators](https://openid.net/specs/openid-federation-1_0.html#section-6.1.3)                                         | #41   |
| Merging the metadata policies along a Trust Chain (`resolve_metadata_policy`): Trust Anchor to subject, each operator by its merge rule, a merged combination that is not allowed refused, unknown non-critical operators carried through |   ✅   | [Resolution](https://openid.net/specs/openid-federation-1_0.html#section-6.1.4.1)                             | #52   |
| Applying a metadata policy to metadata (`apply_metadata_policy`): operators in their order of application, `value: null` removes, `scope` as an array, absent parameters skip `subset_of` and `superset_of`, illegal Resolved Metadata refused |   ✅   | [Application](https://openid.net/specs/openid-federation-1_0.html#section-6.1.4.2)                             | #53   |
| Resolving the leaf's metadata through the trust chain (`TrustChain::metadata`)                       |   📋   | [Resolving the Trust Chain and Metadata](https://openid.net/specs/openid-federation-1_0.html#resolving_trust)     |       |

## Constraints

| Feature                                                                                              | Status | Specification                                                                                                            | Issue |
| ---------------------------------------------------------------------------------------------------- | :----: | ------------------------------------------------------------------------------------------------------------------------ | ----- |
| `Constraints` as a data type (`max_path_length`, `naming_constraints`, `allowed_entity_types`)        |   ✅   | [Constraints](https://openid.net/specs/openid-federation-1_0.html#chain_constraints)                                     |       |
| Naming constraints as a type (`NamingConstraints`): domain names checked before issuing, `permits` matches an Entity Identifier's host |   ✅   | [Naming Constraints](https://openid.net/specs/openid-federation-1_0.html#section-6.2.2)                                   | #40   |
| Enforcing constraints during trust chain validation                                                  |   📋   | [Constraints](https://openid.net/specs/openid-federation-1_0.html#chain_constraints)                                     |       |

## Trust Marks

| Feature                                                                                              | Status | Specification                                                                                                            | Issue |
| ---------------------------------------------------------------------------------------------------- | :----: | ------------------------------------------------------------------------------------------------------------------------ | ----- |
| `TrustMark` claims, `TrustMarkIssuers`, `TrustMarkOwners`                                            |   ✅   | [Trust Marks](https://openid.net/specs/openid-federation-1_0.html#trust_marks)                                     |       |
| Optional `exp` on a Trust Mark; Trust Mark claims of their own, additional claims kept (`TrustMark::additional`) |   ✅   | [Trust Mark Claims](https://openid.net/specs/openid-federation-1_0.html#section-7.1)                                     | #44   |
| Issuing Trust Marks and delegations: `TrustMark::sign` (`trust-mark+jwt`), `TrustMark::sign_entry` for `trust_marks`, `TrustMarkDelegation::sign` (`trust-mark-delegation+jwt`); a delegation's `trust_mark_type` and `sub` match the Trust Mark |   ✅   | [Trust Mark Delegation](https://openid.net/specs/openid-federation-1_0.html#section-7.2)                                 | #44   |
| Trust Mark Status endpoint handler (`TrustMarkStatusEndpoint`) over a `TrustMarkStore` of `IssuedTrustMark`s, with `InMemoryTrustMarkStore`: `active`, `expired`, `revoked`, `invalid`, `404` for an unknown Trust Mark; `TrustMarkStatusResponse` |   ✅   | [Trust Mark Status](https://openid.net/specs/openid-federation-1_0.html#section-8.4)                                     | #45   |
| Trust Marked Entities Listing endpoint handler (`TrustMarkedEntitiesEndpoint`): the subjects of the active Trust Marks of `trust_mark_type`, filtered by `sub` |   ✅   | [Trust Marked Entities Listing](https://openid.net/specs/openid-federation-1_0.html#section-8.5)                         | #45   |
| Trust Mark endpoint handler (`TrustMarkEndpoint`): the latest active Trust Mark of `trust_mark_type` for `sub` as `application/trust-mark+jwt`, `404` when it holds none |   ✅   | [Trust Mark Endpoint](https://openid.net/specs/openid-federation-1_0.html#section-8.6)                                   | #45   |
| Verifying a Trust Mark (`TrustMark::from_verified_jwt`, `FederationClient::verify_trust_mark`): issuer trusted through its Trust Chain, `typ`, `sub`, `iat`/`exp`, signature, issuer recognized in `trust_mark_issuers`, delegation from the owner in `trust_mark_owners`; `TrustMarkRejection` names the failing step; `FederationClient::verify_chain_trust_marks` keeps a leaf's verified Trust Marks on its `TrustChain` |   ✅   | [Validating a Trust Mark](https://openid.net/specs/openid-federation-1_0.html#trust-mark-validation)                                     | #56   |
| Trust Mark status endpoint client (the types and `TrustMarkStatusResponse::from_verified_jwt` exist, #45) |   📋   | [Trust Mark Status](https://openid.net/specs/openid-federation-1_0.html#status_endpoint)                         |       |

## Federation endpoints and trust chain resolution

| Feature                                                                                              | Status | Specification                                                                                                            | Issue |
| ---------------------------------------------------------------------------------------------------- | :----: | ------------------------------------------------------------------------------------------------------------------------ | ----- |
| Entity Configuration from `<entity id>/.well-known/openid-federation`, paths preserved               |   ✅   | [Obtaining Federation Entity Configuration Information](https://openid.net/specs/openid-federation-1_0.html#federation_configuration) |       |
| Fetch endpoint client (`fetch_subordinate_statement`)                                                |   ✅   | [Fetching a Subordinate Statement](https://openid.net/specs/openid-federation-1_0.html#fetch_endpoint)                  |       |
| List endpoint client (`list_entities`)                                                               |   ✅   | [Subordinate Listing](https://openid.net/specs/openid-federation-1_0.html#entity_listing)                             |       |
| Resolve endpoint client and `resolve-response+jwt`                                                    |   📋   | [Resolve Entity](https://openid.net/specs/openid-federation-1_0.html#resolve)                   |       |
| Historical keys endpoint client (the types and `HistoricalKeys::from_verified_jwt` exist, #43)        |   📋   | [Federation Historical Keys Endpoint](https://openid.net/specs/openid-federation-1_0.html#historical_keys)                  |       |
| Anchored trust chain discovery towards given Trust Anchors (`discover_trust_chain`)                  |   ✅   | [Fetching Entity Statements to Establish a Trust Chain](https://openid.net/specs/openid-federation-1_0.html#fetching-es)           |       |
| All-chains discovery with every skipped branch reported (`discover_all_trust_chains_with_failures`)   |   ✅   | [Fetching Entity Statements to Establish a Trust Chain](https://openid.net/specs/openid-federation-1_0.html#fetching-es)           |       |
| Trust chain authentication top-down (`TrustChain::try_new`)                                          |   ✅   | [Validating a Trust Chain](https://openid.net/specs/openid-federation-1_0.html#trust_chain_validation)           |       |
| Trust chain expiration (minimum `exp`)                                                               |   ✅   | [Calculating the Expiration Time of a Trust Chain](https://openid.net/specs/openid-federation-1_0.html#trust_lifetime) |       |
| Injectable `HttpClient`; `reqwest` with `rustls` as the default                                       |   ✅   |                                                                                                                          |       |
| Error responses: `ErrorCode`, `ErrorResponse` served as `EndpointResponse`, parsed into `FederationError::Endpoint` |   ✅   | [Error Responses](https://openid.net/specs/openid-federation-1_0.html#section-8.9)                                       | #36   |

## Issuing side: Trust Anchors and Intermediate Entities

| Feature                                                                                              | Status | Specification                                                                                                            | Issue |
| ---------------------------------------------------------------------------------------------------- | :----: | ------------------------------------------------------------------------------------------------------------------------ | ----- |
| Entity Configuration endpoint handler (`EntityConfigurationEndpoint`): re-signed before `exp`, mount path from the Entity Identifier |   ✅   | [Obtaining Federation Entity Configuration Information](https://openid.net/specs/openid-federation-1_0.html#section-9)   | #37   |
| Fetch endpoint handler (`FetchEndpoint`) over a `SubordinateStore`, with `InMemorySubordinateStore`; `EndpointRequest` |   ✅   | [Fetching a Subordinate Statement](https://openid.net/specs/openid-federation-1_0.html#section-8.1)                      | #38   |
| Subordinate listing endpoint handler (`ListEndpoint`): `entity_type` and `intermediate` filters; `trust_marked` and `trust_mark_type` from a `TrustMarkStore` (`with_trust_marks`, #45), `unsupported_parameter` without one |   ✅   | [Subordinate Listing](https://openid.net/specs/openid-federation-1_0.html#section-8.2)                                   | #39   |
| Federation key rollover (`FederationKeys`): next, active, previous and retired keys, `jwks` and the active `Signer`; `KeyStore`, `InMemoryKeyStore` |   ✅   | [Key Rollover for a Trust Anchor](https://openid.net/specs/openid-federation-1_0.html#section-11.2)                      | #42   |
| Historical keys endpoint handler (`HistoricalKeysEndpoint`): retired and revoked keys as a signed `jwk-set+jwt`; `HistoricalKeys`, `HistoricalKey`, `RevocationReason`; `FederationKeys::revoke` |   ✅   | [Federation Historical Keys Endpoint](https://openid.net/specs/openid-federation-1_0.html#section-8.7)                  | #43   |
| Checking a candidate Subordinate before registering it (`FederationClient::check_candidate_subordinate`): self-signed configuration, `authority_hints` names the Superior, publishable `jwks`, naming constraints, metadata policy; every failing check in a `CandidateReport`, which becomes a `Subordinate` |   ✅   | [Federation Establishment](https://openid.net/specs/openid-federation-1_0.html#appendix-A.1)                              | #46   |

## JOSE

| Feature                                                                                              | Status | Specification                                                                                                            | Issue |
| ---------------------------------------------------------------------------------------------------- | :----: | ------------------------------------------------------------------------------------------------------------------------ | ----- |
| `Jwk`, `JwkSet`, conversion to `jsonwebtoken` keys; `kid` lookup                                     |   ✅   | [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517)                                                                       |       |
| Members `Jwk` does not name are kept (`Jwk::additional`); `use` (de)serializes as `use`              |   ✅   | [RFC 7517 §4](https://www.rfc-editor.org/rfc/rfc7517#section-4)                                                          |       |
| Publishable `jwks`: unique, non-empty `kid`, no private or symmetric keys (`JwkSet::validate`)       |   ✅   | [Entity Statement Claims](https://openid.net/specs/openid-federation-1_0.html#section-3.1.1)                             |       |
| Public half of a key (`Jwk::to_public`)                                                              |   ✅   | [RFC 7518 §6](https://www.rfc-editor.org/rfc/rfc7518#section-6)                                                          |       |
| SHA-256 JWK Thumbprints for RSA, EC and OKP keys (`Jwk::thumbprint`)                                 |   ✅   | [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)                                                                       |       |
| Signing and verifying with HS*, RS*, PS*, ES256, ES384, EdDSA via `jsonwebtoken`                     |   ✅   | [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518)                                                                       |       |
| Signing through the async `Signer` trait (keys in memory, an HSM or a KMS); `sign_compact_jws`       |   ✅   | [Entity Statement](https://openid.net/specs/openid-federation-1_0.html#section-3)                                        |       |
| An application's own federation artifacts under a `typ` it defines (`sign_federation_jwt_with_typ`, `JwtProcessor::sign_jwt_with_typ`, `verify_jwt_with_typ`, `verify_jwt_with_jwks_typ`): the same `typ`, `kid`, signature and time checks; the `typ` a `+jwt` media type subtype without prefix or parameters, never the specification's nor `oauth-authz-req+jwt` |   ✅   | [RFC 8725 §3.11](https://www.rfc-editor.org/rfc/rfc8725#section-3.11)                                                    | #91   |
| `InMemorySigner` over DER private keys (RSA PKCS#1, EC and Ed25519 PKCS#8)                           |   ✅   | [Setting Up a Federation](https://openid.net/specs/openid-federation-1_0.html#appendix-A.1)                              |       |
| Verifying with Ed25519 (`OKP`) keys from `jwks`                                                      |   ✅   | [RFC 8037 §2](https://www.rfc-editor.org/rfc/rfc8037#section-2)                                                          |       |
| ES512 verification (`jsonwebtoken` does not support it; entities signing with it cannot be resolved) |   📋   | [RFC 7518 §3.4](https://www.rfc-editor.org/rfc/rfc7518#section-3.4)                                                      |       |
