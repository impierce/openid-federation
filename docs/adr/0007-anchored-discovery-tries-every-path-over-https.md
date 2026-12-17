# ADR 0007: Anchored discovery tries every path; the client requires `https` unless allowed

- Status: accepted
- Date: 2026-12-15

## Context

`discover_trust_chain` stopped at the first path that reached a trusted Trust Anchor and then ran
`TrustChain::try_new` on it. Since #55, `try_new` also resolves the subject's metadata, and a
chain whose metadata does not resolve is invalid (Section 10.2). A leaf whose first Superior's
policy refuses its metadata, but whose second Superior's does not, then had no Trust Chain,
though a valid one existed.

Only signing checked that Entity Identifiers and federation endpoints use `https`. A fetched
statement, an `authority_hints` entry or a redirect could lead the client to `http`, and a
metadata policy could replace a leaf's `http` endpoint before the Resolved Metadata was checked.

## Decision

1. Anchored discovery tries every path towards the given Trust Anchors, in `authority_hints`
   order, and returns the first chain that `TrustChain::try_new` accepts. Loop detection is local
   to the path, so two paths may share a Superior.
2. One discovery fetches each Entity Configuration and Subordinate Statement once, and stops
   after trying 256 Superiors, counting a Superior once on every path that tries it and charging
   a try before its fetches. Neither paths that meet again at shared Superiors nor an entity with
   many `authority_hints` can multiply the requests without bound. A Superior an entity lists
   twice is tried once, and a path stops at 32 Superiors above the leaf, since discovery recurses
   once per Superior.
3. When no path succeeds, the error names why each one failed, keeping the first and last 512
   bytes of each failure, so that a large fetched value a failure quotes cannot multiply into a
   large error.
4. `FederationClient` fetches only `https` URLs, and `ReqwestHttpClient::new` follows no redirect
   from `https` to another scheme. `TrustChain::try_new` refuses a statement whose `iss`, `sub`
   or `federation_entity` endpoint is not `https`, before any metadata policy applies. In the
   subject's Resolved Metadata, after the policies, no location of any Entity Type may use
   `http`: `issuer`, and parameters named `…_issuer`, `…_uri`, `…_uris` or `…_endpoint`, also in
   nested objects such as `mtls_endpoint_aliases`.
5. `FederationClient::allow_insecure_http` permits `http` in all of these, for tests and local
   development. `TrustChain::try_new` called directly has no such option.

## Consequences

- Discovery finds a valid chain whenever one exists within the budget, and its error explains
  every failed path instead of the first or the last.
- A federation with more than 256 Superior tries from one leaf, or a path of more than 32
  Superiors, fails discovery; real federations have a handful of paths of a few Superiors.
- Every path that reaches a trusted Trust Anchor is verified in full, signatures and metadata
  policy, since its statements differ from those of other paths. The budget bounds those
  verifications too.
- Chains and endpoints over `http` fail by default. Tests against local mock servers opt in.
- An RP's `redirect_uris` must not be `http`, a native client's loopback ones included
  (RFC 8252 Section 7.3); other schemes, such as a native client's own, pass. Parameters that
  hold identifiers, such as `default_acr_values`, are not checked, since `http` URIs are common
  there. Locations under other names, such as `authorization_servers`, are not checked either.
