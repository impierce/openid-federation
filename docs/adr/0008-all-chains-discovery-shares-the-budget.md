# ADR 0008: All-chains discovery shares the fetch cache and the budget

- Status: accepted
- Date: 2026-12-17

## Context

ADR 0007 bounds anchored discovery: it fetches and verifies each Entity Configuration and
Subordinate Statement once per call and tries at most 256 Superiors. All-chains discovery
(`discover_all_trust_chains`, `discover_all_trust_chains_with_failures`) had neither. It ends a
chain at every Superior it reaches, so paths that meet again at shared Superiors multiplied its
chains as well as its requests, an entity with many `authority_hints` cost a request per hint, and
every path fetched the statements on it again. Any entity in the federation, an untrusted leaf
included, decided how much work one call did (#115).

## Decision

1. All-chains discovery uses the same per-call cache as anchored discovery: each Entity
   Configuration and Subordinate Statement is fetched and verified once.
2. It charges every Superior it tries against the same budget of 256, before that try's fetches,
   also when a fetch fails.
3. Once the budget is spent it tries no further Superior on any path, records one
   `TrustChainDiscoveryFailure` naming the first Superior it did not try, and returns the chains
   and failures found until then.

## Consequences

- One call makes at most 256 tries of at most two requests each, besides the starting entity's
  configuration, and verifies at most 256 chains.
- A caller can tell a discovery that ran out of budget from one that found everything: the
  failure says so.
- A federation with more than 256 Superior tries from one leaf returns only the chains found
  within the budget; real federations have a handful of paths.
