# ADR 0008: All-chains discovery shares the fetch cache and the budget

- Status: accepted
- Date: 2026-12-17

## Context

ADR 0007 bounds anchored discovery: it fetches each Entity Configuration and Subordinate
Statement once per call, tries at most 256 Superiors, a Superior listed twice once, and at most
32 Superiors on one path, and keeps a bounded part of each failure. All-chains discovery
(`discover_all_trust_chains`, `discover_all_trust_chains_with_failures`) had neither. It ends a
chain at every Superior it reaches, so paths that meet again at shared Superiors multiplied its
chains as well as its requests, an entity with many `authority_hints` cost a request per hint, and
every path fetched the statements on it again. Any entity in the federation, an untrusted leaf
included, decided how much work one call did (#115).

## Decision

1. All-chains discovery uses the same per-call cache as anchored discovery: each Entity
   Configuration and Subordinate Statement is fetched once.
2. It charges every Superior it tries against the same budget of 256, before that try's fetches,
   also when a fetch fails.
3. Once the budget is spent it tries no further Superior on any path, records one
   `TrustChainDiscoveryFailure` naming the first Superior it did not try, and returns the chains
   and failures found until then.
4. It tries a Superior listed twice once, and stops a path at 32 Superiors, after ending a
   chain at each, with a failure naming the Superior it stopped at.
5. Each recorded failure keeps its kind, and of its message the first and last 512 bytes, so
   that a large fetched value the message quotes is not copied into every failure.

## Consequences

- One call makes at most 256 tries of at most two requests each, besides the starting entity's
  configuration, verifies at most 256 chains, and records at most 257 failures of about 1 KiB
  each.
- A caller can tell a discovery that ran out of budget from one that found everything: the
  failure says so.
- A federation with more than 256 Superior tries from one leaf returns only the chains found
  within the budget, and one with a path of more than 32 Superiors only the chains up to the
  32nd; real federations have a handful of paths of a few Superiors.
