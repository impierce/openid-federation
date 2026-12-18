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
5. Each recorded failure keeps of its message, or of an error response's description, the first
   and last 512 bytes, so that a large fetched value the message quotes is not copied into every
   failure. An error response's code is kept as sent, or, when longer than 1 KiB, the error
   response is dropped and only the status kept, since a rewritten code would no longer be the
   server's. A failure keeps its kind, also when a later path meets the same failed fetch in the
   cache, except a `Jwt`, `Serialization`, `Http`, `Signing` or `Store` error, which cannot be
   copied or cut in place: met in the cache, or with a message over 1 KiB, it is recorded as
   `EntityResolution` with its message.

## Consequences

- One call makes at most 256 tries of at most two requests each, besides the starting entity's
  configuration, verifies at most 256 chains, and records at most two failures per try (a chain
  that fails verification, and a path stopped at 32 Superiors) plus one for the budget. Of each,
  the message or error description is cut to about 1 KiB; the failure's `entity_id` and an
  endpoint error's URL are kept whole.
- Each chain keeps the statements on its path, and a successful response is not capped in size,
  so the chains of one call can hold up to 256 copies of a large statement (#117).
- A caller can tell a discovery that ran out of budget from one that found everything: the
  failure says so.
- A federation with more than 256 Superior tries from one leaf returns only the chains found
  within the budget, and one with a path of more than 32 Superiors only the chains up to the
  32nd; real federations have a handful of paths of a few Superiors.
