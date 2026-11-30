# Cross-project handoffs

This folder holds incoming contracts from the other flagships. It is data and
documentation, never imported code.

| Handoff | Source | Status | Contents |
| --- | --- | --- | --- |
| [`apsis/`](apsis/) | [Apsis](https://github.com/Meruyert5/apsis) | Delivered | `penumbra.alert/v1`, `penumbra.evidence/v1`, the observed-path case, guardrails and before/after snapshots |
| [`network/`](network/) | [Limen](https://github.com/Meruyert5/limen) | Delivered | `flow.suspicious` alert, 26 cited events, capture provenance, case, response and the v1.1 schemas |

The boundary is the contract:

- Apsis proves the cloud identity route and emits the alert.
- Limen proves the network traffic and emits the same evidence manifest.
- Penumbra proves the detection and response, and may cite the incoming alert id.
- No connector API, shared database or cross-repository import.

## Two delivered shapes

`apsis/` and `network/` use the same `penumbra.alert/v1` and
`penumbra.evidence/v1` contracts. Limen adds the additive v1.1 revision:
`flow.suspicious`, the capture block, per-event ids, parser provenance and
retention. The Apsis v1 payloads remain valid and are a regression fixture in
Limen's tests. Penumbra reads both; the dashboard resolves the Apsis route and
the Limen signal constellation without importing either project's code.

`network/` is the portfolio slot for the network project. The project itself is
named Limen; the folder keeps the slot name so the roadmap and dashboard paths
stay stable.
