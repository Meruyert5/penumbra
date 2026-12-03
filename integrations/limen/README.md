# Limen -> Penumbra handoff

This is the delivered network handoff. It is data, not code: one alert, the evidence behind it, the capture provenance, the human case, and the response guidance.

| Field | Value |
| --- | --- |
| Source repository | `https://github.com/Meruyert5/limen` |
| Contract | `penumbra.alert/v1` + revision `1.1`; `penumbra.evidence/v1` + revision `1.1` |
| Finding | `flow.suspicious` — periodic TCP beacon, three destinations |
| Verdict | Malicious, high confidence |
| Capture | `ctu6-malware-1` — CTU-IDSEVAL-6 malware capture 1 (Botnet-230-1) |
| Licence | Creative Commons Attribution 4.0 International (CC-BY-4.0) |
| SHA-256 | `ef51a29f19923e57ebb30cbe072e097c1136d940cf263a8e3ccb2deaf632f682` |
| Window | 2026-11-02T00:00:00.000Z to 2026-11-07T22:06:44.769Z |
| Sensors | Zeek 9.0.1, Suricata 8.0.8, ET Open |
| Evidence events | 26 |
| Alert event ids | 26 |

## Artifacts

| File | Purpose |
| --- | --- |
| `alert.json` | The `flow.suspicious` finding: host, three-destination beacon, route, edge, event ids, technique, confidence, benign alternative. |
| `evidence.json` | The capture block and the cited flow, DNS heartbeat, and Suricata events, with event ids on every edge. |
| `capture.json` | Source, licence, SHA-256, capture and source windows, sensor and parser versions, retention, redistribution. |
| `case.md` | The narrative from capture to verdict, including what was benign and why. |
| `response.md` | Containment, validation, eradication, guardrails, rollback, and what not to do. |
| `schema/` | The alert, evidence, and capture contracts copied into the handoff. |

## Contract revision

The v1 Apsis kinds remain valid. This handoff adds:

- `revision: "1.1"` as an optional marker. Absence means v1.0.
- `kind: "flow.suspicious"` with `capture`, `sensor`, `window`, `flow`, `event_ids`, `technique`, `confidence`, and `benign_alternative`.
- `account` is optional for flow findings. It is `null` here: a packet capture has no AWS account.
- The evidence `capture` block, per-event `id`, `parser`, and `retention`, and `event_ids` on every edge.

The schema files are copies. They do not modify Apsis. The Apsis v1 alert and evidence are a regression fixture in `tests/fixtures/apsis-*.json` and validate against the v1.1 copies.

## How to consume it

1. Read `alert.json`. The `route` is the observed one-hop path; `edges` cites the observed edge. The `flow` is the representative carrier.
2. Open `evidence.json`. Every `event_ids` value in the alert exists in `events`; every edge has the event ids that observed it. The capture block carries the SHA-256 and the retention note.
3. Use `case.md` for the human narrative and `response.md` for containment.
4. Do not import Limen code. Do not write back to a sensor. The contract is the coupling.

## Validate

```powershell
python -m limen.validate
```

The validator checks the copied schemas, every alert event id, every edge event id, the capture hash against the manifest, and the v1 Apsis regression.

## Boundary

- Limen owns capture, parsing, hunting, detections, and the verdict.
- Penumbra owns intake, triage, response, and casework.
- The connector is the evidence manifest, not a shared database, a connector API, or a cross-repository import.

## Limits

- One capture and one sensor vantage point. No host, EDR, proxy, or memory telemetry.
- The PCAP clock is relative; the corpus records the rebased window and the source window.
- The beacon is SYN-only. The capture proves repeated attempted contact, not a completed C2 session.
- The corpus is a small labelled lab set. No production precision or recall is claimed.
