# Portfolio roadmap

One contract, three delivered proofs. Each project owns one scale and sends one artifact.
They share evidence formats and case studies, not a separate integration layer.

## Principles

- One sentence per project. If a module does not serve that sentence, it belongs
  somewhere else.
- Every module produces evidence or a metric, not just code.
- New work arrives as an optional module, not a rewrite of the core.
- Projects cross-link through schemas and case studies, never through a connector
  repository.

## Penumbra - detection and response workbench

**Thesis:** Prove what a detection fired on, what happened next, and how well it
performed.

| Module | State | Deliverable |
|---|---|---|
| Detection library | Done | 50 Sigma rules compiled to EQL and KQL, with ATT&CK coverage |
| Validation benchmark | Done | 16 labelled windows across five indices; 6 TP, 0 FP, 1 FN |
| Threat hunting | Done | Four hypothesis-driven hunts with queries, evidence, verdicts, and detection changes |
| IR casebook | Done | Three structured close-outs with metrics, containment, eradication, recovery, communication, evidence, lessons, and open questions |
| Triage automation | Done | Dry-run enrichment, incident grouping, playbook selection, and 78 recommended actions; no external API calls |
| Cloud detection pack | Done | Three CloudTrail detections; all three fired on the synthetic corpus |
| Dashboard integration | Done | Live evidence workspace with response, hunting, validation, IR, cloud, and vinyl-roadmap instruments; guided reading; public Pages deployment |

**Done means:** a reviewer can follow a hunt or a case from telemetry to verdict
without reading the source code.

## Apsis - cloud identity workbench

**Thesis:** Find every route from a low-privilege AWS principal to administrator,
prove which ones are real, and sever them.

**Repository:** <https://github.com/Meruyert5/apsis>

| Module | State | Deliverable |
|---|---|---|
| IAM graph | Done | Users, roles, policies, and every route to administrator |
| Minimum cut | Done | The fewest permissions to revoke to close every route |
| Drift | Done | Diff two account exports and fail a newly opened route |
| Observed paths | Done | CloudTrail overlay marks theoretical and observed graph edges with first/last seen and fully observed routes |
| Guardrails | Done | Each cut mapped to an SCP, a Config rule, or a CloudTrail alarm; the observed-path guardrail contract ships with the handoff |
| Case study | Done | The observed-path case with before/after snapshots, evidence, and a verified cut |
| Live IAM import | Done | Read-only AWS CLI import and saved authorization dumps; no AWS SDK and no account writes |
| Fleet console | Done | Eight-view static console with 3D planet/wireframe scenes, 2D fallback, fullscreen, command palette, and CSV ledger |
| Penumbra handoff | Done | Alert, evidence, case, guardrails, and schemas in `integrations/apsis/` |

**Done means:** a reviewer can see a path, the evidence that it is real, and the
guardrail that closes it.

## Limen - network threat workbench

**Thesis:** Hunt C2, DNS tunneling, and lateral movement from packet capture to a
defensible detection.

**Repository:** <https://github.com/Meruyert5/limen>

| Module | State | Deliverable |
|---|---|---|
| Capture lab | Done | 35 approved public captures, Zeek 9.0.1 and Suricata 8.0.8, 493,620 normalized events |
| Hunt set | Done | Five hypotheses: C2 beaconing, DNS tunneling, lateral movement, staging/exfiltration, TLS/JA3 |
| Detections | Done | Twelve rules in five families, each with a benign control and ATT&CK mapping |
| Reports | Done | Two full hunt reports and one PCAP-to-detection walkthrough |
| Dashboard | Done | Nine views: overview, captures, survey, hunts, detections, flows, timeline, reports, handoff |
| Penumbra handoff | Done | `flow.suspicious` alert, 26 cited events, capture provenance, case, response, and v1.1 schemas in `integrations/limen/` |

**Done means:** a reviewer can replay a capture, see the hunt, and explain why the
traffic is benign or malicious.

## Sequence

1. Apsis: complete. Graph, minimum cut, drift, observed paths, guardrails, the
   case study, live import, the nine-view workbench, and the Penumbra handoff are
   done.
2. Penumbra: complete. Detection, validation, hunting, IR, triage, the cloud
   pack, and the live dashboard are done.
3. Limen: complete. Capture lab, five hunts, twelve rules, two reports, the
   nine-view workbench, and the Penumbra handoff are done.

The sequence is an order, not a schedule.

## Scale is not one number

The three projects lead with different units. They are not ranked by raw event
count:

| Project | Primary scale | Depth |
|---|---|---|
| Penumbra | 494,254 total events (494,004 baseline + 250 scenario events); 1,381 real validation events | 50 Sigma rules, 8 correlations, 4 hunts, 3 IR cases |
| Apsis | 64 accounts / 1,024 identities / 512 routes / 128 cut edges / 500,000 CloudTrail events | 18 escalation primitives, nine-view workbench, CloudTrail overlay, drift, 118 + 19 tests |
| Limen | 35 captures / 493,620 normalized events / 12 rules / 188 tests | 5 hunts, 29 findings, nine views, capture provenance |

Limen's event count is high because packet captures are high-volume. Penumbra's
total run is 494,254 events: 494,004 baseline events plus 250 scenario events.
Apsis's scale is graph reachability, not event volume. Comparisons should use
the unit that the project actually proves.

## Shared evidence

| Artifact | Purpose |
|---|---|
| Alert schema | Common JSON shape for rule ID, technique, host, user, cloud, and evidence |
| Case template | Summary, timeline, evidence, verdict, containment, eradication, and lessons |
| Evidence manifest | Source, hash, timestamp, query, and retention note for every artifact |

Apsis exports a path-opened finding in the alert schema. Penumbra can triage it.
Limen writes its flows in the same evidence manifest and adds a `flow.suspicious`
kind in a v1.1 alert revision. That is the connector: a format, not a repository.
