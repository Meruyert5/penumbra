# Scale benign baseline results

This is the combined 494,254-event dashboard run: 494,004 scale-baseline events
plus 250 scenario events. The 9,224-event curated fixture overlaps the baseline
and is not additive. It proves that the same 50 rules and 8 correlations run at
Limen-scale volume without indexing errors.

## Run

| Field | Value |
|---|---|
| Generator | `pipeline.labgen --scenario baseline --baseline-loops 38000` |
| Base time | 2026-11-11T12:30:00Z |
| Window | 24 hours |
| Combined events | 494,254 |
| Scale baseline | 494,004 |
| Curated fixture | 9,224 (overlaps the baseline) |
| Indices | Windows 114,001; Linux 114,003; web 114,000; cloud 76,000; network 76,000 |
| Rules evaluated | 50 |
| Correlations evaluated | 8 |
| Rule matches | 1 |
| Correlation alerts | 3 |
| Rules not evaluable | 7 field-dependent Windows rules |
| Generation | 20.3 s |
| Ingest | 74.9 s |
| Detection | 17.0 s |

The curated fixture uses 690 baseline loops. The combined run uses **38,000
loops**, a 55x increase, and preserves the same 24-hour window.

## Result

| Rule | Level | Technique | Matches | Host | Interpretation |
|---|---|---|---:|---|---|
| SSH Failed Password Authentication | low | T1110.001 | 3 | linux01 | Known benign match: isolated failed logins |

Three correlations fire from the scaled baseline noise:

| Detection | Level | Group | Threshold | Window |
|---|---|---|---|---|
| High-Volume File Writes Consistent with Encryption | critical | `host.name=WIN10-LAB` | 15/15 | 120 s |
| Horizontal Port Scan from One Source | medium | `source.ip=198.51.100.9` | 20/20 | 60 s |
| Web Enumeration from One Source | low | `source.ip=198.51.100.9` | 20/20 | 60 s |

These are the useful scale result: the single-event SSH rule stays quiet, while
the volume correlations expose baseline noise that the 9,224-event run does not
reach. They are candidates for tuning, not incident findings.

Seven Windows rules could not be evaluated because the benign generator does not
emit `ServiceName`, `ImagePath`, `Details`, `TargetImage`, `GrantedAccess`,
`ShareName`, or `TicketEncryptionType`. These are field-coverage gaps, not rule
failures.

## Commands

```powershell
python -m pipeline.labgen `
  --scenario baseline --baseline-loops 38000 `
  --base-time 2026-11-11T12:30:00Z --out lab\scale

docker compose up -d

python -m pipeline.ingest --logs lab\scale --reset
python -m pipeline.detect --hours 24 --end 2026-11-11T12:30:00Z --out lab\scale-results
```

The generated events and full result files are gitignored. The ingest command
uses 5,000-event bulk batches so a 494k-event corpus does not exceed the
Elasticsearch request limit.

## What this result means

- The pipeline indexes and queries **494,004 events** without a request or
  mapping failure.
- The single-event SSH rule remains one low-severity match.
- At 55x baseline volume, three volume correlations fire; scale changes the
  noise profile and should be tuned before production use.
- This is a synthetic benign scale test. It is not a production precision or
  recall measurement, and it does not replace the 1,381-event real validation.

## Comparison

| Run | Events | Rule matches | Correlation alerts | Nature |
|---|---:|---:|---:|---|
| Combined dashboard run | 494,254 | 50 | 11 | Curated scenarios + 494k scale baseline |
| Curated fixture | 9,224 | 50 | 9 | Curated scenarios + small baseline |
| Large benign baseline | 89,704 | 1 | 0 | Synthetic benign, 10x |
| Scale benign baseline | **494,004** | **1** | **3** | Synthetic benign, 55x |
| Limen network corpus | 493,620 | 12 rules | 0 | Public PCAPs, five hunts |
