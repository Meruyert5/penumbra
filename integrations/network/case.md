# Case 01 — the 9-second carrier

**Capture:** `ctu6-malware-1` — CTU-IDSEVAL-6 malware capture 1 (Botnet-230-1)
**Source:** CTU-IDSEVAL-6 / Stratosphere Laboratory, Czech Technical University
**Licence:** Creative Commons Attribution 4.0 International (CC-BY-4.0), https://zenodo.org/records/21027042
**SHA-256:** `ef51a29f19923e57ebb30cbe072e097c1136d940cf263a8e3ccb2deaf632f682`
**Capture window:** 2026-11-02T00:00:00.000Z to 2026-11-07T22:06:44.769Z (lab-rebased; source clock 1970-01-01T00:00:00.000Z to 1970-01-06T22:06:44.769Z)
**Finding window:** 2026-11-02T00:04:53.774Z to 2026-11-02T22:41:09.852Z
**Sensors:** Zeek 9.0.1 with JA3, Suricata 8.0.8 with ET Open
**Finding:** `flow.suspicious` — periodic TCP beacon
**Verdict:** malicious, high confidence

## Summary

The host `192.168.1.115` opened 7,046 TCP connections to `41.108.179.197:1177` over a 22-hour window in the capture. The median interval between connection starts is **9.02 seconds**, the coefficient of variation is **0.221**, and every connection is `S0`: a SYN with no completed handshake and no payload. Two additional destinations, `41.108.189.58:1177` and `41.104.122.61:1177`, share the same cadence. In the same capture, the host's IPv6 address `fd2d:ab8c:225:0:81d3:fd3e:7f62:aec8` resolved `ddns.net` 7,342 times with one unique name.

This is the shape of a blocked or failing command-and-control beacon: fixed interval, repeated destination, no payload, and a dynamic-DNS heartbeat alongside it. It is not a scan: the destination is public unicast, the port is fixed, the interval is stable, and the same host repeats the pattern across three destinations.

## What the capture contains

The capture is the CTU-IDSEVAL-6 Botnet-230-1 malware capture. It is a real public capture from the Stratosphere Laboratory, released under CC BY 4.0. The source PCAP clock is relative; the committed corpus rebases it to a lab anchor and records both windows in `capture.json`. The intervals are unchanged.

The capture is deliberately not a clean attack-only file. It contains ordinary web traffic, DNS, NTP, IPv6 neighbour discovery, and host chatter. The hunt has to separate the beacon from that background.

## The beacon

| Metric | Value |
| --- | --- |
| Connections to 41.108.179.197:1177 | 7,046 |
| Median interval | 9.02 s |
| Mean interval | 11.55 s |
| Coefficient of variation | 0.221 |
| Connection state | All 7,046 are S0 (SYN, no handshake) |
| Bytes out / in | 0 / 0 |
| Destinations with the same cadence | 3 |
| DNS heartbeat | 7,342 queries to `ddns.net`, 1 unique name |

The three destinations are not independent noise. They share the same 9.02 s median and the same port. The first is the primary carrier; the other two are alternates. The DNS heartbeat resolves the same dynamic-DNS parent thousands of times without name diversity, which is a resolution channel, not ordinary browsing.

## Evidence

The first flow events in the evidence manifest:

| Event | Time | Actor | Target | Bytes out/in |
| --- | --- | --- | --- | --- |
| `evt_562865adf01594b0` | 2026-11-02T00:04:53.774Z | 192.168.1.115 | 41.108.179.197:1177 | 0/0 |
| `evt_0516309a9ccade09` | 2026-11-02T00:05:02.774Z | 192.168.1.115 | 41.108.179.197:1177 | 0/0 |
| `evt_50a8bd120b0dcc5b` | 2026-11-02T00:05:19.775Z | 192.168.1.115 | 41.108.179.197:1177 | 0/0 |
| `evt_6458f3584c04a580` | 2026-11-02T00:05:28.771Z | 192.168.1.115 | 41.108.179.197:1177 | 0/0 |
| `evt_031c0678d6f431b2` | 2026-11-02T00:05:42.788Z | 192.168.1.115 | 41.108.179.197:1177 | 0/0 |
| `evt_0d0caaca5c4e6009` | 2026-11-02T00:05:51.784Z | 192.168.1.115 | 41.108.179.197:1177 | 0/0 |

The first DNS heartbeat events:

| Event | Time | Actor | Target | Bytes out/in |
| --- | --- | --- | --- | --- |
| `evt_c5e1fbc0aef58082` | 2026-11-02T00:04:53.586Z | fd2d:ab8c:225:0:81d3:fd3e:7f62:aec8 | fd2d:ab8c:225::1:53 | 34/149 |
| `evt_8efe5b681fdb8e6e` | 2026-11-02T00:04:53.729Z | fd2d:ab8c:225:0:81d3:fd3e:7f62:aec8 | fd2d:ab8c:225::1:53 | 34/94 |
| `evt_01a81de1784d8c91` | 2026-11-02T00:05:19.444Z | fd2d:ab8c:225:0:81d3:fd3e:7f62:aec8 | fd2d:ab8c:225::1:53 | 34/50 |

Suricata also raised `alert` on `8.8.8.8:53` at 2026-11-02T00:42:16.656Z (`evt_6e71614ed50db1eb`): ET DYN_DNS DNS Query to DynDNS Domain *.ddns .net. The alert's IPv4 source is 192.168.1.115; the Zeek DNS heartbeat actor is the host's IPv6 address, so the shared identity is inferred from the capture, not proven at the packet level.

The full sample is in `evidence.json`. Every event id in the alert exists in that manifest; the manifest's capture block carries the source, licence, SHA-256, window, sensor versions, and retention note.

## Why this is not benign

The filters are deliberately narrow:

- The destination must be **public unicast**. This removes IPv6 neighbour discovery, mDNS, SSDP, DHCPv6, and the multicast chatter that produces hundreds of perfectly periodic groups in the benign capture.
- The transport must be **TCP** and the destination port must not be a discovery port (53, 123, 1900, 5353, and the rest).
- The group needs **at least 20 connections**, a mean interval between 5 and 600 seconds, and a coefficient of variation at or below 0.35.
- The destination must be **rare**: it is contacted by one internal source in the corpus.

The benign baseline `ctu6-benign-user` contains 651 periodic neighbour-discovery groups and ordinary Facebook TLS. None survive the public-unicast, TCP, non-discovery, and rarity filters. The benign large-download capture is inbound, not outbound. The TLS controls present SNI and modern protocol versions. No benign capture produced a C2-001 finding.

NTP, OCSP, telemetry, update checks, and push notifications are the expected lookalikes. They are excluded by the discovery-port set, the public-unicast rule, and the 9-second cadence with a single rare destination.

## What was benign in this corpus

This case is not claiming that every capture is malicious. The corpus includes:

- `ctu6-benign-user`: user browsing, Facebook TLS, mDNS, DHCPv6, and local discovery.
- `chr-download-fast`: a single inbound 90 MB download from `mirror.rackspace.com`.
- `zeek-smb2-readwrite`, `zeek-smb2-100-files`, `zeek-smb2-krb`: ordinary SMB file access.
- `zeek-tls-chrome34`, `zeek-tls-chrome125`, `zeek-tls-openjdk`, `zeek-tls13-ech`: modern TLS clients with SNI.
- `zeek-tls-expired` and `zeek-tls12`: legacy TLS on benign test clients. They are reported as `benign-policy`, not as intrusions, by TLS-002.

The two benign-policy TLS findings are deliberate: they show where a TLS policy rule would fire on a benign legacy client, and why that finding is not a malware verdict.

## Verdict

**Malicious, high confidence.** The host is beaconing to three public destinations on a fixed 9-second cadence, with a parallel dynamic-DNS heartbeat. The traffic is SYN-only, so the capture does not prove a completed C2 session; it proves repeated attempted contact. That distinction is recorded in the alert (`bytes_out = 0`, `conn_state = S0`) and in the response guidance.

## Limits

- One capture, one sensor vantage point. There is no host telemetry, EDR, proxy, or memory evidence in this case.
- The source PCAP clock is relative; the lab rebase preserves intervals but not the original wall-clock date.
- The detection is behavioural. A production deployment needs a baseline of sanctioned periodic traffic and a tuning period.
- No production precision or recall is claimed. The corpus is a small, labelled lab set, not an enterprise benchmark.
- The IPv4 IDS alert and the IPv6 DNS heartbeat share a capture; the host identity is inferred, not proven.

## Reproduction

```powershell
python -m capture.fetch --verify
python -m capture.sensors
python -m limen.build --write
python -m limen.detect.engine
python -m limen.handoff --write
python -m limen.validate
```

The alert and evidence validate against the copied schemas in `schema/`. The Apsis v1 sample is a regression fixture: the v1.1 copies are additive and still accept it.
