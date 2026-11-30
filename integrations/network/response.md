# Response — case 01

**Host:** `192.168.1.115`
**Finding:** `flow.suspicious` — periodic TCP beacon
**Severity:** high
**Capture:** `ctu6-malware-1` (`ef51a29f19923e57…`)

This is containment guidance for the traffic and the host that produced it. It is a dry-run design: the repository does not call an EDR, firewall, DNS, or ticketing API.

## Immediate containment

1. **Isolate the host** `192.168.1.115` from the network, preserving its memory and local logs. Do not power it off before memory capture if the incident process allows.
2. **Block egress** to `41.108.179.197`, `41.108.189.58`, and `41.104.122.61` on TCP/1177. Block the /32s, not a broad range; the three destinations share a cadence but not a proven ownership block.
3. **Sinkhole or block** `ddns.net` resolution for the host at the resolver and at the endpoint. The DNS heartbeat is part of the same behaviour.
4. **Preserve evidence**: the PCAP, Zeek `conn`/`dns`/`ssl` logs, Suricata `eve.json`, the firewall session table, and the host's EDR process/network telemetry.
5. **Reset credentials** used on the host and revoke any tokens or sessions that could have been exposed. Treat the host as untrusted until it is rebuilt or cleaned and verified.
6. **Hunt for the same pattern** on other hosts: TCP/1177, a ~9 s cadence, the three destinations, and `ddns.net` lookups. Use the C2-001 query, not the IP alone.

## Validation

- Re-run C2-001 after the block. The expected result is zero groups for `192.168.1.115` and no new destination with the same cadence.
- Check the firewall and proxy for TCP/1177 to the three addresses.
- Check DNS logs for `ddns.net` from the host and from the resolver.
- Check Suricata for `ET DYN_DNS DNS Query to DynDNS Domain *.ddns.net` from `192.168.1.115` to `8.8.8.8:53`. The alert is corroboration, not the primary detection.
- Confirm that the evidence event ids in `evidence.json` still resolve in the committed manifest before closing the case.

## Eradication and recovery

- Collect memory, autoruns, scheduled tasks, services, browser extensions, and recently written executables from the host.
- Identify the initial infection vector from the host's mail, browser, and download history. The beacon alone does not prove the vector.
- Reimage if the host cannot be cleaned with confidence, or if the malware family is unknown.
- Reconnect only after a clean period with the block in place and a fresh baseline of the host's network behaviour.
- Keep the block and the DNS sinkhole until the host is rebuilt and the account is secured.

## Guardrails

| Control | Scope | Why | Verification |
| --- | --- | --- | --- |
| Egress deny to the three /32s on TCP/1177 | Network firewall | Breaks the observed carrier | Firewall hit count stays zero after isolation |
| DNS sinkhole for `ddns.net` | Resolver and endpoint | Breaks the resolution heartbeat | No new ddns.net queries from the host |
| C2-001 detection in the sensor | Zeek/Suricata | Catches the cadence, not just the IP | Replay the capture; the rule fires on the three groups |
| Egress allowlist for non-standard ports | Network | Reduces the next carrier's freedom | New TCP/1177 egress is denied by default |
| TLS/JA3 policy | Sensor | Catches the next client stack | TLS-001 remains green on the malware control |
| Alert on repeated public destinations with a stable interval | SOC | Detects the behaviour after the IP rotates | Tabletop replay with a new destination |

## What not to do

- Do not block the entire `41.104.0.0/16` or `41.108.0.0/16`. The three /32s are the observed destinations; a broad block is disproportionate and may affect unrelated services.
- Do not rely on the IP addresses alone. The dynamic-DNS heartbeat and the cadence are the durable signals.
- Do not claim attribution from this capture. There is no actor, campaign, or malware-family proof in the packet metadata.
- Do not auto-block from this repository. The response is a design for a human operator, not a live connector.

## Rollback

Remove the three /32 blocks and the DNS sinkhole only after the host is rebuilt or verified clean, the credentials are rotated, and a 24-hour observation window shows no recurrence. Keep the C2-001 detection enabled; it is not host-specific.
