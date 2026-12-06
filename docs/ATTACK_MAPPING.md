# ATT&CK mapping (draft)

This project focuses on a common pattern defenders encounter: **periodic outbound beacons** combined with **persistence**.

## Techniques (illustrative)

### Persistence
- **T1053.003 — Scheduled Task/Job: Cron**
  - Telemetry: modifications to user crontab; new jobs running frequently with redirected output
  - Controls: restrict cron usage; alert on new crontab entries; auditd process monitoring

### Command and Control
- **T1071.001 — Application Layer Protocol: Web Protocols**
  - Telemetry: periodic HTTP requests to uncommon destinations; jitter-like periodicity; distinctive User-Agent or URI patterns
  - Controls: egress allowlists; DNS logging; proxy inspection; anomaly detection on periodicity
- **T1071.004 — Application Layer Protocol: DNS**
  - Telemetry: periodic DNS TXT/NULL/A queries to low-prevalence domains; unusual subdomain entropy or query cadence
  - Controls: centralized recursive DNS logging; egress DNS restriction; cadence and record-type anomaly detection

### Defense Evasion (detection relevant, not implementation)
- **T1027 — Obfuscated/Compressed Files and Information**
  - Telemetry: base64 blobs; XOR-like patterns; unusual encoded payloads
  - Controls: content inspection; alert on high-entropy payloads; logging at egress points

## Notes
This repo is intentionally defensive: it documents signals and detections rather than providing operational steps.
