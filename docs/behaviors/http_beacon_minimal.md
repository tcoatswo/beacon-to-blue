# http_beacon_minimal — Periodic HTTP heartbeat to single domain

## Model
This behavior describes a simple periodic callback using `curl` to a single domain and URI path.

- Interval: ~15s
- Jitter: small (±3s)
- Minimum consecutive samples: 3

## Defensive translation
Generated artifacts:
- Process creation: `sigma.yml`, `splunk.spl`, `kql.kql`
- HTTP / proxy: `sigma_http.yml`, `splunk_http.spl`, `kql_http.kql`
- Network IDS: `suricata.rules` (exact `http.host` via `bsize` + `http.uri` match)
- Cadence hunting drafts: `splunk_beacon_hunt.spl`, `kql_beacon_hunt.kql`
- Review & triage brief: `hunting_guide.md`, `manifest.json`

## Limitations
- A single host+path match is usually too weak on its own.
- Timing cadence and fleet-wide prevalence should be incorporated for robustness.

## False positives
- Monitoring/health checks
- Internal automation scripts
