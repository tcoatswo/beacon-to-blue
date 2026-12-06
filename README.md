# beacon-to-blue

Turn a structured beacon behavior description into reviewable detection drafts, cadence hunting queries, and hunting briefs, and measure how well its observables separate periodic callbacks from benign lookalikes.

The workflow is defensive: specs describe what a defender can observe; the compiler writes Sigma, Splunk SPL, KQL, Suricata, cadence hunting drafts, and a per-behavior hunting guide; the evaluator scores synthetic telemetry. This repository does not contain a beacon, C2 server, or exploitation code.

## Install

Requires Python 3.11 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
```

## Compile and validate

```bash
# Validate one spec or all specs in a directory without writing files.
beacon-to-blue --input spec/examples --validate-only

# Compile a single spec or every YAML/JSON spec in a directory.
beacon-to-blue --input spec/examples --out out/artifacts
```

Each behavior gets an output directory named by its `id`. The compiler writes only artifacts for event types that have actual criteria:

| File | Purpose |
| --- | --- |
| `sigma.yml`, `splunk.spl`, `kql.kql` | Process creation criteria (`image`, `parent_image`, `command_line`) |
| `sigma_http.yml`, `splunk_http.spl`, `kql_http.kql` | HTTP host, URI, method, and User-Agent criteria |
| `sigma_dns.yml`, `splunk_dns.spl`, `kql_dns.kql` | DNS query domain/substring and record-type criteria |
| `suricata.rules` | Exact-length (`bsize`) HTTP host + URI/method/UA rules and DNS query rules |
| `splunk_beacon_hunt.spl`, `kql_beacon_hunt.kql` | Cadence hunting drafts derived from `timing_model` (HTTP and/or DNS) |
| `hunting_guide.md` | Per-behavior defender brief (ATT&CK tags, observables, telemetry, tuning notes) |
| `manifest.json` | Source name, artifact list, telemetry assumptions, and timing model |

Process, HTTP, and DNS rules are independent event detections. A spec containing multiple event types does **not** imply the events are correlated in generated static rules. When a `timing_model` is defined alongside HTTP or DNS observables, the compiler also emits cadence hunting drafts (`splunk_beacon_hunt.spl` and `kql_beacon_hunt.kql`), while the evaluator checks strict consecutive interval runs. Review the manifest and hunting guide and adapt field mappings, data sources, and thresholds for your environment before deploying any draft.

The SPL drafts expect normalized fields `event_type`, `image`, `parent_image`, `command_line`, `http_host`, `http_uri`, `http_method`, `http_user_agent`, `dns_query`, and `dns_record_type`. The process KQL draft uses Microsoft Defender `DeviceProcessEvents` (`FolderPath`, `InitiatingProcessFolderPath`, `ProcessCommandLine`); the HTTP KQL draft uses `CommonSecurityLog` (`DestinationHostName`, `RequestURL`, `RequestMethod`, `RequestClientApplication`); the DNS KQL draft uses `DnsEvents` (`Name`, `QueryType`). Suricata HTTP host and DNS exact-domain rules use `bsize` to match exact buffer lengths alongside `nocase`.

## Evaluate

```bash
beacon-to-blue-eval \
  --behavior spec/examples/http_beacon_minimal.yml \
  --positive datasets/malicious_like/http_beacon_minimal.jsonl \
  --benign datasets/benign/http_lookalike.jsonl \
  --out out/report_http_beacon_minimal.json \
  --markdown-out out/report_http_beacon_minimal.md
```

(`python -m beacon_to_blue.evaluate` is also supported.)

The report includes event counts, matched event counts, hit or false positive rate, the index of the first match for each dataset, and an event-level `summary` (`precision`, `recall`, `f1`). If the spec has a timing model and HTTP or DNS criteria, it also reports qualifying `(protocol, source_host, destination)` groups, first detection time, latency, observed intervals, mean/stdev interval, qualifying window count, and whether cadence separates positive from benign datasets.

The sample positive datasets have callbacks at regular intervals (e.g., ~15s HTTP or ~30s DNS TXT). The benign lookalikes reach the same endpoints at irregular intervals. Both can have event-level matches; the timing result distinguishes them. Rates from these small synthetic files are examples, not estimates of production performance.

### Matching semantics

- Values within one field are alternatives: `image_contains: [curl, wget]` matches either image.
- Different populated fields must all match. HTTP `domains`/`methods` and DNS `domains`/`record_types` use case-insensitive exact matching; URI, User-Agent, DNS `query_contains`, and process fields use case-insensitive substring matching.
- An event type with no observable criteria never matches. Empty specs are rejected, and `timing_model.jitter_s` must be strictly less than `timing_model.interval_s`.
- Timing groups matching HTTP or DNS events by `(protocol, host, destination)`, sorts their timezone-aware `ts` values, and looks for `min_samples` consecutive events whose intervals are each within `interval_s ± jitter_s`. `min_samples` defaults to 3. Events without usable timestamps or grouping fields are counted as skipped.

Example:

```yaml
id: http_beacon_minimal
name: Periodic HTTP heartbeat to single domain
timing_model:
  interval_s: 15
  jitter_s: 3
  min_samples: 3
observables:
  http:
    domains: [example.com]
    uri_contains: [/heartbeat]
required_telemetry:
  - proxy/http logs with host, URI, source host, and timestamp
```

See [the JSON Schema](spec/schema.json) and [example specs](spec/examples) for the full format. A packaged copy of the schema is included so validation works after wheel installation.

## Generate repeatable sample telemetry

The simulator writes JSONL without sending traffic:

```bash
python simulator/generate_events.py --mode periodic-http --count 20 --out out/periodic.jsonl
python simulator/generate_events.py --mode irregular-http --count 20 --out out/irregular.jsonl
python simulator/generate_events.py --mode periodic-dns --domain heartbeat.example.com --interval-s 30 --jitter-s 5 --count 20 --out out/periodic_dns.jsonl
python simulator/generate_events.py --mode irregular-dns --domain heartbeat.example.com --interval-s 30 --jitter-s 5 --count 20 --out out/irregular_dns.jsonl
python simulator/generate_events.py --mode process --count 20 --out out/process.jsonl
```

`--seed`, `--start`, `--interval-s`, `--jitter-s`, `--host`, `--domain`, `--uri`, `--http-method`, `--user-agent`, `--dns-record-type`, and `--parent-image` control the generated samples. The default seed and start time make repeated runs byte-for-byte reproducible.

## Development

```bash
pytest -q
make demo
```

CI runs the tests, sample compilation, HTTP and DNS evaluation (JSON + Markdown), and synthetic event generation. The project is intended for repeatable detection research and review, not production deployment without local validation.

MIT licensed.
