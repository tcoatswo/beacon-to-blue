"""Compile a behavior spec into auditable, event-specific detection artifacts."""

from __future__ import annotations

import itertools
import json
import uuid
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

from .schema import load_schema

ARTIFACT_NAMES = (
    "sigma.yml",
    "splunk.spl",
    "kql.kql",
    "sigma_http.yml",
    "splunk_http.spl",
    "kql_http.kql",
    "sigma_dns.yml",
    "splunk_dns.spl",
    "kql_dns.kql",
    "suricata.rules",
    "splunk_beacon_hunt.spl",
    "kql_beacon_hunt.kql",
    "hunting_guide.md",
)


def load_behavior(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw) if path.suffix.lower() in {".yml", ".yaml"} else json.loads(raw)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise ValueError(f"Cannot read behavior spec {path}: {exc}") from exc

    errors = sorted(Draft202012Validator(load_schema()).iter_errors(data), key=lambda e: str(e.path))
    if errors:
        msg = "\n".join(f"- {'.'.join(map(str, e.path)) or '<root>'}: {e.message}" for e in errors)
        raise ValueError(f"Behavior spec validation failed for {path}:\n{msg}")
    obs = data["observables"]
    if not any(values for group in obs.values() for values in group.values()):
        raise ValueError(f"Behavior spec validation failed for {path}: at least one observable value is required")
    timing = data.get("timing_model")
    if timing:
        has_http = any(obs.get("http", {}).values())
        has_dns = any(obs.get("dns", {}).values())
        if not (has_http or has_dns):
            raise ValueError(
                f"Behavior spec validation failed for {path}: timing_model requires HTTP or DNS observables"
            )
        if timing.get("jitter_s", 0) >= timing["interval_s"]:
            raise ValueError(
                f"Behavior spec validation failed for {path}: timing_model.jitter_s must be less than interval_s"
            )
    return data


@dataclass
class CompiledArtifacts:
    behavior_id: str
    sigma_rule: str | None = None
    splunk_spl: str | None = None
    kql: str | None = None
    sigma_http_rule: str | None = None
    splunk_http_spl: str | None = None
    kql_http: str | None = None
    sigma_dns_rule: str | None = None
    splunk_dns_spl: str | None = None
    kql_dns: str | None = None
    suricata_rule: str | None = None
    splunk_beacon_hunt: str | None = None
    kql_beacon_hunt: str | None = None
    hunting_guide: str | None = None

    def files(self) -> dict[str, str]:
        content = {
            "sigma.yml": self.sigma_rule,
            "splunk.spl": self.splunk_spl,
            "kql.kql": self.kql,
            "sigma_http.yml": self.sigma_http_rule,
            "splunk_http.spl": self.splunk_http_spl,
            "kql_http.kql": self.kql_http,
            "sigma_dns.yml": self.sigma_dns_rule,
            "splunk_dns.spl": self.splunk_dns_spl,
            "kql_dns.kql": self.kql_dns,
            "suricata.rules": self.suricata_rule,
            "splunk_beacon_hunt.spl": self.splunk_beacon_hunt,
            "kql_beacon_hunt.kql": self.kql_beacon_hunt,
            "hunting_guide.md": self.hunting_guide,
        }
        return {
            name: value + ("" if value.endswith("\n") else "\n")
            for name, value in content.items()
            if value is not None
        }


def _quoted(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _splunk_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("*", "\\*")


def _splunk_value(value: str, exact: bool = False) -> str:
    escaped = _splunk_escape(value)
    return f'"{escaped}"' if exact else f'"*{escaped}*"'


def _any_clause(field: str, values: list[str], dialect: str, exact: bool = False) -> str:
    if dialect == "splunk":
        parts = [f"{field}={_splunk_value(v, exact=exact)}" for v in values]
        return "(" + " OR ".join(parts) + ")"
    parts = [f"{field} {'=~' if exact else 'contains'} {_quoted(v)}" for v in values]
    return "(" + " or ".join(parts) + ")"


def _sigma(behavior: dict[str, Any], category: str, selection: dict[str, Any], suffix: str) -> str:
    rule: dict[str, Any] = {
        "title": behavior["name"] + suffix,
        "id": str(uuid.uuid5(uuid.NAMESPACE_URL, "beacon-to-blue:" + behavior["id"] + ":" + category)),
        "status": "experimental",
        "description": behavior.get("description", ""),
        "logsource": {"category": category},
        "detection": {"selection": selection, "condition": "selection"},
        "falsepositives": behavior.get("false_positive_notes", []),
        "level": "medium",
    }
    techniques = [
        tag for tag in behavior.get("tactics_techniques", [])
        if tag.upper().startswith("T") and not tag.upper().startswith("TA")
    ]
    if techniques:
        rule["tags"] = [f"attack.{tag.lower()}" for tag in techniques]
    return yaml.safe_dump(rule, sort_keys=False)


def _suricata_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace(";", "\\;").replace("|", "\\|")


def _next_sid(seed_text: str, used: set[int]) -> int:
    sid = 9000000 + zlib.crc32(seed_text.encode("utf-8")) % 1000000
    while sid in used:
        sid = 9000000 + ((sid - 9000000 + 1) % 1000000)
    used.add(sid)
    return sid


def _build_suricata_rules(
    behavior: dict[str, Any],
    http: dict[str, Any],
    dns: dict[str, Any],
) -> str | None:
    bid = behavior["id"]
    name = _suricata_escape(behavior["name"])
    rules: list[str] = []
    used_sids: set[int] = set()

    domains = http.get("domains", [])
    uris = http.get("uri_contains", [])
    methods = http.get("methods", [])
    user_agents = http.get("user_agent_contains", [])
    if domains or uris or methods or user_agents:
        domain_opts = domains or [None]
        uri_opts = uris or [None]
        method_opts = methods or [None]
        ua_opts = user_agents or [None]
        for domain, uri, method, ua in itertools.product(domain_opts, uri_opts, method_opts, ua_opts):
            clauses: list[str] = []
            if method is not None:
                m_len = len(method.encode("utf-8"))
                clauses.append(f'http.method; content:"{_suricata_escape(method)}"; bsize:{m_len};')
            if domain is not None:
                d_len = len(domain.encode("utf-8"))
                clauses.append(f'http.host; content:"{_suricata_escape(domain)}"; bsize:{d_len}; nocase;')
            if uri is not None:
                clauses.append(f'http.uri; content:"{_suricata_escape(uri)}"; nocase;')
            if ua is not None:
                clauses.append(f'http.user_agent; content:"{_suricata_escape(ua)}"; nocase;')
            seed = f"{bid}:http:{domain}:{uri}:{method}:{ua}"
            sid = _next_sid(seed, used_sids)
            rules.append(
                f'alert http any any -> any any (msg:"{name}"; '
                + " ".join(clauses)
                + f" sid:{sid}; rev:1;)"
            )

    dns_domains = dns.get("domains", [])
    dns_queries = dns.get("query_contains", [])
    if dns_domains or dns_queries:
        for domain, fragment in itertools.product(dns_domains or [None], dns_queries or [None]):
            clauses = ["dns.query;"]
            if domain is not None:
                d_len = len(domain.encode("utf-8"))
                clauses.append(f'content:"{_suricata_escape(domain)}"; bsize:{d_len}; nocase;')
            if fragment is not None:
                clauses.append(f'content:"{_suricata_escape(fragment)}"; nocase;')
            sid = _next_sid(f"{bid}:dns:{domain}:{fragment}", used_sids)
            rules.append(
                f'alert dns any any -> any any (msg:"{name} - DNS"; '
                + " ".join(clauses)
                + f" sid:{sid}; rev:1;)"
            )

    return "\n".join(rules) if rules else None


def _build_cadence_hunts(
    behavior: dict[str, Any],
    http_spl_clauses: list[str],
    http_kql_clauses: list[str],
    dns_spl_clauses: list[str],
    dns_kql_clauses: list[str],
) -> tuple[str | None, str | None]:
    model = behavior.get("timing_model")
    if not model:
        return None, None
    interval = model["interval_s"]
    jitter = model.get("jitter_s", 0)
    min_samples = model.get("min_samples", 3)
    min_intervals = min_samples - 1
    low = max(0, interval - jitter)
    high = interval + jitter

    spl_sections: list[str] = []
    kql_sections: list[str] = []

    if http_spl_clauses:
        spl_sections.append(
            f"`comment(\"HTTP cadence hunt for {behavior['id']}: interval={interval}s +/- {jitter}s, min_samples={min_samples}\")`\n"
            "index=* sourcetype=* event_type=network_http\n"
            f"| search {' AND '.join(http_spl_clauses)}\n"
            "| sort 0 host http_host _time\n"
            "| streamstats current=f last(_time) as prev_time by host http_host\n"
            "| eval delta_s = _time - prev_time\n"
            f"| where isnotnull(delta_s) AND delta_s >= {low} AND delta_s <= {high}\n"
            "| stats count as matching_intervals avg(delta_s) as mean_interval_s stdev(delta_s) as stdev_interval_s min(_time) as first_seen max(_time) as last_seen by host http_host\n"
            f"| where matching_intervals >= {min_intervals}"
        )
        kql_sections.append(
            f"// HTTP cadence hunt for {behavior['id']}: interval={interval}s +/- {jitter}s, min_samples={min_samples}\n"
            "CommonSecurityLog\n"
            "| extend SourceHost = tostring(SourceIP), http_host = tostring(DestinationHostName), "
            "http_uri = tostring(RequestURL), http_method = tostring(RequestMethod), "
            "http_user_agent = tostring(RequestClientApplication)\n"
            f"| where {' and '.join(http_kql_clauses)}\n"
            "| sort by SourceHost asc, http_host asc, TimeGenerated asc\n"
            "| serialize\n"
            "| extend PrevTime = prev(TimeGenerated), PrevSource = prev(SourceHost), PrevDest = prev(http_host)\n"
            "| where SourceHost == PrevSource and http_host == PrevDest\n"
            "| extend DeltaSec = datetime_diff('second', TimeGenerated, PrevTime)\n"
            f"| where DeltaSec between ({low} .. {high})\n"
            "| summarize MatchingIntervals = count(), MeanIntervalSec = avg(DeltaSec), StdevIntervalSec = stdev(DeltaSec), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by SourceHost, http_host\n"
            f"| where MatchingIntervals >= {min_intervals}"
        )

    if dns_spl_clauses:
        spl_sections.append(
            f"`comment(\"DNS cadence hunt for {behavior['id']}: interval={interval}s +/- {jitter}s, min_samples={min_samples}\")`\n"
            "index=* sourcetype=* event_type=network_dns\n"
            f"| search {' AND '.join(dns_spl_clauses)}\n"
            "| sort 0 host dns_query _time\n"
            "| streamstats current=f last(_time) as prev_time by host dns_query\n"
            "| eval delta_s = _time - prev_time\n"
            f"| where isnotnull(delta_s) AND delta_s >= {low} AND delta_s <= {high}\n"
            "| stats count as matching_intervals avg(delta_s) as mean_interval_s stdev(delta_s) as stdev_interval_s min(_time) as first_seen max(_time) as last_seen by host dns_query\n"
            f"| where matching_intervals >= {min_intervals}"
        )
        kql_sections.append(
            f"// DNS cadence hunt for {behavior['id']}: interval={interval}s +/- {jitter}s, min_samples={min_samples}\n"
            "DnsEvents\n"
            "| extend SourceHost = tostring(Computer), dns_query = tostring(Name), dns_record_type = tostring(QueryType)\n"
            f"| where {' and '.join(dns_kql_clauses)}\n"
            "| sort by SourceHost asc, dns_query asc, TimeGenerated asc\n"
            "| serialize\n"
            "| extend PrevTime = prev(TimeGenerated), PrevSource = prev(SourceHost), PrevDest = prev(dns_query)\n"
            "| where SourceHost == PrevSource and dns_query == PrevDest\n"
            "| extend DeltaSec = datetime_diff('second', TimeGenerated, PrevTime)\n"
            f"| where DeltaSec between ({low} .. {high})\n"
            "| summarize MatchingIntervals = count(), MeanIntervalSec = avg(DeltaSec), StdevIntervalSec = stdev(DeltaSec), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by SourceHost, dns_query\n"
            f"| where MatchingIntervals >= {min_intervals}"
        )

    return (
        "\n\n".join(spl_sections) if spl_sections else None,
        "\n\n".join(kql_sections) if kql_sections else None,
    )


def _build_hunting_guide(behavior: dict[str, Any], artifact_files: list[str]) -> str:
    lines: list[str] = [
        f"# Hunting Guide: {behavior['name']}",
        "",
        f"- **Behavior ID:** `{behavior['id']}`",
    ]
    if behavior.get("description"):
        lines.append(f"- **Description:** {behavior['description']}")
    if behavior.get("tactics_techniques"):
        tags = ", ".join(f"`{t}`" for t in behavior["tactics_techniques"])
        lines.append(f"- **MITRE ATT&CK:** {tags}")

    lines.extend(["", "## Observables"])
    obs = behavior["observables"]
    for group_name, fields in obs.items():
        populated = {k: v for k, v in fields.items() if v}
        if not populated:
            continue
        lines.append(f"### `{group_name}`")
        for key, values in populated.items():
            formatted = ", ".join(f"`{v}`" for v in values)
            lines.append(f"- `{key}`: {formatted}")

    timing = behavior.get("timing_model")
    if timing:
        interval = timing["interval_s"]
        jitter = timing.get("jitter_s", 0)
        min_samples = timing.get("min_samples", 3)
        lines.extend([
            "",
            "## Cadence Model",
            f"- **Expected interval:** `{interval}s` (±`{jitter}s` jitter, window `{max(0, interval - jitter)}s`–`{interval + jitter}s`)",
            f"- **Minimum consecutive samples:** `{min_samples}`",
        ])
        if timing.get("notes"):
            lines.append(f"- **Notes:** {timing['notes']}")

    if behavior.get("required_telemetry"):
        lines.extend(["", "## Required Telemetry"])
        for item in behavior["required_telemetry"]:
            lines.append(f"- {item}")

    if behavior.get("assumptions"):
        lines.extend(["", "## Assumptions"])
        for item in behavior["assumptions"]:
            lines.append(f"- {item}")

    if behavior.get("false_positive_notes"):
        lines.extend(["", "## False Positives & Tuning"])
        for item in behavior["false_positive_notes"]:
            lines.append(f"- {item}")

    lines.extend(["", "## Generated Artifacts"])
    for name in sorted(artifact_files):
        lines.append(f"- `{name}`")

    return "\n".join(lines) + "\n"


def compile_behavior(behavior: dict[str, Any]) -> CompiledArtifacts:
    """Generate separate process, HTTP, DNS, Suricata, and cadence-hunting artifacts."""
    bid = behavior["id"]
    obs = behavior["observables"]
    proc = obs.get("process_creation", {})
    http = obs.get("http", {})
    dns = obs.get("dns", {})
    result = CompiledArtifacts(behavior_id=bid)

    image = proc.get("image_contains", [])
    parent_image = proc.get("parent_image_contains", [])
    command = proc.get("command_line_contains", [])
    if image or parent_image or command:
        selection: dict[str, Any] = {}
        clauses: list[str] = []
        kql_clauses: list[str] = []
        kql_extends = ["Image = tostring(FolderPath)", "CommandLine = tostring(ProcessCommandLine)"]
        if image:
            selection["Image|contains"] = image
            clauses.append(_any_clause("image", image, "splunk"))
            kql_clauses.append(_any_clause("Image", image, "kql"))
        if parent_image:
            selection["ParentImage|contains"] = parent_image
            clauses.append(_any_clause("parent_image", parent_image, "splunk"))
            kql_extends.append("ParentImage = tostring(InitiatingProcessFolderPath)")
            kql_clauses.append(_any_clause("ParentImage", parent_image, "kql"))
        if command:
            selection["CommandLine|contains"] = command
            clauses.append(_any_clause("command_line", command, "splunk"))
            kql_clauses.append(_any_clause("CommandLine", command, "kql"))
        result.sigma_rule = _sigma(behavior, "process_creation", selection, " - process")
        result.splunk_spl = "index=* sourcetype=* event_type=process_creation | search " + " AND ".join(clauses)
        result.kql = (
            "DeviceProcessEvents\n"
            f"| extend {', '.join(kql_extends)}\n"
            "| where " + " and ".join(kql_clauses)
        )

    http_spl_clauses: list[str] = []
    http_kql_clauses: list[str] = []
    domains = http.get("domains", [])
    uris = http.get("uri_contains", [])
    methods = http.get("methods", [])
    user_agents = http.get("user_agent_contains", [])
    if domains or uris or methods or user_agents:
        selection = {}
        kql_extends = ["http_host = tostring(DestinationHostName)", "http_uri = tostring(RequestURL)"]
        if domains:
            selection["http_host"] = domains
            http_spl_clauses.append(_any_clause("http_host", domains, "splunk", exact=True))
            http_kql_clauses.append(_any_clause("http_host", domains, "kql", exact=True))
        if uris:
            selection["http_uri|contains"] = uris
            http_spl_clauses.append(_any_clause("http_uri", uris, "splunk"))
            http_kql_clauses.append(_any_clause("http_uri", uris, "kql"))
        if methods:
            selection["http_method"] = methods
            http_spl_clauses.append(_any_clause("http_method", methods, "splunk", exact=True))
            kql_extends.append("http_method = tostring(RequestMethod)")
            http_kql_clauses.append(_any_clause("http_method", methods, "kql", exact=True))
        if user_agents:
            selection["http_user_agent|contains"] = user_agents
            http_spl_clauses.append(_any_clause("http_user_agent", user_agents, "splunk"))
            kql_extends.append("http_user_agent = tostring(RequestClientApplication)")
            http_kql_clauses.append(_any_clause("http_user_agent", user_agents, "kql"))
        result.sigma_http_rule = _sigma(behavior, "proxy", selection, " - HTTP")
        result.splunk_http_spl = (
            "index=* sourcetype=* event_type=network_http | search " + " AND ".join(http_spl_clauses)
        )
        result.kql_http = (
            "CommonSecurityLog\n"
            f"| extend {', '.join(kql_extends)}\n"
            "| where " + " and ".join(http_kql_clauses)
        )

    dns_spl_clauses: list[str] = []
    dns_kql_clauses: list[str] = []
    dns_domains = dns.get("domains", [])
    dns_queries = dns.get("query_contains", [])
    dns_rtypes = dns.get("record_types", [])
    if dns_domains or dns_queries or dns_rtypes:
        selection = {}
        kql_extends = ["dns_query = tostring(Name)"]
        if dns_domains:
            selection["QueryName"] = dns_domains
            dns_spl_clauses.append(_any_clause("dns_query", dns_domains, "splunk", exact=True))
            dns_kql_clauses.append(_any_clause("dns_query", dns_domains, "kql", exact=True))
        if dns_queries:
            selection["QueryName|contains"] = dns_queries
            dns_spl_clauses.append(_any_clause("dns_query", dns_queries, "splunk"))
            dns_kql_clauses.append(_any_clause("dns_query", dns_queries, "kql"))
        if dns_rtypes:
            selection["QueryType"] = dns_rtypes
            dns_spl_clauses.append(_any_clause("dns_record_type", dns_rtypes, "splunk", exact=True))
            kql_extends.append("dns_record_type = tostring(QueryType)")
            dns_kql_clauses.append(_any_clause("dns_record_type", dns_rtypes, "kql", exact=True))
        result.sigma_dns_rule = _sigma(behavior, "dns_query", selection, " - DNS")
        result.splunk_dns_spl = (
            "index=* sourcetype=* event_type=network_dns | search " + " AND ".join(dns_spl_clauses)
        )
        result.kql_dns = (
            "DnsEvents\n"
            f"| extend {', '.join(kql_extends)}\n"
            "| where " + " and ".join(dns_kql_clauses)
        )

    result.suricata_rule = _build_suricata_rules(behavior, http, dns)
    result.splunk_beacon_hunt, result.kql_beacon_hunt = _build_cadence_hunts(
        behavior,
        http_spl_clauses,
        http_kql_clauses,
        dns_spl_clauses,
        dns_kql_clauses,
    )
    generated_names = list(result.files().keys()) + ["hunting_guide.md"]
    result.hunting_guide = _build_hunting_guide(behavior, generated_names)
    return result
