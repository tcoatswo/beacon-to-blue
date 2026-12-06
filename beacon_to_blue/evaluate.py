"""Evaluate observable matches and periodic network sequences in synthetic JSONL."""

from __future__ import annotations

import argparse
import json
import statistics
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from .compiler import load_behavior


def iter_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as stream:
        for number, line in enumerate(stream, start=1):
            if line.strip():
                try:
                    event = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{path}:{number}: invalid JSON: {exc.msg}") from exc
                if not isinstance(event, dict):
                    raise ValueError(f"{path}:{number}: expected a JSON object")
                yield event


def _contains_any(value: Any, terms: list[str]) -> bool:
    return not terms or any(term.casefold() in str(value or "").casefold() for term in terms)


def _exact_any(value: Any, allowed: list[str]) -> bool:
    if not allowed:
        return True
    normalized = str(value or "").casefold()
    return any(normalized == candidate.casefold() for candidate in allowed)


def match_event(behavior: dict[str, Any], event: dict[str, Any]) -> bool:
    obs = behavior.get("observables", {})
    event_type = event.get("event_type")
    if event_type == "process_creation":
        proc = obs.get("process_creation", {})
        if not any(proc.values()):
            return False
        return (
            _contains_any(event.get("image"), proc.get("image_contains", []))
            and _contains_any(event.get("parent_image"), proc.get("parent_image_contains", []))
            and _contains_any(event.get("command_line"), proc.get("command_line_contains", []))
        )
    if event_type == "network_http":
        http = obs.get("http", {})
        if not any(http.values()):
            return False
        return (
            _exact_any(event.get("http_host"), http.get("domains", []))
            and _contains_any(event.get("http_uri"), http.get("uri_contains", []))
            and _exact_any(event.get("http_method"), http.get("methods", []))
            and _contains_any(event.get("http_user_agent"), http.get("user_agent_contains", []))
        )
    if event_type == "network_dns":
        dns = obs.get("dns", {})
        if not any(dns.values()):
            return False
        return (
            _exact_any(event.get("dns_query"), dns.get("domains", []))
            and _contains_any(event.get("dns_query"), dns.get("query_contains", []))
            and _exact_any(event.get("dns_record_type"), dns.get("record_types", []))
        )
    return False


def score(behavior: dict[str, Any], events: list[dict[str, Any]]) -> tuple[int, int]:
    indices = [index for index, event in enumerate(events, start=1) if match_event(behavior, event)]
    return len(indices), indices[0] if indices else -1


def analyze_timing(behavior: dict[str, Any], events: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Find interval-conforming periodic runs for each endpoint on each source host."""
    model = behavior.get("timing_model")
    obs = behavior.get("observables", {})
    has_http = any(obs.get("http", {}).values())
    has_dns = any(obs.get("dns", {}).values())
    if not model or not (has_http or has_dns):
        return None

    interval = model["interval_s"]
    jitter = model.get("jitter_s", 0)
    min_samples = model.get("min_samples", 3)
    low = max(0, interval - jitter)
    high = interval + jitter

    groups: dict[tuple[str, str, str], list[datetime]] = defaultdict(list)
    skipped = 0
    for event in events:
        event_type = event.get("event_type")
        if event_type == "network_http" and has_http:
            protocol = "http"
            dest_raw = event.get("http_host")
        elif event_type == "network_dns" and has_dns:
            protocol = "dns"
            dest_raw = event.get("dns_query")
        else:
            continue
        if not match_event(behavior, event):
            continue
        try:
            stamp = datetime.fromisoformat(str(event["ts"]).replace("Z", "+00:00"))
            if stamp.tzinfo is None:
                raise ValueError("timezone required")
        except (KeyError, TypeError, ValueError):
            skipped += 1
            continue
        if not event.get("host") or not dest_raw:
            skipped += 1
            continue
        key = (protocol, str(event["host"]), str(dest_raw).casefold())
        groups[key].append(stamp)

    detections = []
    for (protocol, source_host, dest), stamps in sorted(groups.items()):
        stamps.sort()
        first_window: list[datetime] | None = None
        first_deltas: list[float] | None = None
        qualifying_windows = 0
        for end in range(min_samples - 1, len(stamps)):
            window = stamps[end - min_samples + 1:end + 1]
            deltas = [(b - a).total_seconds() for a, b in zip(window, window[1:])]
            if all(low <= delta <= high for delta in deltas):
                qualifying_windows += 1
                if first_window is None:
                    first_window = window
                    first_deltas = deltas
        if first_window is not None and first_deltas is not None:
            record: dict[str, Any] = {
                "protocol": protocol,
                "source_host": source_host,
                "destination": dest,
                "first_event_ts": first_window[0].isoformat(),
                "detected_at_ts": first_window[-1].isoformat(),
                "latency_s": (first_window[-1] - first_window[0]).total_seconds(),
                "observed_intervals_s": first_deltas,
                "mean_interval_s": round(statistics.mean(first_deltas), 3),
                "stdev_interval_s": round(statistics.pstdev(first_deltas), 3),
                "qualifying_windows": qualifying_windows,
            }
            if protocol == "http":
                record["http_host"] = dest
            else:
                record["dns_query"] = dest
            detections.append(record)

    return {
        "interval_s": interval,
        "jitter_s": jitter,
        "min_samples": min_samples,
        "groups_evaluated": len(groups),
        "qualifying_groups": len(detections),
        "skipped_missing_or_invalid_timestamps": skipped,
        "detections": detections,
    }


def build_report(
    behavior: dict[str, Any],
    positive: list[dict[str, Any]],
    benign: list[dict[str, Any]],
) -> dict[str, Any]:
    report: dict[str, Any] = {"behavior_id": behavior["id"]}
    for label, events in (("positive", positive), ("benign", benign)):
        hits, first = score(behavior, events)
        report[label] = {
            "events": len(events),
            "hits": hits,
            "hit_rate" if label == "positive" else "false_positive_rate": hits / len(events) if events else 0,
            "first_hit_event_index": first,
        }
        timing = analyze_timing(behavior, events)
        if timing is not None:
            report[label]["timing"] = timing

    tp = report["positive"]["hits"]
    fp = report["benign"]["hits"]
    fn = report["positive"]["events"] - tp
    tn = report["benign"]["events"] - fp
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    summary: dict[str, Any] = {
        "event_level": {
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "true_negatives": tn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
        }
    }
    if "timing" in report["positive"]:
        pos_groups = report["positive"]["timing"]["qualifying_groups"]
        ben_groups = report["benign"]["timing"]["qualifying_groups"]
        summary["timing_level"] = {
            "positive_qualifying_groups": pos_groups,
            "benign_qualifying_groups": ben_groups,
            "separated": pos_groups > 0 and ben_groups == 0,
        }
    report["summary"] = summary
    return report


def format_markdown_report(report: dict[str, Any]) -> str:
    pos = report["positive"]
    ben = report["benign"]
    ev = report["summary"]["event_level"]
    lines = [
        f"# Evaluation Report: `{report['behavior_id']}`",
        "",
        "## Event-Level Results",
        "| Dataset | Events | Hits | Rate | First Hit Index |",
        "| --- | ---: | ---: | ---: | ---: |",
        f"| Positive | {pos['events']} | {pos['hits']} | {pos['hit_rate']:.2%} | {pos['first_hit_event_index']} |",
        f"| Benign | {ben['events']} | {ben['hits']} | {ben['false_positive_rate']:.2%} | {ben['first_hit_event_index']} |",
        "",
        f"- **Precision:** `{ev['precision']:.4f}` | **Recall:** `{ev['recall']:.4f}` | **F1:** `{ev['f1']:.4f}`",
    ]
    if "timing" in pos:
        t_pos = pos["timing"]
        t_ben = ben["timing"]
        t_sum = report["summary"]["timing_level"]
        lines.extend([
            "",
            "## Cadence (Timing) Results",
            f"- **Model:** `{t_pos['interval_s']}s` ± `{t_pos['jitter_s']}s` (min samples: `{t_pos['min_samples']}`)",
            f"- **Positive qualifying groups:** `{t_pos['qualifying_groups']}` / `{t_pos['groups_evaluated']}`",
            f"- **Benign qualifying groups:** `{t_ben['qualifying_groups']}` / `{t_ben['groups_evaluated']}`",
            f"- **Cadence separated positive from benign:** `{t_sum['separated']}`",
        ])
        if t_pos["detections"]:
            lines.extend([
                "",
                "| Protocol | Source Host | Destination | Latency (s) | Mean Interval (s) | Stdev (s) | Qualifying Windows |",
                "| --- | --- | --- | ---: | ---: | ---: | ---: |",
            ])
            for det in t_pos["detections"]:
                lines.append(
                    f"| {det['protocol']} | `{det['source_host']}` | `{det['destination']}` | "
                    f"{det['latency_s']} | {det['mean_interval_s']} | {det['stdev_interval_s']} | "
                    f"{det['qualifying_windows']} |"
                )
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--behavior", type=Path, required=True)
    ap.add_argument("--positive", type=Path, required=True)
    ap.add_argument("--benign", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--markdown-out", type=Path, help="Optional Markdown summary report output path")
    args = ap.parse_args()

    report = build_report(
        load_behavior(args.behavior),
        list(iter_jsonl(args.positive)),
        list(iter_jsonl(args.benign)),
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(args.out)
    if args.markdown_out is not None:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(format_markdown_report(report), encoding="utf-8")
        print(args.markdown_out)


if __name__ == "__main__":
    main()
