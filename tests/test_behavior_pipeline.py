import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from beacon_to_blue.compiler import compile_behavior, load_behavior
from beacon_to_blue.evaluate import analyze_timing, build_report, format_markdown_report, iter_jsonl, match_event
from beacon_to_blue.schema import load_schema


EXAMPLE = Path("spec/examples/http_beacon_minimal.yml")
DNS_EXAMPLE = Path("spec/examples/dns_beacon_minimal.yml")


def test_matching_uses_or_within_fields_and_and_between_fields():
    behavior = {
        "id": "example",
        "observables": {
            "process_creation": {
                "image_contains": ["curl", "wget"],
                "command_line_contains": ["/heartbeat"],
            },
            "http": {"domains": ["example.com"], "uri_contains": ["/heartbeat", "/checkin"]},
        },
    }
    assert match_event(behavior, {"event_type": "process_creation", "image": "/bin/wget", "command_line": "wget /heartbeat"})
    assert not match_event(behavior, {"event_type": "process_creation", "image": "/bin/wget", "command_line": "wget /status"})
    assert match_event(behavior, {"event_type": "network_http", "http_host": "EXAMPLE.COM", "http_uri": "/checkin"})
    assert not match_event(behavior, {"event_type": "network_http", "http_host": "notexample.com", "http_uri": "/heartbeat"})
    assert not match_event({"observables": {"http": {"domains": ["example.com"]}}}, {"event_type": "process_creation"})


def test_compiler_emits_event_specific_rules_and_unique_suricata_ids():
    behavior = load_behavior(EXAMPLE)
    behavior["observables"]["http"]["domains"].append("second.example")
    artifacts = compile_behavior(behavior)
    files = artifacts.files()
    assert {"sigma.yml", "sigma_http.yml", "splunk.spl", "splunk_http.spl", "kql.kql", "kql_http.kql", "suricata.rules"} <= files.keys()
    assert yaml.safe_load(files["sigma.yml"])["logsource"]["category"] == "process_creation"
    assert yaml.safe_load(files["sigma_http.yml"])["logsource"]["category"] == "proxy"
    assert "http_host" in files["splunk_http.spl"]
    assert files["suricata.rules"].count("alert http") == 2
    assert len({line.split("sid:")[1].split(";")[0] for line in files["suricata.rules"].splitlines()}) == 2
    behavior["observables"].pop("process_creation")
    assert "sigma.yml" not in compile_behavior(behavior).files()


def test_timing_distinguishes_periodic_and_irregular_lookalikes():
    behavior = load_behavior(EXAMPLE)
    positive = list(iter_jsonl(Path("datasets/malicious_like/http_beacon_minimal.jsonl")))
    benign = list(iter_jsonl(Path("datasets/benign/http_lookalike.jsonl")))
    report = build_report(behavior, positive, benign)
    assert report["positive"]["timing"]["qualifying_groups"] == 1
    assert report["positive"]["timing"]["detections"][0]["latency_s"] == 29
    assert report["benign"]["hits"] > 0
    assert report["benign"]["timing"]["qualifying_groups"] == 0


def test_timing_does_not_combine_hosts_or_accept_missing_timestamps():
    behavior = load_behavior(EXAMPLE)
    base = {"event_type": "network_http", "http_host": "example.com", "http_uri": "/heartbeat"}
    events = [
        {**base, "host": "a", "ts": "2026-03-02T00:00:00Z"},
        {**base, "host": "b", "ts": "2026-03-02T00:00:15Z"},
        {**base, "host": "a", "ts": "2026-03-02T00:00:30Z"},
        {**base, "host": "a", "ts": "invalid"},
    ]
    result = analyze_timing(behavior, events)
    assert result["qualifying_groups"] == 0
    assert result["groups_evaluated"] == 2
    assert result["skipped_missing_or_invalid_timestamps"] == 1


def test_validation_rejects_empty_observables_and_bad_timing(tmp_path):
    path = tmp_path / "empty.yml"
    path.write_text("id: empty\nname: Empty\nobservables: {http: {domains: []}}\n")
    with pytest.raises(ValueError):
        load_behavior(path)
    path.write_text("id: bad\nname: Bad\nobservables: {http: {domains: [example.com]}}\ntiming_model: {interval_s: -1}\n")
    with pytest.raises(ValueError, match="interval_s"):
        load_behavior(path)


def test_packaged_schema_matches_public_schema():
    assert load_schema() == json.loads(Path("spec/schema.json").read_text())


def test_cli_compiles_directory_with_manifest(tmp_path):
    output = tmp_path / "artifacts"
    subprocess.run(
        [sys.executable, "-m", "beacon_to_blue.cli", "--input", "spec/examples", "--out", str(output)],
        check=True,
        capture_output=True,
        text=True,
    )
    manifest = json.loads((output / "http_beacon_minimal" / "manifest.json").read_text())
    assert "sigma_http.yml" in manifest["artifacts"]
    assert "splunk_beacon_hunt.spl" in manifest["artifacts"]
    assert "kql_beacon_hunt.kql" in manifest["artifacts"]
    assert "hunting_guide.md" in manifest["artifacts"]
    assert manifest["timing_model"]["interval_s"] == 15
    assert len(list(output.iterdir())) == len(list(Path("spec/examples").glob("*.yml")))
    http_only = load_behavior(EXAMPLE)
    http_only["observables"].pop("process_creation")
    http_only.pop("timing_model")
    updated = tmp_path / "http_only.yml"
    updated.write_text(yaml.safe_dump(http_only))
    subprocess.run(
        [sys.executable, "-m", "beacon_to_blue.cli", "--input", str(updated), "--out", str(output)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert not (output / "http_beacon_minimal" / "sigma.yml").exists()
    assert not (output / "http_beacon_minimal" / "splunk_beacon_hunt.spl").exists()
    assert not (output / "http_beacon_minimal" / "kql_beacon_hunt.kql").exists()
    assert (output / "http_beacon_minimal" / "sigma_http.yml").exists()
    assert (output / "http_beacon_minimal" / "hunting_guide.md").exists()


def test_simulator_generated_traffic_exercises_timing_detector(tmp_path):
    datasets = []
    for mode in ("periodic-http", "irregular-http"):
        path = tmp_path / f"{mode}.jsonl"
        subprocess.run(
            [sys.executable, "simulator/generate_events.py", "--mode", mode, "--count", "8", "--out", str(path)],
            check=True,
            capture_output=True,
            text=True,
        )
        datasets.append(list(iter_jsonl(path)))
    report = build_report(load_behavior(EXAMPLE), *datasets)
    assert report["positive"]["timing"]["qualifying_groups"] == 1
    assert report["benign"]["timing"]["qualifying_groups"] == 0
    assert report["summary"]["timing_level"]["separated"] is True


def test_extended_process_http_and_dns_matching():
    behavior = {
        "id": "extended_combo",
        "observables": {
            "process_creation": {
                "image_contains": ["python"],
                "parent_image_contains": ["cron"],
                "command_line_contains": ["agent.py"],
            },
            "http": {
                "domains": ["c2.example"],
                "uri_contains": ["/api/poll"],
                "methods": ["POST"],
                "user_agent_contains": ["python-requests"],
            },
            "dns": {
                "domains": ["heartbeat.example.com"],
                "record_types": ["TXT"],
            },
        },
    }
    assert match_event(
        behavior,
        {
            "event_type": "process_creation",
            "image": "/usr/bin/python3",
            "parent_image": "/usr/sbin/cron",
            "command_line": "python3 /opt/agent.py",
        },
    )
    assert not match_event(
        behavior,
        {
            "event_type": "process_creation",
            "image": "/usr/bin/python3",
            "parent_image": "/bin/bash",
            "command_line": "python3 /opt/agent.py",
        },
    )
    assert match_event(
        behavior,
        {
            "event_type": "network_http",
            "http_host": "C2.EXAMPLE",
            "http_uri": "/api/poll?id=1",
            "http_method": "post",
            "http_user_agent": "python-requests/2.31",
        },
    )
    assert not match_event(
        behavior,
        {
            "event_type": "network_http",
            "http_host": "c2.example",
            "http_uri": "/api/poll?id=1",
            "http_method": "GET",
            "http_user_agent": "python-requests/2.31",
        },
    )
    assert match_event(
        behavior,
        {
            "event_type": "network_dns",
            "dns_query": "HEARTBEAT.EXAMPLE.COM",
            "dns_record_type": "txt",
        },
    )
    assert not match_event(
        behavior,
        {
            "event_type": "network_dns",
            "dns_query": "heartbeat.example.com",
            "dns_record_type": "A",
        },
    )


def test_validation_rejects_jitter_ge_interval_and_process_only_timing(tmp_path):
    path = tmp_path / "bad_jitter.yml"
    path.write_text(
        "id: bad_jitter\nname: Bad Jitter\n"
        "observables: {http: {domains: [example.com]}}\n"
        "timing_model: {interval_s: 10, jitter_s: 10}\n"
    )
    with pytest.raises(ValueError, match="jitter_s"):
        load_behavior(path)

    path.write_text(
        "id: proc_timing\nname: Proc Timing\n"
        "observables: {process_creation: {image_contains: [curl]}}\n"
        "timing_model: {interval_s: 10, jitter_s: 2}\n"
    )
    with pytest.raises(ValueError, match="HTTP or DNS"):
        load_behavior(path)


def test_compiler_emits_exact_suricata_dns_cadence_hunts_and_hunting_guide():
    http_behavior = load_behavior(EXAMPLE)
    http_behavior["observables"]["http"]["methods"] = ["POST"]
    http_behavior["observables"]["http"]["user_agent_contains"] = ["curl/"]
    http_behavior["observables"]["process_creation"]["parent_image_contains"] = ["cron"]
    http_files = compile_behavior(http_behavior).files()

    assert "ParentImage|contains" in http_files["sigma.yml"]
    assert "InitiatingProcessFolderPath" in http_files["kql.kql"]
    assert 'http.host; content:"example.com"; bsize:11; nocase;' in http_files["suricata.rules"]
    assert 'http.uri; content:"/heartbeat"; nocase;' in http_files["suricata.rules"]
    assert 'http.method; content:"POST"; bsize:4;' in http_files["suricata.rules"]
    assert 'http.user_agent; content:"curl/"; nocase;' in http_files["suricata.rules"]
    assert "streamstats" in http_files["splunk_beacon_hunt.spl"]
    assert "datetime_diff" in http_files["kql_beacon_hunt.kql"]
    assert "# Hunting Guide:" in http_files["hunting_guide.md"]

    dns_behavior = load_behavior(DNS_EXAMPLE)
    dns_files = compile_behavior(dns_behavior).files()
    assert {"sigma_dns.yml", "splunk_dns.spl", "kql_dns.kql", "suricata.rules", "splunk_beacon_hunt.spl", "kql_beacon_hunt.kql", "hunting_guide.md"} <= dns_files.keys()
    assert yaml.safe_load(dns_files["sigma_dns.yml"])["logsource"]["category"] == "dns_query"
    assert "DnsEvents" in dns_files["kql_dns.kql"]
    assert "alert dns" in dns_files["suricata.rules"]
    assert 'dns.query; content:"heartbeat.example.com"; bsize:21; nocase;' in dns_files["suricata.rules"]
    assert "dns_query" in dns_files["splunk_beacon_hunt.spl"]
    assert "DnsEvents" in dns_files["kql_beacon_hunt.kql"]


def test_dns_timing_evaluation_and_markdown_report(tmp_path):
    behavior = load_behavior(DNS_EXAMPLE)
    positive = list(iter_jsonl(Path("datasets/malicious_like/dns_beacon_minimal.jsonl")))
    benign = list(iter_jsonl(Path("datasets/benign/dns_lookalike.jsonl")))
    report = build_report(behavior, positive, benign)
    assert report["positive"]["timing"]["qualifying_groups"] == 1
    assert report["benign"]["timing"]["qualifying_groups"] == 0
    assert report["summary"]["timing_level"]["separated"] is True
    det = report["positive"]["timing"]["detections"][0]
    assert det["protocol"] == "dns"
    assert det["dns_query"] == "heartbeat.example.com"
    assert det["qualifying_windows"] >= 1
    assert "mean_interval_s" in det and "stdev_interval_s" in det

    md = format_markdown_report(report)
    assert "# Evaluation Report: `dns_beacon_minimal`" in md
    assert "Cadence separated positive from benign" in md

    json_out = tmp_path / "dns_report.json"
    md_out = tmp_path / "dns_report.md"
    subprocess.run(
        [
            sys.executable, "-m", "beacon_to_blue.evaluate",
            "--behavior", str(DNS_EXAMPLE),
            "--positive", "datasets/malicious_like/dns_beacon_minimal.jsonl",
            "--benign", "datasets/benign/dns_lookalike.jsonl",
            "--out", str(json_out),
            "--markdown-out", str(md_out),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert json.loads(json_out.read_text())["summary"]["timing_level"]["separated"] is True
    assert "# Evaluation Report: `dns_beacon_minimal`" in md_out.read_text()


def test_simulator_dns_modes_exercise_timing_detector(tmp_path):
    datasets = []
    for mode in ("periodic-dns", "irregular-dns"):
        path = tmp_path / f"{mode}.jsonl"
        subprocess.run(
            [
                sys.executable, "simulator/generate_events.py",
                "--mode", mode,
                "--domain", "heartbeat.example.com",
                "--interval-s", "30",
                "--jitter-s", "5",
                "--count", "8",
                "--out", str(path),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        datasets.append(list(iter_jsonl(path)))
    report = build_report(load_behavior(DNS_EXAMPLE), *datasets)
    assert report["positive"]["timing"]["qualifying_groups"] == 1
    assert report["benign"]["timing"]["qualifying_groups"] == 0
    assert report["summary"]["timing_level"]["separated"] is True
