.PHONY: venv demo test

venv:
	python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt

demo:
	@echo "Generating artifacts + evaluation reports..."
	python3 -m beacon_to_blue.cli --input spec/examples --out out/artifacts
	python3 -m beacon_to_blue.evaluate --behavior spec/examples/http_beacon_minimal.yml \
	  --positive datasets/malicious_like/http_beacon_minimal.jsonl \
	  --benign datasets/benign/http_lookalike.jsonl \
	  --out out/report_http_beacon_minimal.json \
	  --markdown-out out/report_http_beacon_minimal.md
	python3 -m beacon_to_blue.evaluate --behavior spec/examples/dns_beacon_minimal.yml \
	  --positive datasets/malicious_like/dns_beacon_minimal.jsonl \
	  --benign datasets/benign/dns_lookalike.jsonl \
	  --out out/report_dns_beacon_minimal.json \
	  --markdown-out out/report_dns_beacon_minimal.md
	@echo "Reports written to out/"

test:
	pytest -q
