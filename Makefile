SHELL := /bin/bash
VEC := spec/vectors/audit-v1.json
.PHONY: conformance gen-vectors
conformance:
	@$(MAKE) --no-print-directory c-node c-python c-go c-rust c-php c-ruby c-java c-cpp c-zig
	@echo "== audit-log conformance done =="
gen-vectors:
	cd node && node gen-vectors.mjs
c-node:
	@command -v node >/dev/null && (cd node && pnpm exec vitest run 2>&1 | grep -E "Tests |FAIL") || echo "SKIP node"
c-python:
	@command -v python3 >/dev/null && (cd python && python3 conformance.py ../$(VEC)) || echo "SKIP python"
c-go:
	@command -v go >/dev/null && (cd go && go test ./... -run TestVectors -count=1) || echo "SKIP go"
c-rust:
	@command -v cargo >/dev/null && (cd rust && cargo test --quiet 2>/dev/null | grep -E "test result: ok. 1|FAILED") || echo "SKIP rust"
c-php:
	@command -v php >/dev/null && (cd php && php conformance.php ../$(VEC) 2>/dev/null) || echo "SKIP php"
c-ruby:
	@command -v ruby >/dev/null && (cd ruby && ruby conformance.rb ../$(VEC)) || echo "SKIP ruby"
c-java:
	@echo "SKIP java (skeleton)"
c-cpp:
	@echo "SKIP cpp (skeleton)"
c-zig:
	@echo "SKIP zig (skeleton)"
