# TatarusGate build targets
# Referenced by CONTRIBUTING.md and CI workflows

.PHONY: build test integration-test security-test fuzz lint fmt check deny audit clean

# Build all workspace members
build:
	cargo build --workspace

# Run all tests
test:
	cargo test --workspace --all-features

# Integration tests (requires a running cluster)
integration-test:
	cargo test --workspace --all-features -- --ignored

# Security regression pack — the eight categories from CONTRIBUTING.md
security-test:
	cargo run --package tatarusgate-security-tests --bin security-regression

# Fuzz target smoke test (10 seconds each)
fuzz:
	@if [ -d fuzz ] && ls fuzz/fuzz_targets/*.rs >/dev/null 2>&1; then \
		for target in $$(cargo fuzz list 2>/dev/null); do \
			echo "Fuzzing $$target for 10s..."; \
			cargo +nightly fuzz run "$$target" -- -max_total_time=10; \
		done; \
	else \
		echo "No fuzz targets found. Add them to fuzz/fuzz_targets/."; \
	fi

# Fixture replay — verify signed attestations and rejection fixtures
fixture-replay:
	@if [ -d tests/fixtures ]; then \
		cargo test --workspace -- fixture_replay; \
	else \
		echo "No fixtures found. Add them to tests/fixtures/."; \
	fi

# Lint: clippy on both toolchains
lint:
	cargo clippy --workspace --all-targets --all-features -- -D warnings

# Format check
fmt:
	cargo fmt --all -- --check

# Full pre-submit check (what CI runs)
check: fmt lint test security-test deny

# cargo-deny: license, advisory, sources
deny:
	cargo deny check

# cargo-audit: security advisories
audit:
	cargo audit

# Go components (when present)
go-test:
	@if [ -f go.mod ]; then \
		go test ./... -count=1; \
	elif [ -d controller ] && [ -f controller/go.mod ]; then \
		cd controller && go test ./... -count=1; \
	else \
		echo "No Go modules found."; \
	fi

# Clean build artifacts
clean:
	cargo clean
