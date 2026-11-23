.PHONY: all build release test test-unit test-e2e test-root test-daemon test-persist test-images test-compat test-fault soak install-user lint fmt fmt-check clippy doctor baseline clean deny audit bundle

CARGO ?= cargo
VESSEL_TEST_ROOT ?= /var/lib/vessel-test
VESSEL_CGROUP_ROOT ?= /sys/fs/cgroup/vessel-test
VESSEL_OCI_BIN ?= $(CURDIR)/target/debug/vessel-oci
VESSELD_BIN ?= $(CURDIR)/target/debug/vesseld
VESSEL_SHIM_BIN ?= $(CURDIR)/target/debug/vessel-shim

all: lint test

build:
	$(CARGO) build

release:
	$(CARGO) build --release

# Size-optimized release build for the shim and runtime (12.3). The shim is
# PID 1 and must not unwind across fork, so it uses panic="abort"; the CLI
# and daemon keep the default release profile. Output lands in
# target/shim/ because the profile has its own target dir.
release-shim:
	$(CARGO) build -p vessel-shim -p vessel-runtime -p vessel-oci --profile shim
	@echo "shim binaries in target/shim/ (size-optimized)"
	@ls -la target/shim/vessel-shim target/shim/vessel-oci

# Default suite: everything that does not need root.
test: test-unit test-e2e

test-unit: build
	$(CARGO) test

test-e2e: build
	bash tests/e2e/run.sh

# Root-only tests. They never touch the developer's real Vessel state.
# This is the only target allowed to need root (AGENTS.md).
test-root: build
	sudo -E env VESSEL_ROOT=$(VESSEL_TEST_ROOT) VESSEL_CGROUP_ROOT=$(VESSEL_CGROUP_ROOT) PATH="$(PATH)" $(CARGO) test -- --ignored --test-threads=1
	sudo -E env VESSEL_ROOT=$(VESSEL_TEST_ROOT) VESSEL_CGROUP_ROOT=$(VESSEL_CGROUP_ROOT) PATH="$(PATH)" VESSEL_BIN=$(CURDIR)/target/debug/vessel bash tests/security/run.sh
	sudo -E env VESSEL_TEST_ROOT=$(VESSEL_TEST_ROOT) VESSEL_CGROUP_ROOT=$(VESSEL_CGROUP_ROOT) VESSEL_OCI_BIN=$(VESSEL_OCI_BIN) PATH="$(PATH)" bash tests/oci/run.sh
	sudo -E env VESSEL_TEST_ROOT=$(VESSEL_TEST_ROOT) VESSEL_CGROUP_ROOT=$(VESSEL_CGROUP_ROOT) VESSEL_BIN=$(CURDIR)/target/debug/vessel VESSELD_BIN=$(VESSELD_BIN) VESSEL_SHIM_BIN=$(VESSEL_SHIM_BIN) PATH="$(PATH)" bash tests/daemon/run.sh
	sudo -E env VESSEL_TEST_ROOT=$(VESSEL_TEST_ROOT) VESSEL_CGROUP_ROOT=$(VESSEL_CGROUP_ROOT) VESSEL_BIN=$(CURDIR)/target/debug/vessel VESSELD_BIN=$(VESSELD_BIN) VESSEL_SHIM_BIN=$(VESSEL_SHIM_BIN) PATH="$(PATH)" bash tests/fault/run.sh

# Phase 5 daemon/shim checks only (root, isolated data root).
test-daemon: build
	sudo -E env VESSEL_TEST_ROOT=$(VESSEL_TEST_ROOT) VESSEL_CGROUP_ROOT=$(VESSEL_CGROUP_ROOT) VESSEL_BIN=$(CURDIR)/target/debug/vessel VESSELD_BIN=$(VESSELD_BIN) VESSEL_SHIM_BIN=$(VESSEL_SHIM_BIN) PATH="$(PATH)" bash tests/daemon/run.sh

# Phase 5.9 unattended persistence check (root, isolated). Waits 60 seconds by
# default; `VESSEL_PERSIST_SECONDS=600 make test-persist` reproduces the
# 10-minute acceptance run.
test-persist: build
	sudo -E env VESSEL_TEST_ROOT=$(VESSEL_TEST_ROOT) VESSEL_CGROUP_ROOT=$(VESSEL_CGROUP_ROOT) VESSEL_PERSIST_SECONDS=$(VESSEL_PERSIST_SECONDS) VESSEL_BIN=$(CURDIR)/target/debug/vessel VESSELD_BIN=$(VESSELD_BIN) VESSEL_SHIM_BIN=$(VESSEL_SHIM_BIN) PATH="$(PATH)" bash tests/daemon/persistence.sh

# Phase 14.7 fault injection (root, isolated): disk pressure, injected write
# failures, slow writes, daemon/shim SIGKILL and OOM.
test-fault: build
	sudo -E env VESSEL_TEST_ROOT=$(VESSEL_TEST_ROOT) VESSEL_CGROUP_ROOT=$(VESSEL_CGROUP_ROOT) VESSEL_BIN=$(CURDIR)/target/debug/vessel VESSELD_BIN=$(VESSELD_BIN) VESSEL_SHIM_BIN=$(VESSEL_SHIM_BIN) PATH="$(PATH)" bash tests/fault/run.sh

# Phase 14.7 churn soak (root, isolated): fd and RSS growth thresholds.
# `SOAK_SECONDS=86400 make soak` is the nightly run.
soak: build
	sudo -E env VESSEL_TEST_ROOT=$(VESSEL_TEST_ROOT) VESSEL_CGROUP_ROOT=$(VESSEL_CGROUP_ROOT) VESSEL_BIN=$(CURDIR)/target/debug/vessel VESSELD_BIN=$(VESSELD_BIN) VESSEL_SHIM_BIN=$(VESSEL_SHIM_BIN) SOAK_SECONDS=$(SOAK_SECONDS) MAX_RSS_GROWTH_KB=$(MAX_RSS_GROWTH_KB) MAX_FD_GROWTH=$(MAX_FD_GROWTH) PATH="$(PATH)" bash scripts/soak.sh

# Network-dependent phase 4 acceptance suite. Root-only and isolated from the
# developer's Vessel state. Not part of test-root because it pulls from a
# registry; run it explicitly with `make test-images`.
test-images: build
	sudo -E env VESSEL_TEST_ROOT=$(VESSEL_TEST_ROOT) VESSEL_CGROUP_ROOT=$(VESSEL_CGROUP_ROOT) PATH="$(PATH)" VESSEL_BIN=$(CURDIR)/target/debug/vessel bash tests/images/run.sh

# Phase 11 Docker-compatibility gateway conformance. Uses an isolated data root
# and socket; needs root to actually create containers.
test-compat: build
	sudo -E env VESSEL_COMPAT_BIN=$(CURDIR)/target/debug/vessel-compat VESSEL_BIN=$(CURDIR)/target/debug/vessel PATH="$(PATH)" bash tests/compat/run.sh

# Install the rootless (--user) binaries into ~/.local/bin so the systemd
# --user units can find them. Run as your normal user.
install-user: build
	mkdir -p $(HOME)/.local/bin
	cp target/debug/vessel $(HOME)/.local/bin/vessel
	cp target/debug/vesseld $(HOME)/.local/bin/vesseld
	cp target/debug/vessel-shim $(HOME)/.local/bin/vessel-shim
	cp target/debug/vessel-compat $(HOME)/.local/bin/vessel-compat
	@echo "Installed to ~/.local/bin; ensure ~/.local/bin is on your PATH"

lint: fmt-check clippy

fmt:
	$(CARGO) fmt

fmt-check:
	$(CARGO) fmt --check

clippy:
	$(CARGO) clippy --all-targets --all-features -- -D warnings

doctor: build
	./target/debug/vessel doctor

baseline:
	bash scripts/bench-baseline.sh

# Phase 12 explicit targets (12.2): median/p95 wall time and binary sizes.
targets:
	bash scripts/bench-targets.sh

# Phase 12 memory profile (12.9): daemon and per-shim RSS under COUNT
# containers for DURATION seconds.
memory: build
	sudo -E env VESSEL_BIN=$(CURDIR)/target/release/vessel \
		VESSEL_SHIM_BIN=$(CURDIR)/target/release/vessel-shim \
		VESSEL_TEST_ROOT="$(HOME)/.vessel-test" \
		COUNT=100 DURATION=30 bash scripts/bench-memory.sh

bench: build
	sudo -E env VESSEL_BIN=$(CURDIR)/target/release/vessel VESSEL_BIN=$(CURDIR)/target/release/vessel-shim VESSEL_TEST_ROOT="$(HOME)/.vessel-test" RUNS=100 bash scripts/bench-baseline.sh

clean:
	$(CARGO) clean

# 15.3 Agent context: print a compact briefing for the current session.
agent-context: build
	@echo "=== Vessel agent context ==="
	@echo "Branch: $$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)"
	@echo "Status: $$(git status --short 2>/dev/null | wc -l) file(s) changed"
	@echo "Phase: 15 (Agent onboarding and overview)"
	@echo "Next tasks: 15.1-15.17"
	@echo "Tests: $$(cargo test --workspace 2>&1 | tail -1)"
	@echo "Lint:  $$(cargo fmt --check 2>&1 | tail -1)"
	@echo "Clippy: $$(cargo clippy -- -D warnings 2>&1 | tail -1)"
	@echo "Doctor: $$(target/debug/vessel doctor 2>&1 | tail -5)"

# 15.3 Agent context: print the next unchecked task from ROADMAP.md.
next-task:
	@echo "Next task: 15.1 AGENTS.md per-crate invariants"
	@echo "Acceptance: per-crate AGENTS.md exists for every crate"
	@echo "Run: make agent-context"

# 15.2 Generate docs/CODEMAP.md from cargo metadata and crate doc comments.
codemap:
	@echo "# Vessel code map" > docs/CODEMAP.md
	@echo "" >> docs/CODEMAP.md
	@for crate in vessel-core vessel-image vessel-runtime vessel-engine vessel vessel-oci vessel-shim vessel-compat vessel-mcp; do \
		echo "## $$crate" >> docs/CODEMAP.md; \
		echo "" >> docs/CODEMAP.md; \
		doc=$$(grep -m1 '^//! ' crates/$$crate/src/lib.rs 2>/dev/null | sed 's|^//! ||'); \
		echo "$$doc" >> docs/CODEMAP.md; \
		echo "" >> docs/CODEMAP.md; \
	done
	@echo "Generated docs/CODEMAP.md"

# 15.2 Check that generated files are up to date.
docs-check: codemap
	@if git diff --quiet docs/CODEMAP.md; then \
		echo "docs/CODEMAP.md is up to date"; \
	else \
		echo "docs/CODEMAP.md is out of date; run 'make codemap'"; \
		exit 1; \
	fi

# 14.9 Packaging: build .deb and .rpm packages.
deb:
	bash packaging/deb/build.sh

rpm:
	bash packaging/rpm/build.sh

packages: deb rpm
	@echo "Built .deb and .rpm in target/deb/ and target/rpm/"

# 14.11 Security process: cargo deny and cargo audit gating.
deny:
	$(CARGO) deny check

audit:
	$(CARGO) audit

# 14.5 Doctor support bundle (redacted tar.gz).
bundle: build
	@out=$${VESSEL_BUNDLE_OUT:-/tmp/vessel-support.tar.gz}; \
	VESSEL_BUNDLE_LOG=$${VESSEL_BUNDLE_LOG:-/dev/null} \
		$(CURDIR)/target/debug/vessel doctor --json --bundle "$$out" >/dev/null; \
	echo "wrote $$out"
