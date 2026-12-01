.PHONY: all build release test test-unit test-e2e test-meta test-golden test-agent-evals test-root test-netlink test-daemon test-persist test-images test-compat test-fault soak install-user lint fmt fmt-check clippy doctor baseline clean deny audit bundle agent-context next-task codemap state docs-check ci ci-root

CARGO ?= cargo
RUSTUP_HOME ?= $(HOME)/.rustup
CARGO_HOME ?= $(HOME)/.cargo
ROOT_CARGO_ENV = RUSTUP_HOME="$(RUSTUP_HOME)" CARGO_HOME="$(CARGO_HOME)"
VESSEL_TEST_ROOT ?= /var/lib/vessel-test
VESSEL_CGROUP_ROOT ?= /sys/fs/cgroup/vessel-test
VESSEL_OCI_BIN ?= $(CURDIR)/target/debug/vessel-oci
VESSELD_BIN ?= $(CURDIR)/target/debug/vesseld
VESSEL_SHIM_BIN ?= $(CURDIR)/target/debug/vessel-shim

all: lint test

build:
	$(CARGO) build

build-vessel-mcp:
	$(CARGO) build -p vessel-mcp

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
test: test-unit test-e2e test-meta test-golden test-agent-evals

# Phase 19.1: canonical unprivileged CI gate. Keep CI and local runs identical.
ci: lint test deny audit
	@echo "ci: all unprivileged gates passed"

# Phase 19.1: privileged CI gate. Run on the isolated self-hosted runner.
ci-root: test-root test-netlink test-compat
	@echo "ci-root: privileged gates passed"

test-unit: build
	$(CARGO) test

test-e2e: build
	bash tests/e2e/run.sh

# Phase 15.16 anti-rot checks: command map, error explanations, schemas,
# snippets, generated docs and the AGENTS.md line budget.
test-meta: build build-vessel-mcp
	bash tests/meta/run.sh

# Phase 19.1: unprivileged golden JSON shapes for commands that need neither
# root nor a live daemon. Container shapes are asserted by tests/daemon/run.sh.
test-golden: build
	bash tests/golden/run.sh

test-agent-evals: build build-vessel-mcp
	bash tests/agent-evals/run.sh

# Root-only tests. They never touch the developer's real Vessel state.
# This is the only target allowed to need root (AGENTS.md).
test-root: build
	sudo -E env $(ROOT_CARGO_ENV) VESSEL_ROOT=$(VESSEL_TEST_ROOT) VESSEL_CGROUP_ROOT=$(VESSEL_CGROUP_ROOT) PATH="$(PATH)" $(CARGO) test -- --ignored --test-threads=1
	sudo -E env VESSEL_ROOT=$(VESSEL_TEST_ROOT) VESSEL_CGROUP_ROOT=$(VESSEL_CGROUP_ROOT) PATH="$(PATH)" VESSEL_BIN=$(CURDIR)/target/debug/vessel bash tests/security/run.sh
	sudo -E env VESSEL_TEST_ROOT=$(VESSEL_TEST_ROOT) VESSEL_CGROUP_ROOT=$(VESSEL_CGROUP_ROOT) VESSEL_OCI_BIN=$(VESSEL_OCI_BIN) PATH="$(PATH)" bash tests/oci/run.sh
	sudo -E env VESSEL_TEST_ROOT=$(VESSEL_TEST_ROOT) VESSEL_CGROUP_ROOT=$(VESSEL_CGROUP_ROOT) VESSEL_BIN=$(CURDIR)/target/debug/vessel VESSELD_BIN=$(VESSELD_BIN) VESSEL_SHIM_BIN=$(VESSEL_SHIM_BIN) PATH="$(PATH)" bash tests/daemon/run.sh
	sudo -E env VESSEL_TEST_ROOT=$(VESSEL_TEST_ROOT) VESSEL_CGROUP_ROOT=$(VESSEL_CGROUP_ROOT) VESSEL_BIN=$(CURDIR)/target/debug/vessel VESSELD_BIN=$(VESSELD_BIN) VESSEL_SHIM_BIN=$(VESSEL_SHIM_BIN) PATH="$(PATH)" bash tests/fault/run.sh

# Phase 19.1: validate the opt-in raw-netlink backend inside a private network
# namespace. `sudo unshare -n` is required so the test can create a bridge
# without touching the host's interfaces or routes.
test-netlink: build
	sudo -E unshare -n env $(ROOT_CARGO_ENV) VESSEL_NETNS_ISOLATED=1 PATH="$(PATH)" $(CARGO) test -p vessel-runtime --features netlink --test netlink -- --ignored --test-threads=1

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
	@bash scripts/agent-context.sh

# 15.3 Print the next unchecked task with its phase acceptance checks.
next-task:
	@bash scripts/next-task.sh

# 15.2 Generate docs/CODEMAP.md from cargo metadata and crate docs.
codemap:
	@bash scripts/codemap.sh > docs/CODEMAP.md
	@echo "Generated docs/CODEMAP.md"

# 15.4 Regenerate docs/STATE.md from the roadmap, AGENTS.md and ADRs.
state:
	@bash scripts/state.sh > docs/STATE.md
	@echo "Generated docs/STATE.md"

# 15.2/15.4 Check that generated files are up to date without writing.
docs-check:
	@bash scripts/docs-check.sh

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
