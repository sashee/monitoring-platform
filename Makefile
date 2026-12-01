SHELL := bash

# The system whose checks the targets below build. Override to build another one's, given a
# builder for it (e.g. SYSTEM=aarch64-linux).
SYSTEM := $(shell nix config show system)

# Parallelism for dependency builds within one nix invocation (nix's own default is 1).
# Serializing the VM tests does NOT depend on this: `checks` builds one check per
# invocation, so at most one VM runs regardless. Override (e.g. MAX_JOBS=1) on
# RAM-constrained machines.
MAX_JOBS := auto

NIX_BUILD := nix build -L --no-link --max-jobs $(MAX_JOBS)

.PHONY: all build test lint list-checks checks clean

# Every check CI runs for this system.
all: checks

# The package. doCheck runs the whole Rust suite inside the sandbox, so this covers
# `cargo test` too.
build:
	$(NIX_BUILD) .#checks.$(SYSTEM).package

# The Rust suite outside nix, for a fast local loop. --workspace because the root is
# also a package, so cargo's default member selection would cover only the receiver.
test:
	cargo test --workspace

# Uses whatever toolchain is on PATH — fine locally. CI's clippy is the `clippy` check
# (nix/lint.nix), on the flake's own toolchain.
lint:
	cargo clippy --workspace --all-targets -- -D warnings

# The check names, straight from the flake. Cheap: attrNames does not force the
# derivations, so no NixOS machine is evaluated here.
list-checks:
	@nix eval --raw .#checks.$(SYSTEM) \
	  --apply 'cs: builtins.concatStringsSep "\n" (builtins.attrNames cs) + "\n"'

# Every check, each in its own short-lived nix process — what CI does on one runner per
# check. Deliberately not `nix flake check`: that evaluates every NixOS machine in ONE
# process, each evaluation costs 1-2 GiB, and the Boehm-GC evaluator never returns heap to
# the OS, so a combined eval grows without bound and has OOMed CI runners in sibling repos.
# One check at a time keeps memory bounded by one eval plus one VM, however many exist.
checks:
	set -euo pipefail; \
	names=$$($(MAKE) --no-print-directory list-checks); \
	echo "checks:" $$names; \
	for name in $$names; do \
		echo "=== check: $$name"; \
		$(NIX_BUILD) ".#checks.$(SYSTEM).$$name"; \
	done; \
	echo "=== all checks passed"

# One check by name, e.g. `make check-vm-restart`.
check-%:
	$(NIX_BUILD) .#checks.$(SYSTEM).$*

clean:
	cargo clean
