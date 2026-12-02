CARGO ?= cargo +nightly
BPF_TARGET ?= bpfel-unknown-none
IFACE ?=
MODE ?= auto

.DEFAULT_GOAL := help

.PHONY: help all build build-ebpf build-ebpf-release release \
	test test-ebpf test-user check fmt fmt-check clippy \
	run run-release xdp-status clean

help:
	@echo "ebpf-tui Makefile"
	@echo ""
	@echo "Targets:"
	@echo "  build              Build debug binary (embeds eBPF program via build.rs)"
	@echo "  build-ebpf         Build only the ebpf-tui-ebpf crate (debug)"
	@echo "  build-ebpf-release Build only the ebpf-tui-ebpf crate (release)"
	@echo "  release            Build release binary"
	@echo "  test               Run all unit tests (eBPF parser + userspace)"
	@echo "  test-ebpf          Run ebpf-tui-ebpf unit tests"
	@echo "  test-user          Run userspace workspace unit tests"
	@echo "  check              Run cargo check on userspace crates"
	@echo "  clippy             Run clippy on userspace crates"
	@echo "  fmt                Format all crates with rustfmt"
	@echo "  fmt-check          Check formatting without modifying files"
	@echo "  run                Build and run debug binary (IFACE=<name> MODE=$(MODE))"
	@echo "  run-release        Build and run release binary (IFACE=<name> MODE=$(MODE))"
	@echo "  xdp-status         Inspect interfaces, XDP attachments, and bpf_links"
	@echo "  clean              Remove cargo build artifacts"
	@echo ""
	@echo "Examples:"
	@echo "  make test"
	@echo "  make build"
	@echo "  make run IFACE=eth0 MODE=skb"

all: build test

build-ebpf:
	$(CARGO) build --package ebpf-tui-ebpf --target $(BPF_TARGET) -Z build-std=core

build-ebpf-release:
	$(CARGO) build --release --package ebpf-tui-ebpf --target $(BPF_TARGET) -Z build-std=core

build:
	$(CARGO) build --package ebpf-tui

release:
	$(CARGO) build --release --package ebpf-tui

test-ebpf:
	$(CARGO) test -p ebpf-tui-ebpf --bin ebpf-tui

test-user:
	$(CARGO) test --workspace --exclude ebpf-tui-ebpf

test: test-ebpf test-user

check:
	$(CARGO) check --workspace --exclude ebpf-tui-ebpf

clippy:
	$(CARGO) clippy --workspace --exclude ebpf-tui-ebpf --all-targets -- -D warnings

fmt:
	$(CARGO) fmt --all

fmt-check:
	$(CARGO) fmt --all -- --check

run: build
	sudo ./target/debug/ebpf-tui $(if $(IFACE),--iface $(IFACE),) --mode $(MODE)

run-release: release
	sudo ./target/release/ebpf-tui $(if $(IFACE),--iface $(IFACE),) --mode $(MODE)

xdp-status:
	ip -d link show
	sudo bpftool net list
	sudo bpftool link list

clean:
	$(CARGO) clean
