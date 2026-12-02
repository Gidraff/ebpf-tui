# ebpf-tui

## Demo

![ebpf-tui dashboard showing packet counts, source/destination addresses, and open ports](demo.png)

## Prerequisites
Install `limactl`

#### Running on macOS using Lima

Install Lima with Homebrew:
```shell
brew install limactl
```

Start the default VM or create an Ubuntu instance:
```shell
limactl create --name=ubuntu template://ubuntu
```

Open a shell inside the VM:
```shell
limactl shell <instance-name>
```

Inside the VM, install the system dependencies:
```shell
sudo apt update

sudo apt install -y rustup make net-tools build-essential pkg-config libssl-dev
```

Install the nightly Rust toolchain and BPF target:
```shell
rustup toolchain install nightly --component rust-src

rustup target add bpfel-unknown-none --toolchain nightly

# Install bpf-linker
cargo install bpf-linker
```

## Build, Test & Run

The application and its embedded eBPF program run on Linux. The XDP program attaches to the
selected interface and passes packets on to the normal network stack. The dashboard shows the
total packet count, recent IPv4/IPv6 source and destination addresses, and TCP/UDP ports. Its
open-ports panel reads listening TCP sockets and bound UDP sockets from `/proc/net`; it refreshes
periodically and counts observed packets whose source or destination port matches one of them.
The eBPF ring buffer requires Linux 5.8 or newer.

Use the `Makefile` to build, test, and run:

```shell
# List all available targets:
make help

# Run unit tests (eBPF parser + userspace crates):
make test

# Build the debug binary (also builds and embeds the eBPF program):
make build

# Build and run as root, then select an interface from the list:
make run
```

You can also pass `IFACE` and `MODE` (`auto`, `default`, `skb`, or `driver`) directly:

```shell
# Attach to a specific interface (auto tries default mode, then falls back to SKB):
make run IFACE=eth0

# Force generic SKB mode:
make run IFACE=eth0 MODE=skb

# Build and run the release binary instead:
make release
make run-release IFACE=eth0
```

To inspect active XDP attachments or lint/format the workspace:

```shell
make xdp-status
make check
make clippy
make fmt-check
```

## License

With the exception of eBPF code, ebpf-tui is distributed under the terms
of either the [MIT license] or the [Apache License] (version 2.0), at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this crate by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.

### eBPF

All eBPF code is distributed under either the terms of the
[GNU General Public License, Version 2] or the [MIT license], at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the GPL-2 license, shall be
dual licensed as above, without any additional terms or conditions.

[Apache license]: LICENSE-APACHE
[MIT license]: LICENSE-MIT
[GNU General Public License, Version 2]: LICENSE-GPL2
