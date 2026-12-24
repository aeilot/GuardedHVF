# GuardedHVF

Run one offline Linux microVM in a confined QEMU process on Apple Silicon. GuardedHVF verifies the host runtime and guest inputs, installs a per-VM macOS policy, then launches a paused VM with hardware acceleration. Your controller decides when the VM can run.

- **One process per VM.** The launcher becomes QEMU using `exec`. A read-only lifetime lock survives the transition.
- **Fixed hardware.** One vCPU, 512 MiB of RAM, virtio entropy, a private data port and an optional read-only SquashFS runtime. No guest NIC or host shares.
- **Fail-closed admission.** Pin QEMU, its non-system Mach-O imports, the OS-specific host policy and the boot files. A changed digest or failed probe blocks startup.
- **Two lifecycle choices.** Use a fresh VM once, or experiment with pre-tenant snapshots inside a single trust domain.

[AgentBox](https://github.com/aeilot/AgentBox) uses this backend for its `hvf-guarded` accelerator. Other controllers can implement [protocol 1](docs/protocol.md) directly. The backend itself has no AgentBox dependency.

> [!IMPORTANT]
> Target controlled hosts. Host confinement uses a private macOS Seatbelt interface. Requalify each OS build and dependency update. See [deployment limits and threat model](SECURITY.md) before running workloads.

## Build and check

Use an Apple Silicon Mac with Command Line Tools, Rust 1.90 or newer, and an arm64 `qemu-system-aarch64` signed with only the hypervisor entitlement. The measured configuration used Homebrew QEMU 11.1.3. The runtime accepts thin arm64 Mach-O files and absolute library install names.

```sh
git clone https://github.com/aeilot/GuardedHVF.git
cd GuardedHVF
cargo build --locked --release
backend="$PWD/target/release/guarded-hvf"
qemu="$(realpath "$(command -v qemu-system-aarch64)")"
shasum -a 256 "$backend"
env -i "$backend" check-v1 "$qemu"
```

Run as a non-root user. Check the returned `policy_sha256`, `qemu_sha256` and `runtime_sha256` against approved values. The preflight verifies local signatures, measures the runtime and checks real policy denials with disposable fixtures. It does not start a VM.

[Connect AgentBox](https://github.com/aeilot/AgentBox/blob/main/docs/apple-hvf.md) to use a prewarmed inventory of single-use VMs. For another controller, follow the [slot layout, launch request and readiness checks](docs/protocol.md). The controller owns authentication, resource accounting, snapshot sealing and lease fencing.

## Verify a build

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

The standalone hardware test uses Python 3.11+ and a trusted [protocol-7 guest image](https://github.com/aeilot/AgentBox/blob/main/apple/README.md) containing `kernel`, `initrd.gz` and optionally `runtime.sqfs`. It runs without a daemon, SDK or guest network. The harness measures its own local inputs for testing. Deployment approvals must come from a trusted source.

```sh
python3 -B tests/macos.py /absolute/path/to/guest
```

The test rejects incorrect pins and an unlocked slot. It then boots a fresh VM, captures a clean baseline, rejects an incorrect state digest, restores a private copy and checks identity and entropy rotation. It verifies PID ownership of both sockets, paused startup, block inventory, lock lifetime and shutdown.

## License

[MIT](LICENSE). QEMU, the guest kernel, guest packages, system libraries and Rust dependencies retain their own licenses. The repository distributes source and a Cargo lockfile. Supply QEMU and the guest locally.
