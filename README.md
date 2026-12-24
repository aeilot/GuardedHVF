# GuardedHVF

Run one offline Linux microVM in a confined QEMU process on Apple Silicon. GuardedHVF verifies the host runtime and guest inputs, installs a per-VM macOS policy, then launches a paused VM with hardware acceleration. Your controller decides when the VM can run.

- **One process per VM.** The launcher becomes QEMU using `exec`. A read-only lifetime lock survives the transition.
- **Fixed hardware.** One vCPU, 512 MiB of RAM, virtio entropy, a private data port and an optional read-only SquashFS runtime. No guest NIC or host shares.
- **Fail-closed admission.** Pin QEMU, its non-system Mach-O imports, the OS-specific host policy and the boot files. A changed digest or failed probe blocks startup.
- **Two lifecycle choices.** Use a fresh VM once, or experiment with pre-tenant snapshots inside a single trust domain.

[AgentBox](https://github.com/aeilot/AgentBox) uses this backend for its `hvf-guarded` accelerator. Other controllers can implement [protocol 1](docs/protocol.md) directly. The backend itself has no AgentBox dependency.

> [!IMPORTANT]
> Target controlled hosts. Host confinement uses a private macOS Seatbelt interface. Requalify each OS build and dependency update. See [deployment limits and threat model](SECURITY.md) before running workloads.

## Benchmarks

**AgentBox with GuardedHVF completed a cold VM lifecycle in 133.9 ms at the median, 42.8% less time than BoxLite 0.17.4.** These are end-to-end SDK measurements on one 10-core Apple M4 with 24 GiB running macOS 27.2.1. They include controller work, guest boot, execution and verified destruction.

| Runtime | Spawn | Execute | Reclaim | Total |
| --- | ---: | ---: | ---: | ---: |
| AgentBox + GuardedHVF | **106.5 ms** | 21.1 ms | 5.7 ms | **133.9 ms** |
| BoxLite + libkrun | 150.3 ms | 25.1 ms | 62.9 ms | 234.0 ms |

GuardedHVF finished sooner in all 12 cold pairs. One excluded warmup populated the artifact caches. Each measured command received a new exclusive offline VM with 1 vCPU and 512 MiB. Both runtimes used the same CPython 3.12.16 executable to write and verify a 128 KiB file as UID 65534. The kernels and filesystems differ. Each column is a separate median.

| Leases | New VM each time | Paired BoxLite | Snapshot cycle | Paired BoxLite |
| ---: | ---: | ---: | ---: | ---: |
| 2 | **265.8 ms** | 456.3 ms | 437.0 ms | 466.3 ms |
| 4 | **523.5 ms** | 942.9 ms | 604.5 ms | 923.1 ms |
| 8 | 1,054.9 ms | 1,888.7 ms | **936.2 ms** | 1,908.5 ms |

Batch times average two opposite orders from empty inventory through final destruction. BoxLite starts and removes a Box on every lease. The managed GuardedHVF profile uses a fresh VM each time. The experimental snapshot cycle captures a clean template on the first lease, resets between Groups in one trust domain and destroys the last generation. Only the eight-lease batch recovered enough time to beat separate GuardedHVF VMs. These short trials do not establish a general break-even point.

[Raw timings, checksums and VZ controls](https://github.com/aeilot/AgentBox/tree/main/docs/evidence/apple-guarded) · [Reproduce on a Mac](https://github.com/aeilot/AgentBox/blob/main/apple/README.md#cold-starts-and-contiguous-short-batches) · [Measured backend commit](https://github.com/aeilot/GuardedHVF/tree/3ff5779ae87df07ca8b27b1aa3870799e2067aa6)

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
