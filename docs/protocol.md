# GuardedHVF protocol 1

The caller is a trusted local controller. Keep the invocation private. Never expose QMP, host paths, operator digests or launch parameters to a tenant.

## Admission

Run `guarded-hvf check-v1 /absolute/physical/path/to/qemu-system-aarch64` in a clean environment as the non-root service account. Pin the launcher binary separately and verify it **before** executing it. Use a ten-second deadline, require exit status zero, and accept at most 4096 bytes of stdout. A successful response is one JSON object.

| Field | Required value |
| --- | --- |
| `protocol` | Integer 1 |
| `version` | Package version of the reviewed launcher |
| `confinement` | `seatbelt-v1` |
| `probes_passed` | Boolean true |
| `policy_sha256` | Approved macOS build, profile template and system loader profile identity |
| `qemu_sha256` | SHA-256 of the approved executable |
| `runtime_sha256` | Approved identity for QEMU, non-system load paths, symlink bindings and library bytes |
| `libraries` | Count of distinct measured non-system libraries |

Each digest is 64 lowercase hexadecimal digits. The policy is SHA-256 of the NUL-separated sequence `seatbelt-v1`, `kern.osversion` without its terminator, [profile.sb](../src/profile.sb) and the OS `dyld-support.sb` file. The runtime digest uses a deterministic JSON encoding. See [measure.rs](../src/measure.rs) for the byte format. The launcher digest covers the compiler for the per-slot grants. System libraries are part of the trusted OS. A system or package update may require new approval.

Review the values on a trusted staging host and distribute approvals independently. Production admission compares the returned values to the approved values. Echoing a local measurement back to the program only checks consistency.

## Launch

1. Reserve capacity and a unique slot owned by the service account. Create a `0700` slot directory and an empty `0700` child named `vmm`. Use a short physical path so the Unix socket names fit Darwin's path limit.
2. Create a new empty `guarded.lock` in the slot. Open it read-only and acquire an exclusive nonblocking `flock`. Pass this same open file description on stdin. Close the controller's copy after spawn. The lock then follows the launcher into QEMU.
3. Supply the canonical path of an approved guest directory containing `kernel` (raw arm64 Linux Image) and `initrd.gz`. For the optional runtime device, copy the approved SquashFS 4 image to `runtime.sqfs` at the slot root. Require a private, single-link file of mode `0400`, 4 KiB aligned, 4 KiB through 64 MiB.
4. Run `guarded-hvf launch-v1 JSON` with `vmm` as the current directory, an empty environment and a private pipe for stdout. JSON is a single argument up to 16 KiB. No shell interpolation, custom flags or custom profiles are accepted.

| JSON field | Value |
| --- | --- |
| `qemu`, `guest` | Absolute, canonical paths to the executable and guest directory |
| `policy_sha256`, `qemu_sha256`, `runtime_sha256` | The three approved admission digests |
| `kernel_sha256`, `initrd_sha256` | Approved SHA-256 of each boot file |
| `layer_sha256` | SHA-256 of the private layer, or null for diskless boot |
| `mode` | `fresh`, `capture` or `restore` |
| `state_sha256` | SHA-256 of the authorized pre-tenant working copy for restore only, otherwise null |
| `vcpus`, `memory_mib` | Integers 1 and 512 |
| `trace` | Optional boolean, default false. Emits three timing durations on private stderr |

On admission, the launcher writes one ASCII line ending in LF, detaches stdout and stderr, then replaces its process image with QEMU. The PID stays the same.

```text
guarded-hvf/1 <pid> <policy_sha256> <runtime_sha256>
```

Compare the whole line to the expected bytes and require EOF within the deadline. **The receipt precedes exec.** It proves neither successful startup nor VM readiness. Keep the reservation charged on any uncertainty.

## Before the first instruction

Connect to `vmm/guest.sock` and `vmm/qmp.sock`. Verify both peer PIDs with Darwin `LOCAL_PEERPID`, the live child handle and the still-held lock. Negotiate [QMP](https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html) and check `query-status` for `prelaunch` with `running=false`. Require an empty block inventory except for the exact optional read-only runtime file, and temporarily the authorized state node during restore. Only the controller may issue `cont`.

| Mode | State contract |
| --- | --- |
| `fresh` | There is no writable state grant. Destroy the process after the lease. |
| `capture` | Boot clean and stop the vCPUs before tenant input. The controller may create `vmm/state.qcow2` exclusively with mode `0600`. Use QMP to create, populate and detach a standalone snapshot. Seal the baseline outside the VMM's access and remove the working file. |
| `restore` | Before spawn, place a service-owned `0600` private copy of a verified baseline in `vmm/state.qcow2`. Load while paused. Detach the state node and remove the working copy before resuming. |

Snapshot images are trusted inputs. A file header and hash alone cannot establish where they came from. Before each lease, verify the final block inventory, guest readiness, new identity and entropy, and ownership generation. The controller owns all lease, data-plane, storage and recovery protocols. Never recycle after an ambiguous response.

On shutdown, wait for confirmed process exit, unlocked lifetime evidence and cleanup before releasing capacity. Never signal a PID rediscovered from a stale file. See [the standalone hardware test](../tests/macos.py) for a short-lived controller and [AgentBox's adapter](https://github.com/aeilot/AgentBox/blob/main/src/bin/agentboxd/vm/guarded.rs) for the integration.
