# Security policy

## Deployment boundary

Use a dedicated, non-root service account on a controlled Apple Silicon Mac. Keep untrusted users out of that account and its administrative group. Accept guest programs only through an authenticated controller. The controller, launcher, guest boot chain, operator pins, host OS, system libraries, installation paths, filesystems and host administrators are trusted. Review QEMU and each dependency before approving a build. See [QEMU's security model](https://www.qemu.org/docs/master/system/security.html).

GuardedHVF uses a hardware VM and a separate, default-deny macOS host policy for its QEMU process. The [policy](src/profile.sb) permits the selected executable, OS loader and system libraries, measured non-system libraries, sysctl reads, entropy devices, specific boot inputs and two local listeners. Only snapshot modes grant access to a slot-private state file. QEMU starts without a guest NIC, host directory share, general console, default devices or software accelerator fallback. It remains paused until the controller admits it.

The launcher uses the private Seatbelt ABI directly. It has **no dependency on `sandbox-exec`**. Apple can change the ABI and policy semantics. This project does not provide the supported [App Sandbox](https://developer.apple.com/documentation/security/app-sandbox) distribution model. The supplied source builds locally. Ad hoc code signature verification checks file integrity. Separately approved hashes are mandatory for provenance.

## Operator checklist

- Provision a private workspace and immutable deployment paths. Prevent edits by other accounts, by ACLs or through writable mounts. No unrelated programs should run as the service user. Mode, owner and symlink checks cannot close every path replacement race against a trusted writer. Keep Homebrew's administrator group trusted or install reviewed builds under root-owned directories.
- Verify the launcher digest before executing it. Compare all three identities from `check-v1` to independently approved records. Run a real offline boot before opening admission. The preflight performs two synthetic confinement probes without booting a VM.
- Requalify after any OS, QEMU, library, guest, profile or launcher change. Drain existing workers before updating binaries. Reject missing pins, changed paths and failed probes. Never switch to an unconfined process on failure.
- Use `fresh` for workloads that cross trust domains. A host can preboot unused VMs. Destroy each one after its first lease and replenish the pool from approved inputs.
- Limit snapshot experiments to one trust domain. A validated clean baseline, fresh entropy, identity rotation and a generation fence are necessary controller responsibilities. None establishes erasure of every device, microarchitectural or VMM state. Quarantine and destroy on any discrepancy.
- Keep QMP private. It is a privileged management interface. Accept no arbitrary monitor input, guest paths, QEMU options or policy fragments from tenants. Use the [protocol](docs/protocol.md) and verify the actual child and both local peers.
- Budget memory, CPU, disk and process counts at the host. The launcher disables core dumps and bounds file size and descriptor count. Those ceilings do not provide a host CPU or aggregate resident-memory quota. Keep capacity charged until teardown is certain.

## Qualification and reporting

The current source has local short-test evidence only. Independent review, sustained load, broad OS coverage, signed distribution and hostile multi-tenant qualification remain open.

Report concerns privately through GitHub's private vulnerability reporting option if available or contact the maintainer through a private channel. Include the commit, macOS build, QEMU version, selected mode and failing phase. Exclude guest memory, credentials, private paths, tenant data and raw logs from public issues.
