//! One native process per VM. The process becomes QEMU only after admission.
#![cfg_attr(
    not(all(target_os = "macos", target_arch = "aarch64")),
    allow(dead_code)
)]
#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
compile_error!("GuardedHVF requires Apple Silicon macOS");
mod launch;
mod measure;
mod probe;
mod seatbelt;

use anyhow::{Result, bail, ensure};
use std::{
    env,
    path::Path,
    process::{Command, Stdio},
};

const USAGE: &str = "guarded-hvf check-v1 CANONICAL_QEMU | launch-v1 JSON | --version";

fn verify_signature(path: &Path) -> Result<()> {
    // This verifies local signature integrity, including ad hoc signatures.
    // The operator's independent digest pins establish code provenance.
    let status = Command::new("/usr/bin/codesign")
        .env_clear()
        .args(["--verify", "--strict"])
        .arg(path)
        .status()?;
    ensure!(status.success(), "code signature validation failed");
    Ok(())
}

fn verify_entitlements(qemu: &Path) -> Result<()> {
    let mut show = Command::new("/usr/bin/codesign")
        .env_clear()
        .args(["--display", "--entitlements", "-", "--xml"])
        .arg(qemu)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let result = Command::new("/usr/bin/plutil")
        .env_clear()
        .args(["-convert", "json", "-o", "-", "--", "-"])
        .stdin(
            show.stdout
                .take()
                .ok_or_else(|| anyhow::anyhow!("missing codesign output"))?,
        )
        .output();
    let status = show.wait()?;
    let result = result?;
    ensure!(
        status.success()
            && result.status.success()
            && serde_json::from_slice::<serde_json::Value>(&result.stdout)?
                == serde_json::json!({"com.apple.security.hypervisor":true}),
        "expected only the hypervisor entitlement on QEMU"
    );
    Ok(())
}

fn check(qemu: &Path) -> Result<()> {
    ensure!(
        qemu.file_name().is_some_and(|p| p == "qemu-system-aarch64"),
        "unexpected VMM"
    );
    let policy = seatbelt::policy_id()?;
    let measured = measure::measure(qemu, &[])?;
    verify_signature(&env::current_exe()?)?;
    verify_signature(qemu)?;
    verify_entitlements(qemu)?;
    probe::check()?;
    measured.check()?;
    let id = measured.identity;
    println!(
        "{}",
        serde_json::json!({
            "protocol":1,"version":env!("CARGO_PKG_VERSION"),"policy_sha256":policy,
            "qemu_sha256":id.qemu_sha256,"runtime_sha256":id.runtime_sha256,"libraries":id.libraries,
            "confinement":"seatbelt-v1","probes_passed":true
        })
    );
    Ok(())
}

fn main() -> Result<()> {
    // SAFETY: uid queries have no preconditions.
    ensure!(
        unsafe {
            libc::getuid() != 0
                && libc::getuid() == libc::geteuid()
                && libc::getgid() == libc::getegid()
        },
        "a non-root account without elevated privileges is required"
    );
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [cmd] if cmd == "--help" || cmd == "-h" => {
            println!(
                "{USAGE}\n\nUse an absolute, resolved QEMU path. launch-v1 requires an operator-owned slot and its locked stdin. See docs/protocol.md."
            );
            Ok(())
        }
        [cmd] if cmd == "--version" => {
            println!("guarded-hvf {} protocol 1", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        [cmd, path] if cmd == "check-v1" => check(Path::new(path)),
        [cmd, json] if cmd == "launch-v1" => launch::run(json),
        [cmd, kind, port] if cmd == "_confine" => probe::confine(kind, port.parse()?),
        [cmd, kind, port] if cmd == "_test" => probe::test(kind, port.parse()?),
        _ => bail!("usage: {USAGE}"),
    }
}
