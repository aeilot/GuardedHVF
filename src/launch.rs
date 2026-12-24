//! The entire wire interface is one bounded, typed request. No caller can
//! append a QEMU argument or provide a policy fragment.
use crate::{
    measure,
    seatbelt::{self, Profile},
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    env,
    fs::{self, File, TryLockError},
    io::{self, Write},
    os::{
        fd::{AsFd, AsRawFd},
        unix::{fs::MetadataExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Fresh,
    Capture,
    Restore,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Launch {
    policy_sha256: String,
    qemu: PathBuf,
    qemu_sha256: String,
    runtime_sha256: String,
    guest: PathBuf,
    kernel_sha256: String,
    initrd_sha256: String,
    layer_sha256: Option<String>,
    state_sha256: Option<String>,
    mode: Mode,
    vcpus: u32,
    memory_mib: u32,
    #[serde(default)]
    trace: bool,
}

fn private(path: &Path) -> Result<()> {
    let m = path.symlink_metadata()?;
    // SAFETY: querying our own effective uid has no preconditions.
    ensure!(
        m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o7777 == 0o700,
        "expected service-owned 0700 slot"
    );
    Ok(())
}

fn check_slot(dir: &Path, restore: bool) -> Result<()> {
    ensure!(
        dir.file_name().is_some_and(|p| p == "vmm") && dir.as_os_str().len() + 12 < 104,
        "invalid machine directory"
    );
    let slot = dir.parent().context("no slot")?;
    private(dir)?;
    private(slot)?;
    for entry in fs::read_dir(dir)? {
        ensure!(
            restore && entry?.file_name() == "state.qcow2",
            "non-empty machine directory"
        );
    }

    let lock = slot.join("guarded.lock");
    let m = lock.symlink_metadata()?;
    let input = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let fd = input.as_raw_fd();
    let s = input.metadata()?;
    // SAFETY: fd is a live descriptor through both calls.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    ensure!(
        flags >= 0
            && flags & libc::O_ACCMODE == libc::O_RDONLY
            && m.is_file()
            && m.len() == 0
            && m.mode() & 0o6022 == 0
            && m.nlink() == 1
            && m.uid() == slot.metadata()?.uid()
            && m.dev() == s.dev()
            && m.ino() == s.ino()
            && matches!(File::open(lock)?.try_lock(), Err(TryLockError::WouldBlock)),
        "requires a locked, read-only lifetime descriptor on stdin"
    );
    // A duplicate of the holder can take the same flock without blocking.
    input
        .try_lock()
        .context("stdin is not the lifetime lock holder")?;
    Ok(())
}

impl Launch {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.vcpus == 1 && self.memory_mib == 512,
            "unsupported machine shape"
        );
        ensure!(
            self.qemu
                .file_name()
                .is_some_and(|f| f == "qemu-system-aarch64"),
            "unexpected VMM"
        );
        ensure!(
            self.state_sha256.is_some() == (self.mode == Mode::Restore),
            "only restore requires an initial state digest"
        );
        for hash in [
            Some(&self.policy_sha256),
            Some(&self.qemu_sha256),
            Some(&self.runtime_sha256),
            Some(&self.kernel_sha256),
            Some(&self.initrd_sha256),
            self.layer_sha256.as_ref(),
            self.state_sha256.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            ensure!(
                hash.len() == 64
                    && hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "invalid SHA-256"
            );
        }
        Ok(())
    }

    fn command(&self, p: &Profile) -> Command {
        let mut cmd = Command::new(&self.qemu);
        cmd.env_clear()
            .args([
                "-L",
                ".",
                "-nodefaults",
                "-no-user-config",
                "-display",
                "none",
                "-monitor",
                "none",
                "-no-reboot",
                "-nic",
                "none",
                "-serial",
                "null",
                "-m",
                "512M",
                "-smp",
                "1",
                "-machine",
                "virt,gic-version=3",
                "-accel",
                "hvf",
                "-cpu",
                "host",
                "-S",
                "-append",
                if self.mode == Mode::Fresh {
                    "console=hvc0 panic=-1 quiet"
                } else {
                    "console=hvc0 panic=-1 quiet init_on_free=1"
                },
                "-qmp",
                "unix:qmp.sock,server=on,wait=off",
                "-chardev",
                "socket,id=rpc,path=guest.sock,server=on,wait=off",
                "-device",
                "virtio-serial-pci",
                "-chardev",
                "null,id=console",
                "-device",
                "virtconsole,nr=0,chardev=console",
                "-device",
                "virtserialport,nr=1,chardev=rpc,name=agentbox",
                "-device",
                "virtio-rng-pci",
            ])
            .arg("-kernel")
            .arg(&p.kernel)
            .arg("-initrd")
            .arg(&p.initrd);
        if p.layer.is_some() {
            cmd.args([
                "-blockdev",
                "driver=file,node-name=runtime,read-only=on,filename=../runtime.sqfs",
                "-device",
                "virtio-blk-pci,drive=runtime",
            ]);
        }
        if self.mode == Mode::Restore {
            cmd.args([
                "-blockdev",
                "driver=qcow2,node-name=state,file.driver=file,file.filename=state.qcow2",
            ]);
        }
        cmd
    }
}

pub fn run(json: &str) -> Result<()> {
    ensure!(json.len() <= 16384, "oversized launch request");
    let spec: Launch = serde_json::from_str(json)?;
    spec.validate()?;
    let dir = env::current_dir()?;
    check_slot(&dir, spec.mode == Mode::Restore)?;
    measure::canonical(&spec.guest)?;
    ensure!(
        spec.policy_sha256 == seatbelt::policy_id()?,
        "policy mismatch"
    );
    let p = Profile::new(
        &spec.qemu,
        &spec.guest,
        &dir,
        spec.layer_sha256.is_some(),
        spec.mode != Mode::Fresh,
    )?;
    let mut inputs = vec![
        (p.kernel.as_path(), spec.kernel_sha256.as_str()),
        (p.initrd.as_path(), spec.initrd_sha256.as_str()),
    ];
    if let (Some(path), Some(hash)) = (&p.layer, &spec.layer_sha256) {
        let m = path.symlink_metadata()?;
        ensure!(
            m.mode() & 0o7777 == 0o400
                && m.uid() == dir.metadata()?.uid()
                && (4096..=64 << 20).contains(&m.len())
                && m.len() % 4096 == 0,
            "invalid read-only layer"
        );
        inputs.push((path, hash));
    }
    if let (Some(path), Some(hash)) = (&p.state, &spec.state_sha256) {
        let m = path.symlink_metadata()?;
        ensure!(
            m.mode() & 0o7777 == 0o600 && m.uid() == dir.metadata()?.uid(),
            "invalid working copy"
        );
        inputs.push((path, hash));
    }
    let start = std::time::Instant::now();
    let verified = measure::measure(&spec.qemu, &inputs)?;
    let verification = start.elapsed();
    ensure!(
        verified.identity.qemu_sha256 == spec.qemu_sha256
            && verified.identity.runtime_sha256 == spec.runtime_sha256,
        "host runtime mismatch"
    );
    let mut cmd = spec.command(&p);
    seatbelt::prepare()?;
    verified.check()?;
    let prepared = start.elapsed();
    p.enter(&verified.library_paths)?;
    if spec.trace {
        eprintln!(
            "hvf_us measure={} prepare={} confine={}",
            verification.as_micros(),
            (prepared - verification).as_micros(),
            (start.elapsed() - prepared).as_micros()
        );
    }
    // Only this process emits admission evidence. The VMM inherits neither
    // the receipt channel nor the controller's private log.
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "guarded-hvf/1 {} {} {}",
        std::process::id(),
        spec.policy_sha256,
        spec.runtime_sha256
    )?;
    out.flush()?;
    drop(out);
    seatbelt::silence()?;
    Err(cmd.exec().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn request() -> Value {
        let h = "a".repeat(64);
        json!({"qemu":"/usr/local/bin/qemu-system-aarch64","guest":"/guest",
            "policy_sha256":h,"qemu_sha256":h,"runtime_sha256":h,
            "kernel_sha256":h,"initrd_sha256":h,
            "mode":"fresh","vcpus":1,"memory_mib":512})
    }

    #[test]
    fn reject_malformed_shapes_modes_and_options() {
        for (k, v) in [
            ("qemu", json!("/bin/sh")),
            ("mode", json!("tcg")),
            ("mode", json!("restore")),
            ("vcpus", json!(2)),
            ("memory_mib", json!(0)),
            ("state_sha256", json!("a".repeat(64))),
            ("args", json!(["-nic", "user"])),
            ("profile", json!("other")),
            ("policy_sha256", json!("A".repeat(64))),
        ] {
            let mut r = request();
            r[k] = v;
            assert!(
                serde_json::from_value::<Launch>(r).map_or(true, |s| s.validate().is_err()),
                "{k}"
            );
        }
    }

    #[test]
    fn machine_is_parked_and_offline_in_every_mode() -> Result<()> {
        for mode in ["fresh", "capture", "restore"] {
            let mut r = request();
            r["mode"] = json!(mode);
            if mode == "restore" {
                r["state_sha256"] = json!("b".repeat(64));
            }
            let s: Launch = serde_json::from_value(r)?;
            s.validate()?;
            let p = Profile::new(
                &s.qemu,
                &s.guest,
                Path::new("/slot/vmm"),
                false,
                mode != "fresh",
            )?;
            let cmd = s.command(&p);
            let args = cmd
                .get_args()
                .map(|v| v.to_str().unwrap())
                .collect::<Vec<_>>();
            for required in [["-nic", "none"], ["-accel", "hvf"], ["-monitor", "none"]] {
                assert!(args.windows(2).any(|a| a == required));
            }
            assert!(args.contains(&"-S") && args.contains(&"-nodefaults"));
            assert_eq!(
                args.iter().any(|a| a.contains("state.qcow2")),
                mode == "restore"
            );
            assert_eq!(
                args.iter().any(|a| a.contains("init_on_free=1")),
                mode != "fresh"
            );
        }
        Ok(())
    }
}
