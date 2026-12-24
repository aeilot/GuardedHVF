//! Runtime admission uses disposable, process-local fixtures. No real
//! credentials, guest data or remote network access are used in the probe.
use crate::seatbelt::{self, Profile, denied};
use anyhow::{Context, Result, ensure};
use std::{
    env,
    fs::{self, File, OpenOptions},
    net::{TcpListener, TcpStream},
    os::unix::{
        fs::PermissionsExt,
        io::AsRawFd,
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    process::Command,
};

pub fn check() -> Result<()> {
    for kind in ["fresh", "snapshot"] {
        let temp = tempfile::Builder::new()
            .prefix("ghvf probe ")
            .tempdir_in("/private/tmp")?;
        let root = temp.path().canonicalize()?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
        let dir = root.join("vmm");
        fs::create_dir(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        for name in [
            "kernel",
            "initrd.gz",
            "runtime.sqfs",
            "guarded.lock",
            "baseline.qcow2",
            "sibling",
            "allowed.1.dylib",
            "allowed.1.dylib.extra",
            "allowedX1Xdylib",
            "other.dylib",
            "vmm/vmm.pid",
            "vmm/state.qcow2",
        ] {
            fs::write(root.join(name), b"fixture")?;
        }
        let tcp = TcpListener::bind(("127.0.0.1", 0))?;
        let _outside = UnixListener::bind(root.join("other.sock"))?;
        let result = Command::new(env::current_exe()?)
            .env_clear()
            .args(["_confine", kind, &tcp.local_addr()?.port().to_string()])
            .current_dir(dir)
            .stdin(File::open(root.join("guarded.lock"))?)
            .output()?;
        ensure!(
            result.status.success() && result.stdout == b"guarded-hvf probe ok\n",
            "native {kind} policy probe failed ({}) {}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
        );
    }
    Ok(())
}

pub fn confine(kind: &str, port: u16) -> Result<()> {
    let dir = env::current_dir()?;
    let exe = env::current_exe()?.canonicalize()?;
    let snapshot = kind == "snapshot";
    let profile = Profile::new(
        &exe,
        dir.parent().context("missing slot")?,
        &dir,
        snapshot,
        snapshot,
    )?;
    let source = File::open("../guarded.lock")?;
    // Intentionally give the probe a descriptor without FD_CLOEXEC. It
    // must not survive exec, even above the new limit when available.
    // SAFETY: the source is a live, read-only disposable fixture.
    let extra = unsafe { libc::fcntl(source.as_raw_fd(), libc::F_DUPFD, 300) };
    let extra = if extra < 0 {
        // SAFETY: as above, with a lower minimum descriptor.
        unsafe { libc::fcntl(source.as_raw_fd(), libc::F_DUPFD, 32) }
    } else {
        extra
    };
    ensure!(extra >= 32, "cannot create probe descriptor");
    seatbelt::prepare()?;
    // SAFETY: the descriptor is intentionally kept until exec.
    ensure!(
        unsafe { libc::fcntl(extra, libc::F_GETFD) } == libc::FD_CLOEXEC,
        "inherited capability was not sealed"
    );
    profile.enter(&crate::measure::Libraries {
        code: [dir
            .parent()
            .context("missing slot")?
            .join("allowed.1.dylib")]
        .into(),
        ..Default::default()
    })?;
    Err(Command::new(exe)
        .env_clear()
        .args(["_test", kind, &port.to_string()])
        .exec()
        .into())
}

pub fn test(kind: &str, port: u16) -> Result<()> {
    ensure!(seatbelt::active(), "confinement lost during exec");
    for (resource, ceiling) in [
        (libc::RLIMIT_CORE, 0),
        (libc::RLIMIT_NOFILE, 256),
        (libc::RLIMIT_FSIZE, 1 << 30),
    ] {
        let mut limits = libc::rlimit {
            rlim_max: 0,
            rlim_cur: 0,
        };
        // SAFETY: limits is writable storage for this process's ceilings.
        ensure!(
            unsafe { libc::getrlimit(resource, &mut limits) } == 0 && limits.rlim_max <= ceiling,
            "unbounded host resource"
        );
    }
    let writable = |path: &str| OpenOptions::new().write(true).open(path);
    for path in ["../kernel", "../initrd.gz", "../allowed.1.dylib"] {
        ensure!(fs::read(path)? == b"fixture", "boot file denied");
        denied(writable(path))?;
    }
    if kind == "snapshot" {
        ensure!(
            fs::read("../runtime.sqfs")? == b"fixture",
            "layer unavailable"
        );
        writable("state.qcow2")?;
    } else {
        denied(File::open("../runtime.sqfs"))?;
        denied(writable("state.qcow2"))?;
        denied(File::open("state.qcow2"))?;
    }
    denied(writable("../runtime.sqfs"))?;
    for path in [
        "../guarded.lock",
        "../sibling",
        "../baseline.qcow2",
        "../other.dylib",
        "../allowed.1.dylib.extra",
        "../allowedX1Xdylib",
        "vmm.pid",
    ] {
        denied(File::open(path))?;
        denied(writable(path))?;
    }
    denied(File::create_new("extra"))?;
    let _qmp = UnixListener::bind("qmp.sock")?;
    let _rpc = UnixListener::bind("guest.sock")?;
    denied(UnixListener::bind("other.sock"))?;
    denied(TcpListener::bind(("127.0.0.1", 0)))?;
    denied(TcpStream::connect(("127.0.0.1", port)))?;
    denied(UnixStream::connect("../other.sock"))?;
    denied(Command::new("/usr/bin/true").status())?;
    println!("guarded-hvf probe ok");
    Ok(())
}
