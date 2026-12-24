//! All contact with macOS Seatbelt is confined to this one-shot process.
//! Its private ABI can change. There is deliberately no permissive path.
use crate::measure;
use anyhow::{Context, Result, ensure};
use std::{
    ffi::{CStr, CString, c_char, c_int},
    fs::{self, File},
    io,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::{Path, PathBuf},
    ptr,
};

const TEMPLATE: &str = include_str!("profile.sb");
const LOADER: &str = "/System/Library/Sandbox/Profiles/dyld-support.sb";
const MARKER: &str = "; MEASURED_LIBRARIES";

unsafe extern "C" {
    fn sandbox_init_with_parameters(
        profile: *const c_char,
        flags: u64,
        parameters: *const *const c_char,
        errorbuf: *mut *mut c_char,
    ) -> c_int;
    fn sandbox_free_error(errorbuf: *mut c_char);
    fn sandbox_check(pid: libc::pid_t, operation: *const c_char, filter: c_int, ...) -> c_int;
}

fn host_value(name: &CStr) -> Result<Vec<u8>> {
    let mut bytes = vec![0; 128];
    let mut len = bytes.len();
    // SAFETY: read-only query with a bounded output buffer and a NUL-terminated key.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            bytes.as_mut_ptr().cast(),
            &mut len,
            ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error().into());
    }
    ensure!((1..=bytes.len()).contains(&len), "invalid system property");
    bytes.truncate(len);
    Ok(bytes)
}

pub fn policy_id() -> Result<String> {
    ensure!(
        host_value(c"kern.hv_support")? == 1i32.to_ne_bytes(),
        "HVF unavailable"
    );
    let version = host_value(c"kern.osversion")?;
    let build = CStr::from_bytes_with_nul(&version)?.to_bytes();
    ensure!(
        !build.is_empty() && build.iter().all(u8::is_ascii_alphanumeric),
        "invalid OS build"
    );
    // The private ABI and OS-provided profile semantics can change on any
    // system update. Never silently carry an approval to a new build.
    Ok(measure::sha(
        [
            b"seatbelt-v1\0".as_slice(),
            build,
            b"\0",
            TEMPLATE.as_bytes(),
            b"\0",
            &fs::read(LOADER)?,
        ]
        .concat(),
    ))
}

pub fn active() -> bool {
    // SAFETY: the process-wide query takes no variadic filter arguments.
    unsafe { sandbox_check(libc::getpid(), ptr::null(), 0) == 1 }
}

pub struct Profile {
    pub program: PathBuf,
    pub kernel: PathBuf,
    pub initrd: PathBuf,
    pub layer: Option<PathBuf>,
    pub state: Option<PathBuf>,
    pub dir: PathBuf,
}

impl Profile {
    pub fn new(
        program: &Path,
        guest: &Path,
        dir: &Path,
        layered: bool,
        snapshot: bool,
    ) -> Result<Self> {
        let slot = dir.parent().context("missing private slot")?;
        Ok(Self {
            program: program.into(),
            kernel: guest.join("kernel"),
            initrd: guest.join("initrd.gz"),
            layer: layered.then(|| slot.join("runtime.sqfs")),
            state: snapshot.then(|| dir.join("state.qcow2")),
            dir: dir.into(),
        })
    }

    fn policy(&self, libraries: &measure::Libraries) -> Result<(CString, Vec<CString>)> {
        let mut values = Vec::new();
        let mut bind = |name: &str, path: &Path| -> Result<()> {
            values.push(CString::new(name)?);
            values.push(CString::new(path.as_os_str().as_bytes())?);
            Ok(())
        };
        bind("QEMU", &self.program)?;
        bind("KERNEL", &self.kernel)?;
        bind("INITRD", &self.initrd)?;
        bind("QMP", &self.dir.join("qmp.sock"))?;
        bind("RPC", &self.dir.join("guest.sock"))?;
        if let Some(path) = &self.layer {
            bind("LAYER", path)?;
        }
        if let Some(path) = &self.state {
            bind("STATE", path)?;
        }
        // Limit variable grants to exact file names. Avoid hundreds of
        // separate compiler parameters for ordinary Mach-O install paths.
        // No special character of the profile language is allowed in an
        // inlined literal. All other names use opaque parameter bindings.
        let mut grants = String::new();
        let mut metadata = libraries.aliases.clone();
        metadata.extend(
            self.program
                .ancestors()
                .skip(1)
                .filter(|p| p.parent().is_some())
                .map(Path::to_owned),
        );
        for (kind, operations, paths) in [
            ("DIR", "file-read-metadata", &metadata),
            ("DYLIB", "file-read* file-map-executable", &libraries.code),
        ] {
            if paths.is_empty() {
                continue;
            }
            grants.push_str(&format!("(allow {operations} (literal"));
            for (i, path) in paths.iter().enumerate() {
                let name = path.to_str().context("invalid path")?;
                if name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/@-_. +".contains(&b))
                {
                    grants.push_str(&format!(" \"{name}\""));
                } else {
                    let key = format!("{kind}{i}");
                    bind(&key, path)?;
                    grants.push_str(&format!(" (param \"{key}\")"));
                }
            }
            grants.push_str("))\n");
        }
        ensure!(
            TEMPLATE.matches(MARKER).count() == 1,
            "invalid policy template"
        );
        Ok((CString::new(TEMPLATE.replace(MARKER, &grants))?, values))
    }

    pub fn enter(&self, libraries: &measure::Libraries) -> Result<()> {
        let (profile, values) = self.policy(libraries)?;
        let mut args: Vec<_> = values.iter().map(|s| s.as_ptr()).collect();
        args.push(ptr::null());
        let mut err = ptr::null_mut();
        // SAFETY: the profile and alternating name/value strings outlive the
        // synchronous call. The final null pointer terminates the array. The
        // library owns its diagnostic buffer and supplies its matching free.
        let rc = unsafe {
            let rc = sandbox_init_with_parameters(profile.as_ptr(), 0, args.as_ptr(), &mut err);
            if !err.is_null() {
                sandbox_free_error(err);
            }
            rc
        };
        ensure!(rc == 0 && active(), "host policy was not applied");
        // A successful return code alone is insufficient. This file was
        // opened and identified before applying the policy on every launch.
        denied(File::open("../guarded.lock"))?;
        ensure!(
            File::open(&self.kernel).is_ok() && File::open(&self.initrd).is_ok(),
            "required boot file inaccessible"
        );
        Ok(())
    }
}

pub fn denied<T>(result: io::Result<T>) -> Result<()> {
    ensure!(
        matches!(result,Err(e) if e.kind()==io::ErrorKind::PermissionDenied),
        "expected explicit host policy denial"
    );
    Ok(())
}

fn limit(resource: libc::c_int, ceiling: libc::rlim_t) -> Result<()> {
    let mut r = libc::rlimit {
        rlim_max: 0,
        rlim_cur: 0,
    };
    // SAFETY: r is valid storage. Only lower limits in this disposable process.
    unsafe {
        if libc::getrlimit(resource, &mut r) != 0 {
            return Err(io::Error::last_os_error().into());
        }
        r.rlim_max = r.rlim_max.min(ceiling);
        r.rlim_cur = r.rlim_cur.min(r.rlim_max);
        if libc::setrlimit(resource, &r) != 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    Ok(())
}

/// Remove inherited capabilities. Invoke after joining all measurement readers,
/// before applying Seatbelt, with no runtime or background threads.
pub fn prepare() -> Result<()> {
    limit(libc::RLIMIT_CORE, 0)?;
    limit(libc::RLIMIT_FSIZE, 1 << 30)?;
    // SAFETY: this is the entire process, no other thread creates files.
    unsafe {
        libc::umask(0o077);
    }
    for entry in fs::read_dir("/dev/fd")? {
        let fd = entry?
            .file_name()
            .to_str()
            .context("unknown fd")?
            .parse::<c_int>()?;
        if fd > 2 {
            // SAFETY: the directory enumerates this process's descriptors.
            // This never closes a descriptor owned by a Rust object.
            ensure!(
                unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == 0,
                "failed to seal inherited descriptor"
            );
        }
    }
    // Seal high-numbered inherited descriptors before lowering the ceiling.
    limit(libc::RLIMIT_NOFILE, 256)
}

pub fn silence() -> Result<()> {
    let sink = fs::OpenOptions::new().write(true).open("/dev/null")?;
    for fd in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        // SAFETY: both streams are intentionally replaced before exec.
        ensure!(
            unsafe { libc::dup2(sink.as_raw_fd(), fd) } == fd,
            "could not detach output"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profile_syntax_in_a_path_is_always_passed_as_data() -> Result<()> {
        let arg = "/private/tmp/tricky path \"(not-policy)";
        let p = Profile::new(
            Path::new(arg),
            Path::new(arg),
            Path::new("/private/tmp/check/vmm"),
            true,
            true,
        )?;
        let (src, bindings) = p.policy(&measure::Libraries {
            code: [PathBuf::from(arg)].into(),
            ..Default::default()
        })?;
        assert!(!src.to_str()?.contains(arg));
        assert!(bindings.iter().any(|s| s.as_bytes() == arg.as_bytes()));
        assert!(src.to_str()?.contains("DYLIB0"));
        Ok(())
    }
}
