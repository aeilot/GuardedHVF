//! Resolve Mach-O imports without executing the program. Bind install names,
//! canonical paths and file bytes. dyld shared-cache files belong to the OS.
use anyhow::{Context, Result, bail, ensure};
use object::{LittleEndian as LE, macho, read::macho::MachHeader};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, Metadata, OpenOptions},
    io::Read,
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    thread,
};

const MAX_LIBRARIES: usize = 96;
const HEADER_LIMIT: usize = 256 << 10;
const FILE_LIMIT: u64 = 512 << 20;

pub fn sha(data: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(data.as_ref()))
}

fn clean_path(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
        && path
            .to_str()
            .is_some_and(|p| !p.chars().any(char::is_control))
}

pub fn canonical(path: &Path) -> Result<()> {
    ensure!(
        clean_path(path) && path.as_os_str() == path.canonicalize()?.as_os_str(),
        "expected an absolute canonical path"
    );
    Ok(())
}

fn same(a: &Metadata, b: &Metadata) -> bool {
    a.ino() == b.ino()
        && a.dev() == b.dev()
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}

/// A matching hash is insufficient if another account can replace a path
/// component before exec. The dedicated host's administrators (GID 80)
/// are trusted for Homebrew's group-writable installation directories.
fn check_directories<'a>(paths: impl Iterator<Item = &'a Path>) -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let mut checked = BTreeSet::new();
    for path in paths {
        for parent in path.ancestors().skip(1) {
            if !checked.insert(parent) {
                break; // All remaining ancestors were visited with it.
            }
            let binding = parent.symlink_metadata()?;
            ensure!(
                binding.uid() == 0 || binding.uid() == uid,
                "untrusted directory owner"
            );
            let m = if binding.is_symlink() {
                parent.metadata()?
            } else {
                binding
            };
            let sticky_tmp =
                parent == Path::new("/private/tmp") && m.uid() == 0 && m.mode() & 0o1000 != 0;
            let admins = m.gid() == 80 && parent.starts_with("/opt/homebrew");
            ensure!(
                m.is_dir()
                    && (m.uid() == uid || m.uid() == 0)
                    && (sticky_tmp || (m.mode() & 0o002 == 0 && (m.mode() & 0o020 == 0 || admins))),
                "unsafe directory in artifact path"
            );
        }
    }
    Ok(())
}

struct Artifact {
    path: PathBuf,
    file: File,
    metadata: Metadata,
}

impl Artifact {
    fn open(path: &Path, limit: u64) -> Result<Self> {
        canonical(path)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        ensure!(
            metadata.is_file()
                && (1..=limit).contains(&metadata.len())
                && metadata.nlink() == 1
                && metadata.mode() & 0o6022 == 0
                && (metadata.uid() == uid || metadata.uid() == 0),
            "unsafe artifact type, size, link, ownership or permissions"
        );
        Ok(Self {
            path: path.to_owned(),
            file,
            metadata,
        })
    }

    fn check(&self) -> Result<()> {
        let current = self.path.symlink_metadata()?;
        ensure!(
            current.is_file()
                && same(&self.metadata, &current)
                && same(&self.metadata, &self.file.metadata()?),
            "artifact changed during verification"
        );
        Ok(())
    }

    fn digest(&self) -> Result<String> {
        let mut h = Sha256::new();
        let mut buf = vec![0; (self.metadata.len() as usize).min(256 << 10)];
        for off in (0..self.metadata.len()).step_by(buf.len()) {
            let n = (self.metadata.len() - off).min(buf.len() as u64) as usize;
            self.file.read_exact_at(&mut buf[..n], off)?;
            h.update(&buf[..n]);
        }
        self.check()?;
        Ok(hex::encode(h.finalize()))
    }

    fn check_input(&self) -> Result<()> {
        let mut header = [0; 64];
        self.file.read_exact_at(&mut header, 0)?;
        let valid = match self.path.file_name().and_then(|name| name.to_str()) {
            Some("kernel") => header[56..60] == *b"ARM\x64",
            Some("initrd.gz") => header[..3] == [0x1f, 0x8b, 8],
            Some("runtime.sqfs") => header[..4] == *b"hsqs" && header[28..32] == [4, 0, 0, 0],
            Some("state.qcow2") => {
                // A standalone qcow2 v3 file. No backing chain or encryption.
                header[..8] == *b"QFI\xfb\0\0\0\x03"
                    && header[8..20] == [0; 12]
                    && header[32..36] == [0; 4]
            }
            _ => false,
        };
        ensure!(valid, "unexpected guest input format");
        Ok(())
    }

    fn imports(&self, program: bool) -> Result<Vec<PathBuf>> {
        let mut bytes = vec![0; (self.metadata.len() as usize).min(HEADER_LIMIT)];
        (&self.file).read_exact(&mut bytes)?;
        let header = macho::MachHeader64::<LE>::parse(&bytes[..], 0)?;
        let expected = if program {
            macho::MH_EXECUTE
        } else {
            macho::MH_DYLIB
        };
        ensure!(
            header.cputype(LE) == macho::CPU_TYPE_ARM64 && header.filetype(LE) == expected,
            "require a thin arm64 Mach-O executable and libraries"
        );
        let mut imports = Vec::new();
        let mut commands = header.load_commands(LE, &bytes[..], 0)?;
        while let Some(cmd) = commands.next()? {
            if let Some(dep) = cmd.dylib()? {
                let name = std::str::from_utf8(cmd.string(LE, dep.dylib.name)?)?;
                let path = Path::new(name);
                ensure!(clean_path(path), "relative or ambiguous Mach-O import");
                if path.starts_with("/usr/lib") || path.starts_with("/System/Library") {
                    continue;
                }
                ensure!(
                    path.extension().is_some_and(|s| s == "dylib"),
                    "unsupported non-system import"
                );
                imports.push(path.to_owned());
            } else if cmd.cmd() == macho::LC_DYLD_ENVIRONMENT {
                bail!("embedded dyld environment");
            }
        }
        Ok(imports)
    }
}

#[derive(Serialize, Debug)]
pub struct Identity {
    pub qemu_sha256: String,
    pub runtime_sha256: String,
    pub libraries: usize,
}

#[derive(Default)]
pub struct Libraries {
    pub code: BTreeSet<PathBuf>,
    pub aliases: BTreeSet<PathBuf>,
}

pub struct Measurement {
    pub identity: Identity,
    pub library_paths: Libraries,
    files: Vec<Artifact>,
    links: BTreeMap<PathBuf, PathBuf>,
}

impl Measurement {
    pub fn check(&self) -> Result<()> {
        check_directories(
            self.files
                .iter()
                .map(|a| a.path.as_path())
                .chain(self.links.keys().map(PathBuf::as_path)),
        )?;
        for artifact in &self.files {
            artifact.check()?;
        }
        for (name, path) in &self.links {
            ensure!(name.canonicalize()? == *path, "library binding changed");
        }
        Ok(())
    }
}

fn hash_all(files: &[Artifact]) -> Result<Vec<String>> {
    // Bound both memory and threads regardless of the number of dependencies.
    let mut lanes = vec![(0u64, Vec::new()); files.len().min(4)];
    let mut order: Vec<usize> = (0..files.len()).collect();
    order.sort_unstable_by_key(|&i| std::cmp::Reverse(files[i].metadata.len()));
    for i in order {
        let (weight, lane) = lanes
            .iter_mut()
            .min_by_key(|(w, _)| *w)
            .context("empty lane set")?;
        *weight += files[i].metadata.len();
        lane.push(i);
    }
    let mut result = vec![String::new(); files.len()];
    thread::scope(|scope| -> Result<()> {
        let mut handles = vec![];
        for (_, lane) in lanes {
            handles.push(thread::Builder::new().spawn_scoped(scope, move || {
                lane.into_iter()
                    .map(|i| Ok((i, files[i].digest()?)))
                    .collect::<Result<Vec<_>>>()
            })?);
        }
        for handle in handles {
            for (index, hash) in handle
                .join()
                .map_err(|_| anyhow::anyhow!("hash worker failed"))??
            {
                result[index] = hash;
            }
        }
        Ok(())
    })?;
    Ok(result)
}

/// Guest data and optional initial state are verified in the same bounded
/// pass as the program. The runtime identity covers host code only.
pub fn measure(qemu: &Path, inputs: &[(&Path, &str)]) -> Result<Measurement> {
    let program = Artifact::open(qemu, FILE_LIMIT).context("invalid executable")?;
    ensure!(
        program.metadata.mode() & 0o111 != 0,
        "missing executable bit"
    );
    let mut files = vec![program];
    let mut seen = BTreeSet::new();
    let mut links = BTreeMap::new();
    let mut i = 0;
    while i < files.len() {
        for name in files[i].imports(i == 0)? {
            if links.contains_key(&name) {
                continue;
            }
            ensure!(links.len() < MAX_LIBRARIES, "too many libraries");
            let path = name.canonicalize()?;
            ensure!(
                path.extension().is_some_and(|s| s == "dylib"),
                "unexpected library target"
            );
            // A loader may resolve a directory alias before looking up a
            // versioned library symlink. Pin that intermediate name too.
            let intermediate = name
                .parent()
                .context("missing library directory")?
                .canonicalize()?
                .join(name.file_name().context("missing library name")?);
            links.insert(intermediate, path.clone());
            links.insert(name, path.clone());
            if seen.insert(path.clone()) {
                files.push(Artifact::open(&path, FILE_LIMIT).context("invalid dynamic library")?);
            }
        }
        i += 1;
    }
    let code_count = files.len();
    for &(path, _) in inputs {
        let file = Artifact::open(path, 1024 << 20).context("invalid guest input")?;
        file.check_input()?;
        files.push(file);
    }
    let hashes = hash_all(&files)?;
    for (index, (_, expected)) in inputs.iter().enumerate() {
        ensure!(
            hashes[code_count + index] == *expected,
            "guest or initial state digest mismatch"
        );
    }
    let code: BTreeMap<_, _> = files
        .iter()
        .zip(hashes.iter())
        .take(code_count)
        .map(|(file, hash)| (&file.path, hash))
        .collect();
    let runtime_sha256 = sha(serde_json::to_vec(&("hvf-runtime-v1", &links, code))?);
    let identity = Identity {
        qemu_sha256: hashes[0].clone(),
        runtime_sha256,
        libraries: seen.len(),
    };
    // Grant executable mappings only to canonical, verified files.
    // dyld also needs to inspect version and directory symlinks.
    let aliases = links
        .keys()
        .flat_map(|name| name.ancestors())
        .filter(|p| p.is_symlink())
        .map(Path::to_owned)
        .collect();
    let library_paths = Libraries {
        code: seen,
        aliases,
    };
    let measured = Measurement {
        identity,
        library_paths,
        files,
        links,
    };
    measured.check()?;
    Ok(measured)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn reject_ambiguous_names() {
        for path in [
            "../guest",
            "@rpath/name",
            "/usr/lib/../local/code",
            "/tmp/line\nbreak",
        ] {
            assert!(!clean_path(Path::new(path)));
        }
    }

    #[test]
    fn reject_unprotected_artifact_parent() -> Result<()> {
        let tmp = tempfile::tempdir_in("/private/tmp")?;
        let dir = tmp.path().canonicalize()?;
        let input = dir.join("test");
        check_directories(std::iter::once(input.as_path()))?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777))?;
        assert!(check_directories(std::iter::once(input.as_path())).is_err());
        Ok(())
    }

    #[test]
    fn restore_requires_a_standalone_qcow2_file() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().canonicalize()?.join("state.qcow2");
        let mut header = [0u8; 64];
        header[..8].copy_from_slice(b"QFI\xfb\0\0\0\x03");
        fs::write(&path, header)?;
        Artifact::open(&path, 64)?.check_input()?;
        for index in [7, 15, 19, 35] {
            let mut bad = header;
            bad[index] = 1;
            fs::write(&path, bad)?;
            assert!(Artifact::open(&path, 64)?.check_input().is_err());
        }
        Ok(())
    }

    #[test]
    fn file_bindings_are_not_interchangeable() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let d = tmp.path().canonicalize()?;
        let path = d.join("input");
        fs::write(&path, b"abc")?;
        let f = Artifact::open(&path, 3)?;
        assert_eq!(f.digest()?, sha(b"abc"));
        let alt = d.join("alias");
        fs::write(&alt, b"abc")?;
        fs::rename(&alt, &path)?;
        assert!(f.check().is_err());
        assert!(Artifact::open(&path, 2).is_err());
        symlink(&path, &alt)?;
        assert!(Artifact::open(&alt, 3).is_err());
        fs::hard_link(&path, d.join("hard"))?;
        assert!(Artifact::open(&path, 3).is_err());
        let writable = d.join("writable");
        fs::write(&writable, b"abc")?;
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o666))?;
        assert!(Artifact::open(&writable, 3).is_err());
        Ok(())
    }
}
