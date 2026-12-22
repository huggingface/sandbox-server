//! Dedicated mode: hand the container's own filesystem to the sandbox user.
//!
//! Commands run as an unprivileged user (see `DedicatedUser`), but images are
//! built to be used as root: their WORKDIR, `/usr` and the package database
//! are root's. So the server gives that user the files instead of giving it
//! root: it can then write anywhere and install system packages, while the
//! server stays out of its reach.
//!
//! This is safe for the server because it never runs a program from the image
//! as itself: it is a static binary, and commands drop to the user before exec.

use std::collections::HashSet;
use std::ffi::OsString;
use std::io::Write;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{lchown, DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// Where the server keeps what it adds to the image, first on the sandbox's
/// `PATH` after `~/.local/bin`.
pub const SHIMS_DIR: &str = "/sbx/bin";

const APT_CONF_DIR: &str = "/etc/apt/apt.conf.d";
/// First on the `PATH` of dpkg's maintainer scripts only.
const DPKG_SHIMS_DIR: &str = "/sbx/dpkg-bin";
const FAKEROOT_DIR: &str = "/sbx/fakeroot";

/// Changing the owner of an image's file copies it to the container's own
/// layer. Larger files (model weights, CUDA libraries) keep their owner: they
/// can be read, replaced and deleted, but not modified in place.
const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Copies, so mostly waiting on the disk: more threads than a small Job has cores.
const THREADS: usize = 8;

/// When to stop on an image with a huge number of files: the server does not
/// answer until this is done, and clients give up on it after two minutes.
const DEADLINE: Duration = Duration::from_secs(60);

/// Give the container's filesystem to `uid`, and set up `sudo` and `dpkg` for it.
/// Returns how many entries kept their owner because of an error or `DEADLINE`.
///
/// Only call this from a container's init: anywhere else, `/` is the machine's.
pub fn hand_over(uid: u32) -> std::io::Result<usize> {
    // Mounts are not the image's: /proc, volumes, /etc/resolv.conf...
    let mut skip = mount_points(&std::fs::read("/proc/self/mountinfo")?);
    skip.remove(Path::new("/"));
    skip.insert(PathBuf::from("/sbx"));
    skip.extend(std::env::current_exe());

    // The WORKDIR first: the part that matters most if time runs out.
    let deadline = Instant::now() + DEADLINE;
    let workdir = std::env::current_dir()?;
    let mut failed = 0;
    if workdir != Path::new("/") && !skip.iter().any(|s| workdir.starts_with(s)) {
        failed += chown_tree(&workdir, uid, &skip, deadline);
        skip.insert(workdir);
    }
    failed += chown_tree(Path::new("/"), uid, &skip, deadline);
    add_account(uid)?;
    add_shims(uid)?;
    Ok(failed)
}

/// The mount points of a `/proc/<pid>/mountinfo`, whose fifth field escapes
/// blanks and backslashes as `\ooo`.
fn mount_points(mountinfo: &[u8]) -> HashSet<PathBuf> {
    let unescape = |field: &[u8]| {
        let mut out = Vec::with_capacity(field.len());
        let mut i = 0;
        while i < field.len() {
            let octal = field.get(i + 1..i + 4).and_then(|d| std::str::from_utf8(d).ok());
            match octal.and_then(|d| u8::from_str_radix(d, 8).ok()) {
                Some(byte) if field[i] == b'\\' => {
                    out.push(byte);
                    i += 4;
                }
                _ => {
                    out.push(field[i]);
                    i += 1;
                }
            }
        }
        PathBuf::from(OsString::from_vec(out))
    };
    mountinfo.split(|b| *b == b'\n').filter_map(|line| line.split(|b| *b == b' ').nth(4)).map(unescape).collect()
}

/// Directories left to visit, and how many are being visited right now.
#[derive(Default)]
struct Queue {
    dirs: Vec<PathBuf>,
    busy: usize,
    failed: usize,
}

/// `chown -hR` of `root` that leaves out `skip` (and what is below it) and files
/// over `MAX_FILE_BYTES`. Best effort: returns how many entries it could not
/// change, a directory left out by `deadline` counting for one.
fn chown_tree(root: &Path, uid: u32, skip: &HashSet<PathBuf>, deadline: Instant) -> usize {
    let queue = Mutex::new(Queue { dirs: vec![root.to_path_buf()], ..Default::default() });
    let changed = Condvar::new();
    let worker = || {
        let mut q = queue.lock().unwrap();
        loop {
            let Some(dir) = q.dirs.pop() else {
                if q.busy == 0 {
                    return;
                }
                q = changed.wait(q).unwrap();
                continue;
            };
            q.busy += 1;
            drop(q);
            let (subdirs, failed) = if Instant::now() < deadline { chown_dir(&dir, uid, skip) } else { (Vec::new(), 1) };
            q = queue.lock().unwrap();
            q.busy -= 1;
            q.failed += failed;
            q.dirs.extend(subdirs);
            changed.notify_all();
        }
    };
    std::thread::scope(|s| {
        for _ in 0..THREADS {
            s.spawn(worker);
        }
    });
    queue.into_inner().unwrap().failed
}

/// Change the owner of `dir` and of the files in it; returns its subdirectories.
fn chown_dir(dir: &Path, uid: u32, skip: &HashSet<PathBuf>) -> (Vec<PathBuf>, usize) {
    let mut subdirs = Vec::new();
    let mut failed = usize::from(lchown(dir, Some(uid), Some(uid)).is_err());
    let Ok(entries) = std::fs::read_dir(dir) else { return (subdirs, failed + 1) };
    for entry in entries.flatten() {
        let path = entry.path();
        if skip.contains(&path) {
            continue;
        }
        // Neither call follows a symlink.
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_dir() {
            subdirs.push(path);
        } else if !(meta.is_file() && meta.len() > MAX_FILE_BYTES) {
            failed += usize::from(lchown(&path, Some(uid), Some(uid)).is_err());
        }
    }
    (subdirs, failed)
}

/// Name the uid, for the tools that refuse to run without a passwd entry (`ssh`, `whoami`).
fn add_account(uid: u32) -> std::io::Result<()> {
    let home = crate::sandboxes::DEDICATED_HOME;
    for (file, line) in [
        ("/etc/passwd", format!("sandbox:x:{uid}:{uid}::{home}:/bin/sh\n")),
        ("/etc/group", format!("sandbox:x:{uid}:\n")),
    ] {
        let existing = std::fs::read_to_string(file).unwrap_or_default();
        if existing.lines().any(|l| l.starts_with("sandbox:")) {
            continue;
        }
        let newline = if existing.is_empty() || existing.ends_with('\n') { "" } else { "\n" };
        let mut f = std::fs::OpenOptions::new().append(true).create(true).open(file)?;
        f.write_all(format!("{newline}{line}").as_bytes())?;
    }
    Ok(())
}

fn add_shims(uid: u32) -> std::io::Result<()> {
    add_shim(SHIMS_DIR, "sudo", include_str!("shims/sudo"))?;
    if Path::new("/usr/bin/dpkg").exists() && Path::new(APT_CONF_DIR).is_dir() {
        add_shim(SHIMS_DIR, "dpkg", include_str!("shims/dpkg"))?;
        add_shim(DPKG_SHIMS_DIR, "id", include_str!("shims/id"))?;
        std::fs::create_dir_all(FAKEROOT_DIR)?;
        lchown(FAKEROOT_DIR, Some(uid), Some(uid))?;
        // apt runs dpkg by its path, not through PATH.
        std::fs::write(format!("{APT_CONF_DIR}/99sbx"), format!("Dir::Bin::dpkg \"{SHIMS_DIR}/dpkg\";\n"))?;
    }
    Ok(())
}

fn add_shim(dir: &str, name: &str, script: &str) -> std::io::Result<()> {
    std::fs::DirBuilder::new().recursive(true).mode(0o755).create(dir)?;
    let path = format!("{dir}/{name}");
    std::fs::write(&path, script)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
}
