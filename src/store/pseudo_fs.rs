//! Kernel pseudo file systems and device file systems, which a path open
//! of the MCP server (`--allow-path-open`) neither enters nor reads: their
//! "regular files" are views of kernel and process state, the server's
//! own descriptors among them (`/dev/fd/N` on macOS and the BSDs), not
//! files to analyse.

/// The Linux pseudo file systems a path open refuses, by `statfs` magic.
/// Their "regular files" are views of kernel and process state, the
/// server's own included, not files to analyse. Values from
/// `/usr/include/linux/magic.h` except where noted (kernel sources).
/// FUSE (`FUSE_SUPER_MAGIC` 0x65735546) is a real file system (sshfs,
/// AppImage, ntfs-3g, the Flatpak document portal) and is admitted; tmpfs
/// and hugetlbfs hold real data too. autofs is not listed: it holds only
/// directories, and a file below one is on the file system mounted there.
pub const LINUX_PSEUDO_FILE_SYSTEMS: &[(u32, &str)] = &[
    (0x9fa0, "proc"),             // PROC_SUPER_MAGIC
    (0x6265_6572, "sysfs"),       // SYSFS_MAGIC
    (0x6573_5543, "fusectl"),     // FUSE_CTL_SUPER_MAGIC, fs/fuse/control.c
    (0xf97c_ff8c, "selinuxfs"),   // SELINUX_MAGIC
    (0x4341_5d53, "smackfs"),     // SMACK_MAGIC
    (0x6e66_7364, "nfsd"),        // NFSD_MAGIC, fs/nfsd/nfsctl.c
    (0x7363_6673, "securityfs"),  // SECURITYFS_MAGIC
    (0x6462_6720, "debugfs"),     // DEBUGFS_MAGIC
    (0x7472_6163, "tracefs"),     // TRACEFS_MAGIC
    (0xcafe_4a11, "bpf"),         // BPF_FS_MAGIC
    (0x0027_e0eb, "cgroup"),      // CGROUP_SUPER_MAGIC
    (0x6367_7270, "cgroup2"),     // CGROUP2_SUPER_MAGIC
    (0x6265_6570, "configfs"),    // CONFIGFS_MAGIC, fs/configfs/configfs_internal.h
    (0xde5e_81e4, "efivarfs"),    // EFIVARFS_MAGIC
    (0x6165_676c, "pstore"),      // PSTOREFS_MAGIC
    (0x1cd1, "devpts"),           // DEVPTS_SUPER_MAGIC
    (0x1980_0202, "mqueue"),      // MQUEUE_MAGIC, ipc/mqueue.c
    (0x4249_4e4d, "binfmt_misc"), // BINFMTFS_MAGIC
    (0x6e73_6673, "nsfs"),        // NSFS_MAGIC
    (0x0765_5821, "resctrl"),     // RDTGROUP_SUPER_MAGIC
    (0x9fa2, "usbdevfs"),         // USBDEVICE_SUPER_MAGIC
];

/// The name of the Linux pseudo file system with this magic, if it is one.
pub fn linux_pseudo_file_system(magic: u32) -> Option<&'static str> {
    LINUX_PSEUDO_FILE_SYSTEMS
        .iter()
        .find(|(known, _)| *known == magic)
        .map(|(_, name)| *name)
}

/// The macOS and BSD file systems a path open refuses, by `f_fstypename`:
/// device nodes and descriptor aliases (`/dev/fd/N` duplicates the
/// server's own descriptor N) and process views.
pub const BSD_PSEUDO_FILE_SYSTEMS: &[&str] = &[
    "devfs",
    "fdesc",
    "fdescfs",
    "procfs",
    "linprocfs",
    "linsysfs",
    "kernfs",
    "ptyfs",
];

/// The name of the macOS or BSD pseudo file system of this type name.
pub fn bsd_pseudo_file_system(name: &str) -> Option<&'static str> {
    BSD_PSEUDO_FILE_SYSTEMS
        .iter()
        .find(|known| **known == name)
        .copied()
}

/// The pseudo file system an opened file lives on, which path opens
/// refuse, if it is on one. A file system that cannot be read is refused
/// as `unknown`.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)] // fstatfs on a descriptor the caller holds.
pub fn pseudo_file_system(file: &std::fs::File) -> Option<&'static str> {
    use std::os::fd::AsRawFd;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the descriptor is open for the borrow of `file`, and `stat` is
    // writable for the one structure fstatfs fills.
    let result = unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) };
    if result != 0 {
        return Some("unknown");
    }
    // The magic numbers are 32-bit; f_type is wider on some targets.
    // SAFETY: fstatfs succeeded, so it filled the whole structure.
    let kind = unsafe { stat.assume_init() }.f_type as u32;
    linux_pseudo_file_system(kind)
}

/// See the Linux version; macOS and FreeBSD name the file system in
/// `f_fstypename`.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
#[allow(unsafe_code)] // fstatfs on a descriptor the caller holds.
pub fn pseudo_file_system(file: &std::fs::File) -> Option<&'static str> {
    use std::os::fd::AsRawFd;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the descriptor is open for the borrow of `file`, and `stat` is
    // writable for the one structure fstatfs fills.
    let result = unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) };
    if result != 0 {
        return Some("unknown");
    }
    // SAFETY: fstatfs succeeded, so it filled the whole structure.
    let stat = unsafe { stat.assume_init() };
    let name: Vec<u8> = stat
        .f_fstypename
        .iter()
        .take_while(|&&byte| byte != 0)
        .map(|&byte| byte as u8)
        .collect();
    bsd_pseudo_file_system(std::str::from_utf8(&name).unwrap_or("unknown"))
}

/// Elsewhere only the walk's own checks and the `/dev` refusal apply.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd"
)))]
pub fn pseudo_file_system(_file: &std::fs::File) -> Option<&'static str> {
    None
}

/// The identity of the device file system mounted at `/dev`, when it is a
/// mount of its own: a walk that crosses a directory of it is refused
/// whatever the spelling of its path.
#[cfg(unix)]
pub fn device_mount() -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let dev = std::fs::metadata("/dev").ok()?.dev();
    let root = std::fs::metadata("/").ok()?.dev();
    (dev != root).then_some(dev)
}

/// Why a directory a path open crosses is refused, if it is: it is on the
/// device file system mounted at `/dev` (`device`), or on a pseudo file
/// system.
#[cfg(unix)]
pub fn refused_directory(directory: &std::fs::File, device: Option<u64>) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    if let Some(device) = device
        && directory
            .metadata()
            .map_or(true, |meta| meta.dev() == device)
    {
        return Some("the device file system mounted at /dev".to_owned());
    }
    pseudo_file_system(directory).map(|name| format!("the pseudo file system {name}"))
}

#[cfg(all(
    test,
    any(target_os = "linux", target_os = "android", target_os = "macos")
))]
mod tests {
    use std::path::Path;

    use crate::store::ImportRootAnchor;

    fn scratch(name: &str) -> std::path::PathBuf {
        let directory =
            std::env::temp_dir().join(format!("zword-pseudo-fs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        directory.canonicalize().unwrap()
    }

    /// `ImportRootAnchor::for_path_open` of `/` without the private state
    /// exclusion: the trust tests of this process create and remove the
    /// test state directory while these run, which a walk that excludes
    /// it reports as a change.
    fn path_open_root() -> ImportRootAnchor {
        let mut anchor = ImportRootAnchor::new(Path::new("/")).unwrap();
        anchor.path_open = true;
        anchor
    }

    fn refusal(anchor: &ImportRootAnchor, path: &Path, store: &Path) -> String {
        format!(
            "{:#}",
            anchor
                .resolve_file_outside_store(path, store)
                .map(drop)
                .unwrap_err()
        )
    }

    /// A path open never crosses a directory of /proc, /sys or the device
    /// file system, by the file system of each directory handle it holds,
    /// not by the spelling of the path; an import root anchor is unchanged.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn path_open_walks_refuse_pseudo_and_device_directories() {
        let directory = scratch("linux");
        let store = directory.join("store");
        std::fs::create_dir_all(&store).unwrap();
        let file = directory.join("plain.bin");
        std::fs::write(&file, b"plain").unwrap();
        std::os::unix::fs::symlink("/proc/self/status", directory.join("to-proc")).unwrap();
        let anchor = path_open_root();
        let admitted = anchor.resolve_file_outside_store(&file, &store).map(drop);
        assert!(admitted.is_ok(), "{admitted:?}");
        let proc = refusal(&anchor, Path::new("/proc/self/status"), &store);
        assert!(proc.contains("pseudo file system proc"), "{proc}");
        let link = refusal(&anchor, &directory.join("to-proc"), &store);
        assert!(link.contains("pseudo file system proc"), "{link}");
        if Path::new("/sys/kernel").is_dir() {
            let sys = refusal(
                &anchor,
                Path::new("/sys/kernel/mm/transparent_hugepage/enabled"),
                &store,
            );
            assert!(sys.contains("sysfs"), "{sys}");
        }
        if super::device_mount().is_some() {
            for path in ["/dev/null", "/dev/fd/0", "/dev/stdin"] {
                let dev = refusal(&anchor, Path::new(path), &store);
                assert!(dev.contains("device file system"), "{path}: {dev}");
            }
            if Path::new("/dev/shm").is_dir() {
                let shm =
                    Path::new("/dev/shm").join(format!("zword-pseudo-fs-{}", std::process::id()));
                std::fs::write(&shm, b"shared").unwrap();
                let refused = refusal(&anchor, &shm, &store);
                let _ = std::fs::remove_file(&shm);
                assert!(refused.contains("device file system"), "{refused}");
            }
        }
        // An import root walk is not a path open.
        let root = ImportRootAnchor::for_mcp(&directory).unwrap();
        assert!(root.resolve_file_outside_store(&file, &store).is_ok());
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// macOS: /dev is devfs, and its case variants on the default
    /// case-insensitive volume reach the same directory, which the walk
    /// refuses by its file system (compiles here; runs on macOS only).
    #[cfg(target_os = "macos")]
    #[test]
    fn path_open_walks_refuse_devfs_in_any_spelling() {
        let directory = scratch("macos");
        let store = directory.join("store");
        std::fs::create_dir_all(&store).unwrap();
        let anchor = path_open_root();
        for path in ["/dev/fd/0", "/DEV/fd/0", "/Dev/null", "/dev/stdin"] {
            let refused = refusal(&anchor, Path::new(path), &store);
            assert!(
                refused.contains("device file system") || refused.contains("devfs"),
                "{path}: {refused}"
            );
        }
        let _ = std::fs::remove_dir_all(&directory);
    }
}
