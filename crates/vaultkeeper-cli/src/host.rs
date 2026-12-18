//! Native host platform implementation using std::process and std::fs.

mod trust_lock;

use std::path::{Path, PathBuf};
use vaultkeeper_core::backend::{
    ExecOptions, ExecOutput, FileFingerprint, FileFingerprintStatus, HostPlatform, Platform,
};
use vaultkeeper_core::errors::VaultError;

use crate::publication_lock::PublicationLock;

/// Native host platform implementation for the CLI.
pub struct NativeHostPlatform {
    config_dir: PathBuf,
    /// Pre-#99 store still consulted by the TypeScript SDK.
    legacy_file_store_dir: Option<PathBuf>,
    /// Whether this invocation accepts writes when macOS ACL removal fails.
    dangerously_skip_acl_check: bool,
}

impl NativeHostPlatform {
    /// Create a new native host platform.
    pub fn new(config_dir: PathBuf) -> Self {
        let legacy_file_store_dir = if same_dir(&config_dir, &Self::platform_default_config_dir()) {
            // A relative home would resolve the store against the cwd.
            resolve_home_dir()
                .filter(|home| home.is_absolute())
                .map(|home| home.join(".vaultkeeper").join("file"))
        } else {
            None
        };
        Self {
            config_dir,
            legacy_file_store_dir,
            dangerously_skip_acl_check: false,
        }
    }

    /// Set the invocation's ACL bypass independently of its vault configuration.
    pub fn with_acl_bypass(mut self, dangerously_skip_acl_check: bool) -> Self {
        self.dangerously_skip_acl_check = dangerously_skip_acl_check;
        self
    }

    /// Get the platform-appropriate default config directory.
    pub fn default_config_dir() -> PathBuf {
        if let Ok(dir) = std::env::var("VAULTKEEPER_CONFIG_DIR")
            && !dir.is_empty()
        {
            return PathBuf::from(dir);
        }

        Self::platform_default_config_dir()
    }

    /// Return the machine-default config directory without honoring an
    /// override. Legacy migration is confined to this location so an
    /// isolated invocation can never mutate the account's retired store.
    fn platform_default_config_dir() -> PathBuf {
        if cfg!(target_os = "windows") {
            if let Ok(appdata) = std::env::var("APPDATA") {
                return PathBuf::from(appdata).join("vaultkeeper");
            }
            let home = dirs_fallback();
            return home.join("AppData").join("Roaming").join("vaultkeeper");
        }

        let home = dirs_fallback();
        home.join(".config").join("vaultkeeper")
    }
}

/// Compare directories by identity: a trailing slash, `.` segments or a
/// symlink to the same directory match. A directory that doesn't exist yet
/// resolves its nearest existing ancestor and re-appends the missing tail, so
/// a symlinked parent (for example `~/.config` -> `~/cfg`) is followed even
/// before the config directory is created. A missing tail containing `..`
/// never matches: collapsing it lexically could disagree with the kernel once
/// a parent is created as a symlink (mirroring the TypeScript `sameConfigDir`).
fn same_dir(a: &Path, b: &Path) -> bool {
    match canonical_dir(a) {
        Some(left) => canonical_dir(b).is_some_and(|right| left == right),
        None => false,
    }
}

/// Resolve `dir` through the filesystem as far as it exists. `None` when no
/// ancestor resolves, a lookup fails other than by absence, or the missing
/// tail contains `..`.
fn canonical_dir(dir: &Path) -> Option<PathBuf> {
    // Not `std::path::absolute`: on Windows it collapses `..` lexically.
    let absolute = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(dir)
    };
    let components: Vec<_> = absolute.components().collect();
    for split in (1..=components.len()).rev() {
        let prefix: PathBuf = components[..split].iter().collect();
        match std::fs::canonicalize(&prefix) {
            Ok(resolved) => {
                let mut resolved = resolved;
                for component in &components[split..] {
                    match component {
                        std::path::Component::Normal(name) => resolved.push(name),
                        std::path::Component::CurDir => {}
                        _ => return None,
                    }
                }
                return Some(resolved);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    None
}

fn dirs_fallback() -> PathBuf {
    resolve_home_dir().unwrap_or_else(|| PathBuf::from("/tmp"))
}

/// Resolve the same account home boundary used by Node's `os.homedir()`.
/// Returning `None` is safer than consulting a shared temporary directory for
/// legacy deletion when the operating system cannot identify an account home.
fn resolve_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Some(profile) = non_empty_env_path("USERPROFILE") {
            return Some(profile);
        }
        let drive = std::env::var_os("HOMEDRIVE")?;
        let path = std::env::var_os("HOMEPATH")?;
        if drive.is_empty() || path.is_empty() {
            return None;
        }
        let mut home = drive;
        home.push(path);
        return Some(PathBuf::from(home));
    }

    #[cfg(unix)]
    {
        if let Some(home) = non_empty_env_path("HOME") {
            return Some(home);
        }
        unix_account_home_dir()
    }

    #[cfg(not(any(unix, windows)))]
    non_empty_env_path("HOME")
}

/// Read a non-empty filesystem path from the process environment.
fn non_empty_env_path(name: &str) -> Option<PathBuf> {
    let value = std::env::var_os(name)?;
    if value.is_empty() {
        return None;
    }
    Some(PathBuf::from(value))
}

/// Resolve the effective Unix account's home through the password database.
#[cfg(unix)]
fn unix_account_home_dir() -> Option<PathBuf> {
    use std::ffi::CStr;
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;
    use std::ptr;

    // A negative sysconf result means the platform has no fixed suggestion;
    // 16 KiB is the customary getpwuid_r fallback and is ample for passwd rows.
    let suggested = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    let capacity = if suggested > 0 {
        usize::try_from(suggested).ok()?
    } else {
        16 * 1024
    };
    let mut buffer = vec![0_u8; capacity];
    let mut passwd = MaybeUninit::<libc::passwd>::uninit();
    let mut result = ptr::null_mut();
    // SAFETY: every pointer refers to live, writable storage for this call;
    // getpwuid_r initializes `passwd` only when it returns success and a
    // non-null result, which is checked before either field is read.
    let status = unsafe {
        libc::getpwuid_r(
            libc::geteuid(),
            passwd.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() {
        return None;
    }
    // SAFETY: `result` points at the initialized `passwd` above and pw_dir is
    // a NUL-terminated string backed by `buffer` for the remainder of scope.
    let directory = unsafe { CStr::from_ptr((*result).pw_dir) };
    if directory.to_bytes().is_empty() {
        return None;
    }
    Some(std::ffi::OsStr::from_bytes(directory.to_bytes()).into())
}

/// Classify errors from linking an owned sibling. Linux filesystems can
/// report EPERM when links are unavailable despite permitting ordinary I/O.
fn hard_link_unavailable(error: &std::io::Error) -> bool {
    if error.kind() == std::io::ErrorKind::Unsupported {
        return true;
    }
    #[cfg(unix)]
    return matches!(error.raw_os_error(), Some(libc::EPERM | libc::ENOSYS));
    #[cfg(windows)]
    {
        // CreateHardLinkW can return ERROR_INVALID_FUNCTION on exFAT.
        const ERROR_INVALID_FUNCTION: i32 = 1;
        const ERROR_NOT_SUPPORTED: i32 = 50;
        return matches!(
            error.raw_os_error(),
            Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED)
        );
    }
    #[cfg(not(any(unix, windows)))]
    false
}

/// A failed enumeration is different from an empty inventory.
fn list_directory_error(path: &Path, error: &std::io::Error) -> VaultError {
    VaultError::Filesystem {
        message: format!("Failed to list {}: {error}", path.display()),
        path: path.display().to_string(),
        permission: "read".to_string(),
        code: io_error_code(error),
    }
}

/// An unresolved or cyclic alias cannot be opened through a canonical lookup path.
fn unreachable_file_alias(error: &std::io::Error) -> bool {
    if matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    ) {
        return true;
    }
    #[cfg(unix)]
    return error.raw_os_error() == Some(libc::ELOOP);
    #[cfg(windows)]
    return error.raw_os_error() == Some(1921); // ERROR_CANT_RESOLVE_FILENAME
    #[cfg(not(any(unix, windows)))]
    false
}

/// Report the symbolic codes callers use to tell absence and impossible
/// generated filenames apart from other I/O failures.
pub(crate) fn io_error_code(error: &std::io::Error) -> Option<String> {
    if error.kind() == std::io::ErrorKind::NotFound {
        return Some("ENOENT".to_string());
    }
    #[cfg(unix)]
    let too_long = error.raw_os_error() == Some(libc::ENAMETOOLONG);
    #[cfg(windows)]
    let too_long = error.raw_os_error() == Some(206); // ERROR_FILENAME_EXCED_RANGE
    #[cfg(not(any(unix, windows)))]
    let too_long = false;
    too_long.then(|| "ENAMETOOLONG".to_string())
}

/// [`io_error_code`] for a failed read, plus `EISDIR` when the path is a
/// directory (as Node's `readFile` reports it), so callers can tell a
/// directory where a file belongs from other I/O failures (issue #476).
/// Windows reports reading a directory as access denied, so the path is
/// inspected rather than the error kind alone.
fn read_error_code(path: &Path, error: &std::io::Error) -> Option<String> {
    if error.kind() == std::io::ErrorKind::IsADirectory
        || (error.kind() != std::io::ErrorKind::NotFound
            && std::fs::metadata(path).is_ok_and(|meta| meta.is_dir()))
    {
        return Some("EISDIR".to_string());
    }
    io_error_code(error)
}

/// What [`read_regular_file_once`] found at a path.
enum RegularRead {
    /// A regular file within the size cap, read through the checked handle.
    File(Vec<u8>),
    /// A link, directory, FIFO, socket, device or other non-regular file.
    NotRegular,
    /// A second name for the opened inode can expose it outside the vault.
    HardLinked,
    /// A regular file larger than the size cap.
    TooLarge,
    /// The file system reports no identity that could pin the inspected
    /// file to the opened handle (Windows only), so a swap between the two
    /// cannot be ruled out.
    Unpinnable,
}

/// What [`open_no_follow`] found at a path.
enum NoFollowOpen {
    /// An open handle that was not reached through a link.
    File(std::fs::File),
    /// A link, directory, FIFO, socket, device or other non-regular file.
    NotRegular,
    /// See [`RegularRead::Unpinnable`].
    #[cfg_attr(not(windows), allow(dead_code))]
    Unpinnable,
}

/// Open `path` without blocking, following a final symlink only for legacy
/// key paths that permit it. Read through the opened handle only if it is a
/// regular file with at most one name and at most `max_len` bytes.
///
/// The type and size are checked on the opened handle (`fstat`), and the read
/// takes at most `max_len + 1` bytes, so a file that grows past the cap after
/// the check is refused without being buffered whole. Bytes already read are
/// zeroed when the read fails or the file is refused.
fn read_regular_file_once(path: &Path, max_len: u64, follow: bool) -> std::io::Result<RegularRead> {
    use std::io::Read;
    use zeroize::Zeroize;

    if max_len == 0 && !follow {
        return probe_regular_metadata(path);
    }

    let file = if follow {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
        }
        options.open(path)?
    } else {
        match open_no_follow(path)? {
            NoFollowOpen::File(file) => file,
            NoFollowOpen::NotRegular => return Ok(RegularRead::NotRegular),
            NoFollowOpen::Unpinnable => return Ok(RegularRead::Unpinnable),
        }
    };
    let metadata = file.metadata()?;
    if follow && metadata.is_dir() {
        return Err(std::io::ErrorKind::IsADirectory.into());
    }
    if !metadata.is_file() {
        return Ok(RegularRead::NotRegular);
    }
    if has_multiple_links(&file, &metadata)? {
        return Ok(RegularRead::HardLinked);
    }
    if metadata.len() > max_len {
        return Ok(RegularRead::TooLarge);
    }
    // `metadata.len() <= max_len` here, so the hint never exceeds the cap.
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    if let Err(error) = (&file)
        .take(max_len.saturating_add(1))
        .read_to_end(&mut bytes)
    {
        bytes.zeroize();
        return Err(error);
    }
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_len {
        bytes.zeroize();
        return Ok(RegularRead::TooLarge);
    }
    match file
        .metadata()
        .and_then(|current| has_multiple_links(&file, &current))
    {
        Ok(false) => Ok(RegularRead::File(bytes)),
        result => {
            bytes.zeroize();
            result.map(|_| RegularRead::HardLinked)
        }
    }
}

/// A zero-cap probe can supply a mutation check without access to read ciphertext.
#[cfg(unix)]
fn probe_regular_metadata(path: &Path) -> std::io::Result<RegularRead> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path)?;
    Ok(regular_metadata_result(
        metadata.is_file(),
        metadata.nlink() > 1,
        metadata.len(),
    ))
}

/// Read only attributes from the leaf itself, even when data access is denied.
#[cfg(windows)]
fn probe_regular_metadata(path: &Path) -> std::io::Result<RegularRead> {
    let inspected = open_leaf_attributes(path)?;
    let metadata = inspected.metadata()?;
    let regular = metadata.is_file() && windows::is_plain_or_data_reparse_point(&inspected)?;
    let has_alias = regular && windows::number_of_links(&inspected)? > 1;
    Ok(regular_metadata_result(regular, has_alias, metadata.len()))
}

#[cfg(not(any(unix, windows)))]
fn probe_regular_metadata(_path: &Path) -> std::io::Result<RegularRead> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// Link refusal takes precedence over the size cap so an occupied name with
/// multiple links cannot be mistaken for a verified regular record by a probe.
#[cfg(any(unix, windows))]
fn regular_metadata_result(regular: bool, has_alias: bool, size: u64) -> RegularRead {
    if !regular {
        RegularRead::NotRegular
    } else if has_alias {
        RegularRead::HardLinked
    } else if size > 0 {
        RegularRead::TooLarge
    } else {
        RegularRead::File(Vec::new())
    }
}

/// Link count belongs to the handle being read. A rename over an open file can
/// leave zero names, which does not create an alias.
fn has_multiple_links(file: &std::fs::File, metadata: &std::fs::Metadata) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = file;
        Ok(metadata.nlink() > 1)
    }
    #[cfg(windows)]
    {
        let _ = metadata;
        windows::number_of_links(file).map(|count| count > 1)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, metadata);
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

/// Open `path` for reading without following a link at its final component
/// and without blocking. [`NoFollowOpen::NotRegular`] reports a path that is
/// not a regular file (a link, directory, FIFO, socket or device) where the
/// open itself fails on one.
///
/// Unix opens with `O_NOFOLLOW | O_NONBLOCK | O_NOCTTY`: a link fails the open
/// (`ELOOP`, or `EMLINK` on FreeBSD and NetBSD), a FIFO opens at once instead
/// of waiting for a writer, and a terminal device never becomes the
/// controlling terminal. A socket fails the open with `ENXIO`; any open
/// failure on a path that `lstat` shows is not a regular file is reported as
/// not regular rather than as that error.
#[cfg(unix)]
fn open_no_follow(path: &Path) -> std::io::Result<NoFollowOpen> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC);
    match options.open(path) {
        Ok(file) => Ok(NoFollowOpen::File(file)),
        Err(error) if is_no_follow_refusal(&error) => Ok(NoFollowOpen::NotRegular),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(error),
        Err(error) => not_regular_or(path, error),
    }
}

/// Open `path` for reading without following a link at its final component.
///
/// Windows has no `O_NOFOLLOW`. Opening with `FILE_FLAG_OPEN_REPARSE_POINT`
/// and reading that handle would read a non-link reparse point (a OneDrive or
/// Cloud Files placeholder, a deduplicated or WOF-compressed file, an Azure
/// File Sync or HSM stub) as itself, possibly its stub data. So, as the Node
/// host and the TypeScript library do:
///
/// 1. inspect the path itself (as `lstat` does, opening it with
///    `FILE_FLAG_OPEN_REPARSE_POINT` and only attribute access), refusing a
///    directory, a name-surrogate reparse point (a symbolic link, junction
///    or other redirection), an `AF_UNIX` socket (`IO_REPARSE_TAG_AF_UNIX`,
///    which `std` reports as a file) and an app execution alias
///    (`IO_REPARSE_TAG_APPEXECLINK`, which libuv reports as a link), and
///    record its identity (see `windows::file_identity`). Any other reparse
///    point is data the file system presents transparently and is read, as
///    libuv's `lstat` and the TypeScript library accept it;
/// 2. open the path normally, following reparse points so a placeholder is
///    hydrated;
/// 3. refuse the opened handle unless it has the identity step 1 recorded: a
///    link or junction swapped in between the steps opens its target, which
///    has another identity. The step-1 handle stays open until this
///    comparison, so the inspected file's identity cannot be reused by
///    another file in between.
///
/// A file system that reports no file identity (a zero file ID) cannot pin
/// the file, so the read is refused as [`NoFollowOpen::Unpinnable`] rather
/// than as a link.
#[cfg(windows)]
fn open_no_follow(path: &Path) -> std::io::Result<NoFollowOpen> {
    let inspected = open_leaf_attributes(path)?;
    // `is_file` is false for a symbolic link or junction (std reports a
    // name-surrogate reparse point as a symlink) and for a directory.
    if !inspected.metadata()?.is_file() || !windows::is_plain_or_data_reparse_point(&inspected)? {
        return Ok(NoFollowOpen::NotRegular);
    }
    let Some(identity) = windows::file_identity(&inspected)? else {
        return Ok(NoFollowOpen::Unpinnable);
    };
    let file = match std::fs::OpenOptions::new().read(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(error),
        Err(error) => return not_regular_or(path, error),
    };
    let same = windows::file_identity(&file)? == Some(identity);
    // Held until here so the inspected identity stays allocated.
    drop(inspected);
    Ok(if same {
        NoFollowOpen::File(file)
    } else {
        NoFollowOpen::NotRegular
    })
}

/// Open a leaf for metadata without following a reparse point or requesting data access.
#[cfg(windows)]
fn open_leaf_attributes(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    /// `FILE_READ_ATTRIBUTES` from `winnt.h`.
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    /// `FILE_FLAG_OPEN_REPARSE_POINT` from `winbase.h`.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    /// `FILE_FLAG_BACKUP_SEMANTICS` from `winbase.h`: lets a directory open.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

    std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

#[cfg(not(any(unix, windows)))]
fn open_no_follow(path: &Path) -> std::io::Result<NoFollowOpen> {
    let _ = path;
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "reading without following links is not supported on this platform",
    ))
}

/// Win32 file-information queries for [`open_no_follow`].
#[cfg(windows)]
mod windows {
    use super::{FileFingerprint, Path};
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    /// `FileAttributeTagInfo` from `FILE_INFO_BY_HANDLE_CLASS`.
    const FILE_ATTRIBUTE_TAG_INFO_CLASS: i32 = 9;
    /// `FileIdInfo` from `FILE_INFO_BY_HANDLE_CLASS`.
    const FILE_ID_INFO_CLASS: i32 = 18;
    /// `ERROR_INVALID_FUNCTION`, `ERROR_NOT_SUPPORTED` and
    /// `ERROR_INVALID_PARAMETER`: the errors with which file systems and
    /// redirectors (FAT, network shares, third-party drivers) report an
    /// information class they do not implement.
    const ERROR_INVALID_FUNCTION: i32 = 1;
    const ERROR_NOT_SUPPORTED: i32 = 50;
    const ERROR_INVALID_PARAMETER: i32 = 87;
    /// `FILE_ATTRIBUTE_REPARSE_POINT` from `winnt.h`.
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    /// The name-surrogate bit of a reparse tag (`IsReparseTagNameSurrogate`
    /// in `winnt.h`): the reparse point names another file or directory.
    const REPARSE_TAG_NAME_SURROGATE: u32 = 0x2000_0000;
    /// `IO_REPARSE_TAG_AF_UNIX` from `winnt.h`: a Unix domain socket.
    const IO_REPARSE_TAG_AF_UNIX: u32 = 0x8000_0023;
    /// `IO_REPARSE_TAG_APPEXECLINK` from `winnt.h`: an app execution alias,
    /// which libuv's `lstat` reports as a symbolic link.
    const IO_REPARSE_TAG_APPEXECLINK: u32 = 0x8000_001B;

    /// `FILE_ATTRIBUTE_TAG_INFO` from `winbase.h`.
    #[repr(C)]
    #[derive(Default)]
    struct FileAttributeTagInfo {
        file_attributes: u32,
        reparse_tag: u32,
    }

    /// `FILE_ID_INFO` from `winbase.h` (`FILE_ID_128` is 16 bytes).
    #[repr(C)]
    #[derive(Default)]
    struct FileIdInfo {
        volume_serial_number: u64,
        file_id: [u8; 16],
    }

    /// `BY_HANDLE_FILE_INFORMATION` from `fileapi.h`.
    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: [u32; 2],
        last_access_time: [u32; 2],
        last_write_time: [u32; 2],
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        #[link_name = "GetFileInformationByHandleEx"]
        fn get_file_information_by_handle_ex(
            handle: *mut c_void,
            class: i32,
            information: *mut c_void,
            size: u32,
        ) -> i32;
        #[link_name = "GetFileInformationByHandle"]
        fn get_file_information_by_handle(
            handle: *mut c_void,
            information: *mut ByHandleFileInformation,
        ) -> i32;
    }

    /// Whether a `GetFileInformationByHandleEx` error means the file system
    /// does not support the information class.
    pub(super) fn is_class_unsupported(code: Option<i32>) -> bool {
        matches!(
            code,
            Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER)
        )
    }

    /// Query `class` into `information`. `Ok(false)` when the file system
    /// does not support the class (see [`is_class_unsupported`]).
    fn query<T>(file: &std::fs::File, class: i32, information: &mut T) -> std::io::Result<bool> {
        let size = u32::try_from(std::mem::size_of::<T>()).unwrap_or(u32::MAX);
        // SAFETY: the handle is owned by `file`, which outlives the call, and
        // `information` is a writable `#[repr(C)]` buffer of `size` bytes of
        // the layout `class` fills.
        let ok = unsafe {
            get_file_information_by_handle_ex(
                file.as_raw_handle(),
                class,
                std::ptr::from_mut(information).cast::<c_void>(),
                size,
            )
        };
        if ok != 0 {
            return Ok(true);
        }
        let error = std::io::Error::last_os_error();
        if is_class_unsupported(error.raw_os_error()) {
            return Ok(false);
        }
        Err(error)
    }

    /// Whether a reparse tag marks data that a normal open reads
    /// transparently (a Cloud Files placeholder, a deduplicated or
    /// WOF-compressed file, an Azure File Sync, ProjFS or HSM stub), rather
    /// than a redirection to another file (any name-surrogate tag: a symbolic
    /// link, junction or similar), an `AF_UNIX` socket or an app execution
    /// alias. Redirection by a tag that is not marked as a name surrogate is
    /// still caught: the followed open then has another identity.
    pub(super) fn is_data_reparse_tag(tag: u32) -> bool {
        tag & REPARSE_TAG_NAME_SURROGATE == 0
            && tag != IO_REPARSE_TAG_AF_UNIX
            && tag != IO_REPARSE_TAG_APPEXECLINK
    }

    /// Whether a handle opened with `FILE_FLAG_OPEN_REPARSE_POINT` is not a
    /// reparse point at all, or only a data reparse point (see
    /// [`is_data_reparse_tag`]). A link, an `AF_UNIX` socket or an app
    /// execution alias is refused.
    pub(super) fn is_plain_or_data_reparse_point(file: &std::fs::File) -> std::io::Result<bool> {
        let mut information = FileAttributeTagInfo::default();
        if !query(file, FILE_ATTRIBUTE_TAG_INFO_CLASS, &mut information)? {
            // Without the tag, a reparse point cannot be told apart, so only
            // a file that is not one is read. A failure to read the
            // attributes is that error, not a refusal.
            use std::os::windows::fs::MetadataExt;
            return Ok(file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0);
        }
        Ok(
            information.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
                || is_data_reparse_tag(information.reparse_tag),
        )
    }

    /// A file's identity on its volume.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(super) enum FileIdentity {
        /// `FILE_ID_INFO`: 64-bit volume serial number and 128-bit file ID,
        /// unique on ReFS, where the legacy 64-bit index is not.
        Id128 { volume: u64, id: [u8; 16] },
        /// `BY_HANDLE_FILE_INFORMATION`, for file systems without
        /// `FileIdInfo`.
        Index { volume: u32, index: u64 },
    }

    /// The identity of an open handle, or `None` when the file system
    /// reports a zero file ID. `FileIdInfo` is used where the file system
    /// supports it; `GetFileInformationByHandle` only where it reports the
    /// class unsupported (see [`is_class_unsupported`]).
    pub(super) fn file_identity(file: &std::fs::File) -> std::io::Result<Option<FileIdentity>> {
        let mut id_info = FileIdInfo::default();
        if query(file, FILE_ID_INFO_CLASS, &mut id_info)? {
            return Ok((id_info.file_id != [0; 16]).then_some(FileIdentity::Id128 {
                volume: id_info.volume_serial_number,
                id: id_info.file_id,
            }));
        }
        let information = handle_information(file)?;
        let index =
            (u64::from(information.file_index_high) << 32) | u64::from(information.file_index_low);
        Ok((index != 0).then_some(FileIdentity::Index {
            volume: information.volume_serial_number,
            index,
        }))
    }

    /// Windows link count from the same handle as the bytes.
    pub(super) fn number_of_links(file: &std::fs::File) -> std::io::Result<u32> {
        Ok(handle_information(file)?.number_of_links)
    }

    /// Read the legacy identity and link-count information without reopening the path.
    fn handle_information(file: &std::fs::File) -> std::io::Result<ByHandleFileInformation> {
        let mut information = ByHandleFileInformation::default();
        // SAFETY: the handle is owned by `file`, which outlives the call, and
        // `information` is a writable `BY_HANDLE_FILE_INFORMATION`.
        let ok = unsafe { get_file_information_by_handle(file.as_raw_handle(), &mut information) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(information)
    }

    /// Query identity and attributes on the same metadata-only handle. On
    /// ReFS the 128-bit identity is needed to distinguish two publications.
    pub(super) fn file_fingerprint(path: &Path) -> std::io::Result<(FileFingerprint, bool)> {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        // FILE_READ_ATTRIBUTES and FILE_FLAG_BACKUP_SEMANTICS allow a metadata
        // inquiry even if the current path points to a directory.
        let file = std::fs::OpenOptions::new()
            .access_mode(0x0080)
            .custom_flags(0x0200_0000)
            .open(path)?;
        let (device, inode) = match file_identity(&file)? {
            Some(FileIdentity::Id128 { volume, id }) => (volume, u128::from_le_bytes(id)),
            Some(FileIdentity::Index { volume, index }) => (u64::from(volume), u128::from(index)),
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "file system reports no file identity",
                ));
            }
        };
        let metadata = file.metadata()?;
        // FILETIME is in 100 ns units since 1601-01-01.
        let modified_ns = (i128::from(metadata.last_write_time()) - 116_444_736_000_000_000) * 100;
        let fingerprint = FileFingerprint {
            device,
            inode,
            size: metadata.len(),
            modified_ns,
        };
        Ok((fingerprint, number_of_links(&file)? > 1))
    }
}

/// The stat follows links to match the settled token-key reader's target.
#[cfg(unix)]
fn file_fingerprint(path: &Path) -> std::io::Result<(FileFingerprint, bool)> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::metadata(path)?;
    let fingerprint = FileFingerprint {
        device: metadata.dev(),
        inode: u128::from(metadata.ino()),
        size: metadata.len(),
        modified_ns: i128::from(metadata.mtime()) * 1_000_000_000
            + i128::from(metadata.mtime_nsec()),
    };
    Ok((fingerprint, metadata.nlink() > 1))
}

/// An open failed with `error`: report a path that `lstat` shows is not a
/// regular file (for example a socket, which fails the open with `ENXIO`, or
/// a directory or junction that refuses a data open) as not regular, and
/// anything else as the original error.
#[cfg(any(unix, windows))]
fn not_regular_or(path: &Path, error: std::io::Error) -> std::io::Result<NoFollowOpen> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() => Ok(NoFollowOpen::NotRegular),
        _ => Err(error),
    }
}

/// Whether an open failed because `O_NOFOLLOW` met a link at the final path
/// component (`ELOOP` on Linux and macOS, `EMLINK` on FreeBSD and NetBSD), or
/// because the path is a socket or a device without a driver (`ENXIO`).
#[cfg(unix)]
fn is_no_follow_refusal(error: &std::io::Error) -> bool {
    let code = error.raw_os_error();
    #[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
    if code == Some(libc::EMLINK) {
        return true;
    }
    code == Some(libc::ELOOP) || code == Some(libc::ENXIO)
}

/// A file store entry or key that is a link or special file is not read.
fn not_regular_file_error(path: &Path) -> VaultError {
    VaultError::Filesystem {
        message: format!(
            "Refusing to read {}: it is not a regular file (a link, directory, FIFO, socket or device)",
            path.display()
        ),
        path: path.display().to_string(),
        permission: "read".to_string(),
        code: Some("ELOOP".to_string()),
    }
}

/// Number of distinct four-byte names reserved for native publication stages.
const PUBLICATION_STAGE_NAMES: u64 = 62 * 62;

/// Produce a dedicated four-byte sibling name. Four bytes is the budget of
/// `.key`, the shortest persistent destination published here, so a valid
/// destination remains valid when the private stage is created beside it.
/// The alphabet excludes `k`/`K`, preventing a stage from aliasing the `.vkl`
/// lock on case-insensitive volumes. Exclusive creation selects an unused
/// stage when another process chooses the same candidate.
// macOS stages inside a private directory instead (see `publish_local_file`).
#[cfg_attr(target_os = "macos", allow(dead_code))]
fn publication_stage_name(ticket: u64) -> String {
    const ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJLMNOPQRSTUVWXYZabcdefghijlmnopqrstuvwxyz_-";

    let value = ticket % PUBLICATION_STAGE_NAMES;
    let mut name = String::with_capacity(4);
    name.push_str(".v");
    name.push(char::from(ALPHABET[(value / 62) as usize]));
    name.push(char::from(ALPHABET[(value % 62) as usize]));
    name
}

/// A two-byte private directory name for a macOS publication stage. With the
/// `/c` stage inside it, the stage path is no longer than a sibling `.key`.
/// The alphabet has no `.`, so the name is never `.` or `..`.
#[cfg(target_os = "macos")]
fn macos_publication_stage_dir_name(ticket: u64) -> String {
    const ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJLMNOPQRSTUVWXYZabcdefghijlmnopqrstuvwxyz_-";

    let mut name = String::with_capacity(2);
    name.push('.');
    name.push(char::from(ALPHABET[(ticket % 62) as usize]));
    name
}

/// Decide a checked read once the owner has removed its stage or completed its rename.
fn after_publication_settles<T>(
    parent: &Path,
    error: impl Fn(std::io::Error) -> VaultError + Copy,
    decide: impl FnOnce() -> Result<T, VaultError>,
) -> Result<T, VaultError> {
    let held = match std::fs::symlink_metadata(parent.join(".vkl")) {
        Ok(metadata) => metadata.is_dir(),
        Err(err) => err.kind() != std::io::ErrorKind::NotFound,
    };
    let _lock = if held {
        Some(PublicationLock::acquire(parent, error)?)
    } else {
        None
    };
    decide()
}

/// Key files, repair candidates and initial token state whose reads settle a
/// pending publication even when the initial read saw a single link. Matches the WASM Node host's
/// `SETTLED_KEY_FILES`.
const SETTLED_KEY_FILES: [&str; 5] = [".key", ".k.r", ".keys.wrap", ".keys.wrap.r", "keys.enc"];

/// Whether reads of `path` must settle a pending
/// publication first: key material, by file name (see [`SETTLED_KEY_FILES`]).
fn is_settled_key_file(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| SETTLED_KEY_FILES.iter().any(|key| name == *key))
}

/// The error for a failure to take `.vkl` while settling a key read. It names
/// the lock, not the key file, so a stuck or unusable lock is reported where
/// it can be fixed.
fn settle_lock_error(key: &Path, lock: &Path, e: std::io::Error) -> VaultError {
    VaultError::Filesystem {
        message: format!(
            "Failed to take the publication lock {} before reading {}: {e}",
            lock.display(),
            key.display()
        ),
        path: lock.display().to_string(),
        permission: "lock".to_string(),
        code: io_error_code(&e),
    }
}

/// Discard a provisional read of a key or staging alias before retrying
/// after the publication lock settles. Stable entry reads need no lock.
fn settle_key_read(
    path: &Path,
    read: impl Fn() -> Result<Vec<u8>, VaultError>,
) -> Result<Vec<u8>, VaultError> {
    match read() {
        Ok(first) if !is_settled_key_file(path) => return Ok(first),
        Ok(first) => drop(zeroize::Zeroizing::new(first)),
        Err(VaultError::Filesystem {
            code: Some(code), ..
        }) if code == "EMLINK" => {}
        Err(error) => return Err(error),
    }
    let parent = publication_parent(path);
    let lock = parent.join(".vkl");
    after_publication_settles(parent, |e| settle_lock_error(path, &lock, e), read)
}

/// The directory whose publisher owns the final component, including relative paths.
fn publication_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Read a file through [`settle_key_read`], so key material is never
/// returned while a pending rename-fallback publication can still replace it.
fn read_settled_file(path: &Path) -> Result<Vec<u8>, VaultError> {
    if is_settled_key_file(path) {
        return settle_key_read(path, || checked_file_read(path, u64::MAX, true));
    }
    std::fs::read(path).map_err(|e| VaultError::Filesystem {
        message: format!("Failed to read {}: {e}", path.display()),
        path: path.display().to_string(),
        permission: "read".to_string(),
        code: read_error_code(path, &e),
    })
}

/// Translate the outcome of a checked handle read for the core.
fn checked_file_read(path: &Path, max_len: u64, follow: bool) -> Result<Vec<u8>, VaultError> {
    match read_regular_file_once(path, max_len, follow) {
        Ok(RegularRead::HardLinked) => Err(hard_linked_file_error(path)),
        Ok(RegularRead::File(bytes)) => Ok(bytes),
        Ok(RegularRead::NotRegular) => Err(not_regular_file_error(path)),
        Ok(RegularRead::Unpinnable) => Err(VaultError::Filesystem {
            message: format!(
                "Refusing to read {}: cannot pin file identity on this file system \
                 (it reports no file ID), so the file cannot be read without the risk \
                 of following a link",
                path.display()
            ),
            path: path.display().to_string(),
            permission: "read".to_string(),
            code: Some("ENOTSUP".to_string()),
        }),
        Ok(RegularRead::TooLarge) => Err(VaultError::Filesystem {
            message: format!(
                "Refusing to read {}: it is larger than {max_len} bytes",
                path.display()
            ),
            path: path.display().to_string(),
            permission: "read".to_string(),
            code: Some("EFBIG".to_string()),
        }),
        Err(e) => Err(VaultError::Filesystem {
            message: format!("Failed to read {}: {e}", path.display()),
            path: path.display().to_string(),
            permission: "read".to_string(),
            code: read_error_code(path, &e),
        }),
    }
}

/// An extra name can expose the same inode outside the vault, including after a crash.
fn hard_linked_file_error(path: &Path) -> VaultError {
    let locate = if cfg!(windows) {
        "run `fsutil hardlink list \"<file>\"` using the resolved file path."
    } else {
        "run `find \"<mount-point>\" -xdev -samefile \"<file>\" -print` using the filesystem mount point and the resolved file path."
    };
    VaultError::Filesystem {
        message: format!(
            "Refusing to read {} because it has more than one hard link. \
             A second name can expose secret material or let the file be changed from outside the store. \
             Stop vaultkeeper writers. To find the other name, {locate} \
             Then remove the extra link if it is a verified staging file. Otherwise restore the original file from a trusted backup as an independent copy.",
            path.display()
        ),
        path: path.display().to_string(),
        permission: "read".to_string(),
        code: Some("EMLINK".to_string()),
    }
}

/// Rename `from` to `to` unless `to` exists, reporting `false` when it does.
/// The `.vkl` lock already serializes vaultkeeper's own renamers; refusing to
/// replace also protects a linker's file published without the lock. Where
/// the kernel or filesystem has no such primitive, fall back to a plain rename.
fn rename_no_replace(from: &Path, to: &Path) -> std::io::Result<bool> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let source = std::ffi::CString::new(from.as_os_str().as_encoded_bytes())?;
        let target = std::ffi::CString::new(to.as_os_str().as_encoded_bytes())?;
        // SAFETY: both NUL-terminated pathnames remain live for the call.
        #[cfg(target_os = "linux")]
        let result = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                source.as_ptr(),
                libc::AT_FDCWD,
                target.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        // SAFETY: both NUL-terminated pathnames remain live for the call.
        #[cfg(target_os = "macos")]
        let result =
            unsafe { libc::renamex_np(source.as_ptr(), target.as_ptr(), libc::RENAME_EXCL) };
        if result == 0 {
            return Ok(true);
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EEXIST) => return Ok(false),
            // No kernel support, or a filesystem that cannot honor the flag.
            Some(libc::EINVAL | libc::ENOSYS | libc::ENOTSUP) => {}
            _ => return Err(err),
        }
    }
    std::fs::rename(from, to).map(|()| true)
}

/// Install empty owner-only state without overwriting a concurrent creator.
/// The audit sink always requires ACL protection, including when key commands
/// have explicitly opted out of their own ACL check.
#[cfg(unix)]
pub(crate) fn publish_empty_private_file(path: &Path) -> Result<(), VaultError> {
    publish_local_file(path, b"", 0o600, true, false).map(|_| ())
}

/// Write a private stage, then select a single winner without exposing a
/// partial destination. Ordinary storage also supports guarded rename.
fn publish_local_file(
    path: &Path,
    content: &[u8],
    mode: u32,
    allow_rename: bool,
    dangerously_skip_acl_check: bool,
) -> Result<bool, VaultError> {
    publish_local_file_from(
        path,
        content,
        mode,
        allow_rename,
        dangerously_skip_acl_check,
        None,
    )
}

/// A recovery write keeps the private stage in the recovery inventory even
/// when it installs into the primary directory.
fn publish_local_file_from(
    path: &Path,
    content: &[u8],
    mode: u32,
    allow_rename: bool,
    dangerously_skip_acl_check: bool,
    stage_parent: Option<&Path>,
) -> Result<bool, VaultError> {
    use std::io::ErrorKind;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_STAGE: AtomicU64 = AtomicU64::new(0);
    let error = |err: std::io::Error| VaultError::Filesystem {
        message: format!("Failed to publish {}: {err}", path.display()),
        path: path.display().to_string(),
        permission: "write".to_string(),
        code: None,
    };
    // Failures to create the stage or to link it to `path` carry their code,
    // so callers can tell a name the platform cannot hold (`ENAMETOOLONG`)
    // from other failures and choose a shorter one. Only these failures do:
    // they leave nothing at `path`. Once `path` is linked, a later failure
    // must never invite a retry under another name that would leave this
    // published file behind.
    let unpublished_error = |err: std::io::Error| VaultError::Filesystem {
        message: format!("Failed to publish {}: {err}", path.display()),
        path: path.display().to_string(),
        permission: "write".to_string(),
        code: io_error_code(&err),
    };
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    create_dir_all_secure(parent).map_err(error)?;
    let stage_parent = stage_parent.unwrap_or(parent);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let _ = mode;
    #[cfg(not(target_os = "macos"))]
    let _ = dangerously_skip_acl_check;
    let mut attempts = 0;
    let (stage, mut file, stage_dir) = loop {
        if attempts == PUBLICATION_STAGE_NAMES {
            return Err(error(std::io::Error::new(
                ErrorKind::AlreadyExists,
                "publication staging namespace is exhausted",
            )));
        }
        attempts += 1;
        let counter = NEXT_STAGE.fetch_add(1, Ordering::Relaxed);
        // Multiplication by an odd constant distributes neighboring process
        // identifiers across the fixed filename space. A collision is
        // harmless because `create_new` below advances to the next ticket.
        let ticket = u64::from(std::process::id())
            .wrapping_mul(0x9e37_79b9)
            .wrapping_add(counter);
        // On macOS a file created directly in the vault would inherit the
        // directory's ACL grants despite its owner-only mode, and keep them
        // once linked or renamed into place. Stage it as `c` inside a fresh
        // directory stripped of inherited ACLs instead, as
        // `write_file_secure_unix` does. `.X/c` uses the same four-byte
        // budget as `.key`.
        #[cfg(target_os = "macos")]
        let (stage, stage_dir) = {
            use std::os::unix::fs::DirBuilderExt;

            let name = macos_publication_stage_dir_name(ticket);
            if path
                .file_name()
                .is_some_and(|target| target.eq_ignore_ascii_case(&name))
            {
                continue;
            }
            let dir = stage_parent.join(name);
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(unpublished_error(err)),
            }
            if let Err(err) = make_staging_dir_private(&dir, path, dangerously_skip_acl_check) {
                let _ = std::fs::remove_dir(&dir);
                return Err(error(err));
            }
            (dir.join("c"), Some(dir))
        };
        #[cfg(not(target_os = "macos"))]
        let (stage, stage_dir): (PathBuf, Option<PathBuf>) =
            (stage_parent.join(publication_stage_name(ticket)), None);
        match options.open(&stage) {
            Ok(file) => break (stage, file, stage_dir),
            Err(err) if stage_dir.is_none() && err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => {
                if let Some(dir) = stage_dir {
                    let _ = std::fs::remove_dir(dir);
                }
                return Err(unpublished_error(err));
            }
        }
    };

    #[cfg(unix)]
    let written = apply_staging_mode(&file, mode);
    #[cfg(not(unix))]
    let written = Ok(());
    let written = written
        .and_then(|()| write_staged(&mut file, content))
        .and_then(|()| sync_stage(&file));
    drop(file);

    let mut stage_consumed = false;
    let published = written.map_err(error).and_then(|()| {
        // Hold the lock until the stage name is gone so checked readers can
        // distinguish an active publication from a persistent alias.
        let _lock = PublicationLock::acquire(parent, error)?;
        match std::fs::hard_link(&stage, path) {
            Ok(()) => {
                std::fs::remove_file(&stage).map_err(|_| VaultError::Filesystem {
                    message: format!(
                        "Could not finish publishing {} because its staging hard link at {} could not be removed. Stop vaultkeeper writers, remove the extra staging link, and retry.",
                        path.display(),
                        stage.display()
                    ),
                    path: path.display().to_string(),
                    permission: "write".to_string(),
                    code: None,
                })?;
                stage_consumed = true;
                return Ok(true);
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => return Ok(false),
            Err(err) if hard_link_unavailable(&err) => {
                if !allow_rename {
                    return Err(VaultError::LockingNotSupported {
                        message: format!("Cannot atomically publish {} because the filesystem refused hard links. Move the vault to a filesystem that supports hard links.", path.display()),
                    });
                }
            }
            Err(err) => return Err(unpublished_error(err)),
        }

        match std::fs::symlink_metadata(path) {
            Ok(_) => Ok(false),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let renamed = rename_no_replace(&stage, path).map_err(error)?;
                stage_consumed = renamed;
                Ok(renamed)
            }
            Err(err) => Err(error(err)),
        }
    });
    if !stage_consumed {
        let _ = std::fs::remove_file(stage);
    }
    if let Some(dir) = stage_dir {
        let _ = std::fs::remove_dir(dir);
    }
    published
}

/// Create a directory (and any missing parents), setting owner-only
/// (`0o700`) permissions on every directory this call actually creates —
/// mirroring the TS library's
/// `fs.mkdir(dir, { recursive: true, mode: 0o700 })` contract (see #255) so
/// config/key/secret storage directories created by the native CLI are never
/// left group/world-listable under a permissive umask.
///
/// The mode is passed to `mkdir(2)` and restored after a successful creation.
/// A restrictive umask can only remove owner permissions from the initial
/// mode, never add group/world access, so restoring `0o700` does not create an
/// exposure window. The restoration runs only when this call won creation;
/// an `AlreadyExists` result never changes another creator's directory.
///
/// Any directory in the path that **already exists** — the target itself or
/// an intermediate parent — is left completely untouched, including its
/// permissions. This is deliberately not a preceding `path.exists()` check
/// (which would itself be a TOCTOU race against a concurrent creator);
/// instead, each `mkdir` attempt is made directly and an `AlreadyExists`
/// error is treated as success without ever touching that directory's mode.
/// This matches the TS side's behavior (`fs.mkdir` with `recursive: true` is
/// a no-op on an existing path) and avoids a chmod-on-startup surprise for a
/// directory an operator deliberately made more permissive.
///
/// On non-Unix platforms (Windows), only directory creation happens; POSIX
/// mode bits do not apply there.
pub(crate) fn create_dir_all_secure(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        create_dir_all_secure_unix(path)
    }

    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
    }
}

/// Unix implementation of [`create_dir_all_secure`]: recursively creates
/// missing ancestors (also at `0o700`) before retrying the target, and
/// treats `AlreadyExists` at any level as success without touching that
/// directory's permissions.
#[cfg(unix)]
fn create_dir_all_secure_unix(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // A missing parent is the only other reason plain `mkdir` (no
            // `-p`) fails this way; create it first, then retry — treating a
            // second `AlreadyExists` (e.g. a concurrent creator winning the
            // race) as success too.
            match path.parent() {
                Some(parent) => {
                    create_dir_all_secure_unix(parent)?;
                    match std::fs::DirBuilder::new().mode(0o700).create(path) {
                        Ok(()) => {
                            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
                        Err(e) => Err(e),
                    }
                }
                None => Err(e),
            }
        }
        Err(e) => Err(e),
    }
}

/// Establish a macOS staging directory from which a key can inherit no ACL.
/// Clearing an ACL on the key inode would be too late because readers could
/// already have opened it. Only the newly created, empty directory is changed.
#[cfg(target_os = "macos")]
fn make_staging_dir_private(
    path: &Path,
    destination: &Path,
    dangerously_skip_acl_check: bool,
) -> std::io::Result<()> {
    use std::fs;
    use std::io::Error;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let path = std::path::absolute(path)?;
    // The bypass concerns ACL removal only. Restore any owner bits lost to
    // umask and verify the fresh directory before creating a staging file.
    let metadata = fs::symlink_metadata(&path)?;
    if metadata.is_dir() && metadata.permissions().mode() & 0o777 != 0o700 {
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o777 != 0o700 {
        return Err(Error::other(
            "The staging directory is not owner-only. Check the vault directory permissions \
             or move the vault to a folder you own.",
        ));
    }
    let cleared = Command::new("/bin/chmod")
        .args(["-h", "-N"])
        .arg(&path)
        .output()
        .is_ok_and(|output| output.status.success());
    if cleared {
        return Ok(());
    }
    if dangerously_skip_acl_check {
        eprintln!(
            "Warning: Could not clear the staging ACL for {}. A key written there may be readable by other users.",
            destination.display()
        );
        return Ok(());
    }
    let folder = destination
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Err(Error::other(format!(
        "An inherited ACL on the vault folder {} (possibly added by a sharing change) could expose \
         key files to other users. Remove it with chmod -N <dir>, move the vault to a folder you own, \
         or allow the process to run /bin/chmod (for example, use --allow-child-process with Node --permission).",
        folder.display()
    )))
}

/// The effective user that the symlink-ownership check trusts. Tests can
/// impersonate another user so the check is exercised even when run as root.
#[cfg(unix)]
fn effective_uid() -> u32 {
    #[cfg(test)]
    if let Some(uid) = tests::FAKE_EUID.with(std::cell::Cell::get) {
        return uid;
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// The owner of a symlink. Tests can make a link look foreign without root.
#[cfg(unix)]
fn link_owner(metadata: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;

    #[cfg(test)]
    if let Some(uid) = tests::FAKE_LINK_OWNER.with(std::cell::Cell::get) {
        return uid;
    }
    metadata.uid()
}

/// Apply Linux's `fs.protected_symlinks` rule to a hop this code follows in
/// user space, since `rename` never follows the final link and so the kernel
/// cannot. As in the kernel, a link is trusted when the writer owns it or
/// when it has the same owner as its directory; this code also trusts links
/// owned by root, which only root can plant. Any other link is refused when
/// it sits in a sticky, world-writable directory such as `/tmp`, where
/// another user could have planted it to redirect the write.
#[cfg(unix)]
fn check_symlink_hop(link: &Path, metadata: &std::fs::Metadata) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let owner = link_owner(metadata);
    if owner == 0 || owner == effective_uid() {
        return Ok(());
    }
    let parent = match link.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let parent_metadata = std::fs::metadata(parent)?;
    let parent_mode = parent_metadata.mode();
    if parent_mode & 0o1000 != 0 && parent_mode & 0o002 != 0 && parent_metadata.uid() != owner {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing to follow symlink {} owned by another user in a sticky world-writable directory",
                link.display()
            ),
        ));
    }
    Ok(())
}

/// Linux's `MAXSYMLINKS`: how many links one path resolution may follow.
#[cfg(unix)]
const MAX_SYMLINK_HOPS: usize = 40;

/// Follow a destination symlink chain, as a plain `open` of the path would,
/// so the staged file is published beside the real target and the link
/// survives. Each hop is subject to [`check_symlink_hop`]. A dangling final
/// link names the file to create.
#[cfg(unix)]
fn resolve_write_target(path: &Path) -> std::io::Result<PathBuf> {
    use std::io::ErrorKind;

    let mut current = path.to_path_buf();
    // Match Linux's limit on symlink traversal: a chain of 40 links resolves,
    // a 41st fails with ELOOP. The final lookup after the 40th hop still runs.
    for hops in 0..=MAX_SYMLINK_HOPS {
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                if hops == MAX_SYMLINK_HOPS {
                    break;
                }
                check_symlink_hop(&current, &metadata)?;
                let target = std::fs::read_link(&current)?;
                // `Path::join` keeps `..` components, so the kernel resolves
                // them relative to the link's directory exactly as open would.
                current = match current.parent() {
                    Some(parent) if target.is_relative() => parent.join(target),
                    _ => target,
                };
            }
            Ok(_) => return Ok(current),
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(current),
            Err(err) => return Err(err),
        }
    }
    Err(std::io::Error::from_raw_os_error(libc::ELOOP))
}

/// Filesystems that do not implement `fsync` (some FUSE and network mounts)
/// reject it with one of these errors. The rename is still atomic there; it
/// just is not durable across a crash, which such a filesystem cannot offer.
#[cfg(unix)]
fn fsync_unsupported(error: &std::io::Error) -> bool {
    // ENOTSUP and EOPNOTSUPP are equal on Linux but distinct on macOS.
    error.raw_os_error().is_some_and(|code| {
        [libc::EINVAL, libc::ENOSYS, libc::ENOTSUP, libc::EOPNOTSUPP].contains(&code)
    })
}

/// On Windows, `sync_all` is `FlushFileBuffers`. Volumes whose driver does not
/// implement flushing (some network redirectors and virtual filesystems)
/// reject it with `ERROR_INVALID_FUNCTION` (1) or `ERROR_NOT_SUPPORTED` (50).
/// As on unix, the rename stays atomic; it just is not durable there.
#[cfg(windows)]
fn fsync_unsupported(error: &std::io::Error) -> bool {
    const ERROR_INVALID_FUNCTION: i32 = 1;
    const ERROR_NOT_SUPPORTED: i32 = 50;
    error
        .raw_os_error()
        .is_some_and(|code| [ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED].contains(&code))
}

/// Make staged bytes durable before a link or rename can publish them, so a
/// crash cannot leave the destination naming an empty or short file.
fn sync_stage(file: &std::fs::File) -> std::io::Result<()> {
    match file.sync_all() {
        #[cfg(any(unix, windows))]
        Err(err) if fsync_unsupported(&err) => Ok(()),
        result => result,
    }
}

/// Write staged content. In tests, the interrupt fixture pauses the process
/// after a partial write so a parent can inspect and kill it.
fn write_staged(file: &mut std::fs::File, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    #[cfg(test)]
    let first_len = if std::env::var_os("VAULTKEEPER_TEST_INTERRUPT_DIR").is_some() {
        content.len().min(1024)
    } else {
        content.len()
    };
    #[cfg(not(test))]
    let first_len = content.len();
    file.write_all(&content[..first_len])?;
    #[cfg(test)]
    if std::env::var_os("VAULTKEEPER_TEST_INTERRUPT_DIR").is_some() {
        loop {
            std::thread::park();
        }
    }
    file.write_all(&content[first_len..])
}

/// Restore any mode bits stripped by umask while the staged inode is empty,
/// and confirm the requested mode is in effect before any bytes are written.
#[cfg(unix)]
fn apply_staging_mode(file: &std::fs::File, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    if file.metadata()?.permissions().mode() & 0o777 != mode & 0o777 {
        return Err(std::io::Error::other(
            "requested permissions were not applied",
        ));
    }
    Ok(())
}

/// Publish a complete file with its requested permissions already in effect.
#[cfg(unix)]
fn write_file_secure_unix(
    path: &Path,
    content: &[u8],
    mode: u32,
    dangerously_skip_acl_check: bool,
) -> std::io::Result<()> {
    use std::fs::{self, OpenOptions};
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    let path = resolve_write_target(path)?;
    let path = path.as_path();
    #[cfg(not(target_os = "macos"))]
    let _ = dangerously_skip_acl_check;

    // Rename checks directory access. Also require write access to any
    // existing regular file, without following links or blocking on a FIFO.
    match OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) if file.metadata()?.is_file() => {}
        Ok(_) => {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "expected a regular file",
            ));
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    // Stage on the same filesystem for atomic rename. Exclusive creation gives
    // concurrent writers distinct inodes, including after PID reuse. A short
    // name keeps the stage within the path budget of short key filenames.
    static WRITE_SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let mut attempts = 0;
    let (staging, mut file, staging_dir) = loop {
        if attempts == PUBLICATION_STAGE_NAMES {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                "writing stage namespace is exhausted",
            ));
        }
        attempts += 1;
        let sequence = WRITE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        #[cfg(target_os = "macos")]
        let sibling = {
            let ticket = u64::from(std::process::id())
                .wrapping_mul(0x9e37_79b9)
                .wrapping_add(sequence);
            let name = macos_publication_stage_dir_name(ticket);
            if path
                .file_name()
                .is_some_and(|target| target.eq_ignore_ascii_case(&name))
            {
                continue;
            }
            path.with_file_name(name)
        };
        #[cfg(not(target_os = "macos"))]
        let sibling = path.with_file_name(format!(".w{:x}-{sequence:x}", std::process::id()));
        if sibling == path {
            continue;
        }
        #[cfg(target_os = "macos")]
        let (staging, staging_dir) = {
            use std::os::unix::fs::DirBuilderExt;

            match fs::DirBuilder::new().mode(0o700).create(&sibling) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
            if let Err(err) = make_staging_dir_private(&sibling, path, dangerously_skip_acl_check) {
                let _ = fs::remove_dir(sibling);
                return Err(err);
            }
            (sibling.join("c"), Some(sibling))
        };
        #[cfg(not(target_os = "macos"))]
        let (staging, staging_dir): (_, Option<PathBuf>) = (sibling, None);

        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&staging)
        {
            Ok(file) => break (staging, file, staging_dir),
            Err(err) if staging_dir.is_none() && err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => {
                if let Some(dir) = staging_dir {
                    let _ = fs::remove_dir(dir);
                }
                return Err(err);
            }
        }
    };

    let result = (|| {
        apply_staging_mode(&file, mode)?;
        write_staged(&mut file, content)?;
        // Make the bytes durable before the rename can publish them, so a
        // crash cannot leave the destination naming an empty or short file.
        match file.sync_all() {
            Err(err) if !fsync_unsupported(&err) => return Err(err),
            _ => {}
        }
        // Readers holding an older inode can only see the previous bytes.
        fs::rename(&staging, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(staging);
    }
    if let Some(dir) = staging_dir {
        let _ = fs::remove_dir(dir);
    }
    result
}

#[async_trait::async_trait]
impl HostPlatform for NativeHostPlatform {
    fn unix_time_secs(&self) -> Option<u64> {
        std::time::UNIX_EPOCH
            .elapsed()
            .ok()
            .map(|duration| duration.as_secs())
    }

    /// The passphrase comes from `VAULTKEEPER_PASSPHRASE`. A plain key file is
    /// used only when `VAULTKEEPER_DEV_PLAIN_KEY=1`, for development.
    fn key_unlock(&self) -> vaultkeeper_core::backend::KeyUnlock {
        use vaultkeeper_core::backend::KeyUnlock;
        let unlock = match std::env::var("VAULTKEEPER_PASSPHRASE") {
            Ok(passphrase) if !passphrase.is_empty() => KeyUnlock::with_passphrase(passphrase),
            _ => KeyUnlock::locked(),
        };
        unlock.allowing_plain_key(
            std::env::var("VAULTKEEPER_DEV_PLAIN_KEY").is_ok_and(|value| value == "1"),
        )
    }

    async fn exec(
        &self,
        cmd: &str,
        args: &[&str],
        options: ExecOptions<'_>,
    ) -> Result<ExecOutput, VaultError> {
        use std::process::{Command, Stdio};

        let mut command = Command::new(cmd);
        command.args(args);
        // The store passphrase never reaches a child process.
        command.env_remove("VAULTKEEPER_PASSPHRASE");
        if let Some(env) = options.env {
            for (key, value) in env {
                command.env(key, value);
            }
        }
        if let Some(cwd) = options.cwd {
            command.current_dir(cwd);
        }
        command
            .stdin(if options.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = command.spawn().map_err(|e| VaultError::Exec {
            message: format!("Failed to spawn {cmd}: {e}"),
            command: cmd.to_string(),
        })?;

        if let Some(data) = options.stdin {
            use std::io::Write;
            if let Some(ref mut stdin) = child.stdin {
                stdin.write_all(data).map_err(|e| VaultError::Exec {
                    message: format!("Failed to write stdin for {cmd}: {e}"),
                    command: cmd.to_string(),
                })?;
            }
        }

        let output = child.wait_with_output().map_err(|e| VaultError::Exec {
            message: format!("Failed to wait for {cmd}: {e}"),
            command: cmd.to_string(),
        })?;

        Ok(ExecOutput {
            stdout: output.stdout,
            stderr: output.stderr,
            exit_code: output.status.code().unwrap_or(-1),
        })
    }

    async fn read_file(&self, path: &Path) -> Result<Vec<u8>, VaultError> {
        read_settled_file(path)
    }

    async fn read_regular_file(&self, path: &Path, max_len: u64) -> Result<Vec<u8>, VaultError> {
        settle_key_read(path, || checked_file_read(path, max_len, false))
    }

    async fn read_regular_file_snapshot(
        &self,
        path: &Path,
        max_len: u64,
        follow: bool,
    ) -> Result<Vec<u8>, VaultError> {
        checked_file_read(path, max_len, follow)
    }

    async fn publish_file_if_absent(
        &self,
        path: &Path,
        content: &[u8],
    ) -> Result<bool, VaultError> {
        publish_local_file(path, content, 0o600, true, self.dangerously_skip_acl_check)
    }

    async fn write_file(&self, path: &Path, content: &[u8], mode: u32) -> Result<(), VaultError> {
        // Ensure parent directory exists, created owner-only (0o700) on Unix
        // per #255 — matches the TS library's `fs.mkdir(dir, { mode: 0o700 })`
        // contract for config/key/secret storage directories.
        if let Some(parent) = path.parent() {
            create_dir_all_secure(parent).map_err(|e| VaultError::Filesystem {
                message: format!("Failed to create directory {}: {e}", parent.display()),
                path: parent.display().to_string(),
                permission: "write".to_string(),
                code: None,
            })?;
        }

        #[cfg(unix)]
        let result = write_file_secure_unix(path, content, mode, self.dangerously_skip_acl_check);
        #[cfg(not(unix))]
        let result = {
            let _ = mode;
            std::fs::write(path, content)
        };
        result.map_err(|e| VaultError::Filesystem {
            message: format!("Failed to write {}: {e}", path.display()),
            path: path.display().to_string(),
            permission: "write".to_string(),
            code: None,
        })
    }

    async fn write_file_if_absent(
        &self,
        path: &Path,
        content: &[u8],
        mode: u32,
    ) -> Result<bool, VaultError> {
        publish_local_file(path, content, mode, false, self.dangerously_skip_acl_check)
    }

    async fn publish_recovered_entry(
        &self,
        path: &Path,
        content: &[u8],
        backup_directory: &Path,
    ) -> Result<bool, VaultError> {
        publish_local_file_from(
            path,
            content,
            0o600,
            false,
            self.dangerously_skip_acl_check,
            Some(backup_directory),
        )
    }

    async fn file_exists(&self, path: &Path) -> Result<bool, VaultError> {
        // `Path::exists()` swallows every error (including EACCES) and
        // reports `false`, which would let a permission failure masquerade
        // as "does not exist" for callers (like FileBackend::retrieve) that
        // rely on this to distinguish the two. Use `symlink_metadata` so
        // only a genuine ENOENT-equivalent maps to `Ok(false)`.
        match std::fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(VaultError::Filesystem {
                message: format!("Failed to check existence of {}: {e}", path.display()),
                path: path.display().to_string(),
                permission: "read".to_string(),
                code: io_error_code(&e),
            }),
        }
    }

    async fn canonicalize_path(&self, path: &Path) -> Result<Option<PathBuf>, VaultError> {
        match std::fs::canonicalize(path) {
            Ok(resolved) => Ok(Some(resolved)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Some(path.to_path_buf())),
            Err(e) => Err(VaultError::Filesystem {
                message: format!("Failed to resolve {}: {e}", path.display()),
                path: path.display().to_string(),
                permission: "read".to_string(),
                // Recovery uses the name limit to verify absence in the parent inventory.
                code: io_error_code(&e),
            }),
        }
    }

    async fn delete_file(&self, path: &Path) -> Result<(), VaultError> {
        std::fs::remove_file(path).map_err(|e| VaultError::Filesystem {
            message: format!("Failed to delete {}: {e}", path.display()),
            path: path.display().to_string(),
            permission: "write".to_string(),
            code: io_error_code(&e),
        })
    }

    // `std::fs::rename` replaces an existing `to` on every platform Rust
    // supports it on — including Windows, via `MoveFileExW`/
    // `SetFileInformationByHandle` — per its own documented contract
    // ("Renames a file or directory to a new name, replacing the original
    // file if `to` already exists", https://doc.rust-lang.org/std/fs/fn.rename.html).
    // The historical Windows footgun in this area (rust-lang/rust#31301) was
    // specifically about renaming one *directory* over another, not the
    // plain-file replace this call always performs (`keys.enc.<suffix>.tmp`
    // over `keys.enc`), so no platform-specific fallback is needed here.
    async fn rename_file(&self, from: &Path, to: &Path) -> Result<(), VaultError> {
        std::fs::rename(from, to).map_err(|e| VaultError::Filesystem {
            message: format!(
                "Failed to rename {} to {}: {e}",
                from.display(),
                to.display()
            ),
            path: to.display().to_string(),
            permission: "write".to_string(),
            code: None,
        })
    }

    async fn list_dir(&self, path: &Path) -> Result<Vec<String>, VaultError> {
        let entries = match std::fs::read_dir(path) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(list_directory_error(path, &e)),
        };
        let mut names = Vec::new();
        for entry in entries {
            // A failed entry read means the enumeration is incomplete. Callers
            // that derive inventories from names must not mistake it for absence.
            let entry = entry.map_err(|e| list_directory_error(path, &e))?;
            // An unaddressable name makes an inventory incomplete.
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| VaultError::Filesystem {
                    message: format!(
                        "Directory contains a non-UTF-8 filename: {}",
                        path.display()
                    ),
                    path: path.display().to_string(),
                    permission: "read".into(),
                    code: Some("EINVAL".into()),
                })?;
            names.push(name);
        }
        Ok(names)
    }

    /// Fold names to ASCII lowercase and keep regular files, following links.
    /// A candidate whose resolution fails for any reason other than absence
    /// is kept, so the caller observes and reports that failure when it
    /// opens the record instead of losing the entry from its inventory.
    async fn list_dir_for_lowercase_lookup(
        &self,
        path: &Path,
        include: Box<dyn for<'name> Fn(&'name str) -> bool + Send + Sync>,
    ) -> Result<Vec<String>, VaultError> {
        let mut names = std::collections::BTreeSet::new();
        for name in self.list_dir(path).await? {
            let canonical = name.to_ascii_lowercase();
            // Unrelated links must not participate in record lookup or its failure modes.
            if !include(&canonical) {
                continue;
            }
            // Probe the spelling the backend opens. An uppercase name on a
            // case-sensitive volume and a dangling link are unreachable.
            match std::fs::metadata(path.join(&canonical)) {
                Ok(metadata) if metadata.is_file() => {
                    names.insert(canonical);
                }
                Ok(_) => (),
                Err(error) if unreachable_file_alias(&error) => (),
                Err(_) => {
                    names.insert(canonical);
                }
            }
        }
        Ok(names.into_iter().collect())
    }

    /// Acquire the trust-manifest lock shared with the TypeScript and WASM
    /// hosts. The locked directory identifies where the caller may publish.
    async fn lock_trust_manifest(
        &self,
        path: &Path,
        nonce: &str,
    ) -> Result<(PathBuf, Box<dyn Send>), VaultError> {
        let (directory, guard) = trust_lock::acquire(path, nonce).await?;
        Ok((directory, Box::new(guard)))
    }

    async fn lock_file_store(
        &self,
        directory: &Path,
        wait: bool,
    ) -> Result<Option<Box<dyn vaultkeeper_core::backend::FileStoreGuard>>, VaultError> {
        let directory = directory.to_owned();
        let guard = tokio::task::spawn_blocking(move || {
            let error = |source: std::io::Error| VaultError::Filesystem {
                message: format!(
                    "Failed to lock file store {}: {source}",
                    directory.display()
                ),
                path: directory.display().to_string(),
                permission: if wait { "write" } else { "lock" }.into(),
                code: io_error_code(&source),
            };
            create_dir_all_secure(&directory).map_err(error)?;
            PublicationLock::acquire_file_store(&directory, wait, error)
        })
        .await
        .map_err(|error| VaultError::Other(format!("File store lock failed: {error}")))??;
        Ok(Some(Box::new(guard)))
    }

    /// Claim the key-state lock file `path` with `content` as its marker.
    ///
    /// Where the filesystem supports hard links, the marker is written to a
    /// private temp sibling first and then linked into place: `link` fails
    /// with `EEXIST` when the lock is held, and a lock file never exists
    /// without its marker, even if this process is killed mid-acquisition.
    /// Otherwise `create_new(true)` (`O_EXCL` on Unix, `CREATE_NEW` on
    /// Windows) claims it and the marker is written afterwards; a lock left
    /// empty that way is reclaimed by its modification time (see
    /// [`HostPlatform::file_modified_ms`]). The parent directory is created
    /// owner-only and the lock file is created with mode `0600`. A competing
    /// creator receives the typed contention signal.
    async fn try_create_lock_file(&self, path: &Path, content: &[u8]) -> Result<(), VaultError> {
        if let Some(parent) = path.parent() {
            create_dir_all_secure(parent).map_err(|e| VaultError::Filesystem {
                message: format!("Failed to create directory {}: {e}", parent.display()),
                path: parent.display().to_string(),
                permission: "lock".to_string(),
                code: None,
            })?;
        }

        let contention = || VaultError::Filesystem {
            message: format!("Lock contention: {} is already held", path.display()),
            path: path.display().to_string(),
            permission: "lock".to_string(),
            code: Some("EEXIST".to_string()),
        };

        match link_lock_file(path, content) {
            Some(Ok(())) => return Ok(()),
            Some(Err(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(contention());
            }
            // Hard links unavailable here: fall back to an exclusive create.
            Some(Err(_)) | None => {}
        }

        let file = match owner_only_create_new().open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(contention());
            }
            Err(e) => {
                return Err(VaultError::Filesystem {
                    message: format!("Failed to create lock file {}: {e}", path.display()),
                    path: path.display().to_string(),
                    permission: "lock".to_string(),
                    code: None,
                });
            }
        };

        write_lock_file_contents(path, file, content)
    }

    /// The modification time of `path` from its own metadata (never
    /// following a symbolic link), in milliseconds since the Unix epoch.
    /// `Ok(None)` for anything other than a regular file, so the key-state
    /// lock's sweep never reads through a link or blocks on a FIFO.
    async fn file_modified_ms(&self, path: &Path) -> Result<Option<u64>, VaultError> {
        let modified = match std::fs::symlink_metadata(path).and_then(|meta| {
            if meta.is_file() {
                meta.modified().map(Some)
            } else {
                Ok(None)
            }
        }) {
            Ok(Some(modified)) => modified,
            Ok(None) => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(VaultError::Filesystem {
                    message: format!(
                        "Failed to read the modification time of {}: {e}",
                        path.display()
                    ),
                    path: path.display().to_string(),
                    permission: "read".to_string(),
                    code: None,
                });
            }
        };
        Ok(modified
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|since| u64::try_from(since.as_millis()).ok()))
    }

    /// Query the published target without opening it for data reads.
    async fn file_fingerprint(&self, path: &Path) -> Result<FileFingerprintStatus, VaultError> {
        // Hard links leave the cached identity unchanged. Inspect the count
        // with the fingerprint before allowing the core to reuse cached keys.
        let sample = || {
            #[cfg(windows)]
            {
                windows::file_fingerprint(path)
            }
            #[cfg(unix)]
            {
                file_fingerprint(path)
            }
            #[cfg(not(any(unix, windows)))]
            {
                Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "file identity is not supported on this platform",
                ))
            }
        };
        let result = match sample() {
            Ok((_, true)) => {
                let parent = publication_parent(path);
                let lock = parent.join(".vkl");
                after_publication_settles(
                    parent,
                    |e| settle_lock_error(path, &lock, e),
                    || Ok(sample()),
                )?
            }
            result => result,
        };
        match result {
            Ok((_, true)) => Err(hard_linked_file_error(path)),
            Ok((metadata, false)) => Ok(FileFingerprintStatus::Present(metadata)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Ok(FileFingerprintStatus::Absent)
            }
            Err(err) => Err(VaultError::Filesystem {
                message: format!("Could not read file metadata: {err}"),
                path: path.display().to_string(),
                permission: "read".into(),
                code: if err.kind() == std::io::ErrorKind::Unsupported {
                    Some("ENOTSUP".into())
                } else {
                    io_error_code(&err)
                },
            }),
        }
    }

    /// `std::fs::rename` is atomic and fails when `from` is missing.
    fn supports_atomic_rename(&self) -> bool {
        true
    }

    /// Take a non-blocking OS exclusive lock on `path` with std's
    /// `File::try_lock` (`flock` on Unix, `LockFileEx` on Windows), the same
    /// primitive the native `.token-admission.lock` uses. Each call opens
    /// its own file handle, so two calls in one process exclude each other
    /// as two processes do, and the OS releases the lock when the returned
    /// guard (the open file) is dropped or the process exits.
    ///
    /// The lock file is created owner-only (`0600`, restored on the open
    /// handle when the umask strips it) beside its parent, which is created
    /// owner-only if missing, is never deleted, and is never opened through
    /// a symbolic link (on Windows, through any reparse point). A filesystem
    /// without this kind of lock reports `LockingNotSupported`, so the
    /// caller falls back to the `keys.enc.lock` marker protocol alone, as
    /// before this lock existed; any other failure, `ENOLCK` included, is
    /// returned and fails the write closed.
    async fn try_lock_exclusive(&self, path: &Path) -> Result<Option<Box<dyn Send>>, VaultError> {
        let failure = |action: &str, e: &std::io::Error| VaultError::Filesystem {
            message: format!("Failed to {action} the lock file {}: {e}", path.display()),
            path: path.display().to_string(),
            permission: "lock".to_string(),
            code: None,
        };
        if let Some(parent) = path.parent() {
            create_dir_all_secure(parent).map_err(|e| VaultError::Filesystem {
                message: format!("Failed to create directory {}: {e}", parent.display()),
                path: parent.display().to_string(),
                permission: "lock".to_string(),
                code: None,
            })?;
        }
        let file = open_os_lock_file(path).map_err(|e| failure("open", &e))?;
        let metadata = file.metadata().map_err(|e| failure("inspect", &e))?;
        if !metadata.is_file() {
            return Err(VaultError::Filesystem {
                message: format!("The lock file {} is not a regular file", path.display()),
                path: path.display().to_string(),
                permission: "lock".to_string(),
                code: None,
            });
        }
        // `open` applies the process umask to the requested `0600`: under a
        // umask such as `0277` the file would be created `0400` and every
        // later read-write open of it would fail, wedging every native
        // key-state write. Restore owner read-write on the open handle.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o777 != 0o600 {
                apply_staging_mode(&file, 0o600).map_err(|e| failure("set permissions on", &e))?;
            }
        }
        match file.try_lock() {
            Ok(()) => Ok(Some(Box::new(file))),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(e)) => Err(classify_os_lock_failure(path, &e)),
        }
    }
    fn platform(&self) -> Platform {
        if cfg!(target_os = "macos") {
            Platform::Darwin
        } else if cfg!(target_os = "windows") {
            Platform::Windows
        } else {
            Platform::Linux
        }
    }

    fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    fn legacy_file_store_dir(&self) -> Option<&Path> {
        self.legacy_file_store_dir.as_deref()
    }
}

/// Open (creating if missing) the OS lock file for
/// [`NativeHostPlatform::try_lock_exclusive`], never through a symbolic link
/// (or, on Windows, any reparse point).
///
/// On Unix a file that exists without owner read-write access (created
/// under a restrictive umask, or by another writer that has not yet
/// restored its mode) cannot be opened read-write. It is then opened
/// read-only, or write-only, which `flock` accepts as well, and the caller
/// restores `0600` on that handle.
fn open_os_lock_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: open a symbolic link or junction
        // itself, which the caller's regular-file check then refuses.
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    match options.open(path) {
        #[cfg(unix)]
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            use std::os::unix::fs::OpenOptionsExt;
            let reopen = |read: bool| {
                std::fs::OpenOptions::new()
                    .read(read)
                    .write(!read)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(path)
            };
            reopen(true).or_else(|_| reopen(false)).map_err(|_| error)
        }
        result => result,
    }
}

/// Distinguish unsupported locks, which permit fallback, from failures that must stop the write.
fn classify_os_lock_failure(path: &Path, error: &std::io::Error) -> VaultError {
    if os_lock_unsupported(error) {
        return VaultError::LockingNotSupported {
            message: format!(
                "The filesystem holding {} does not support OS file locks: {error}",
                path.display()
            ),
        };
    }
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::ENOLCK) {
        return VaultError::Filesystem {
            message: format!(
                "The filesystem holding the vault refused an OS lock at {}: {error}. An NFS lock service may not be running, or the lock table may be full. Start the lock service (rpc.statd / lockd), mount with local locks only if a single machine writes the vault, or keep the vault on a local disk.",
                path.display()
            ),
            path: path.display().to_string(),
            permission: "lock".to_string(),
            code: Some("ENOLCK".to_string()),
        };
    }
    VaultError::Filesystem {
        message: format!("Failed to lock the lock file {}: {error}", path.display()),
        path: path.display().to_string(),
        permission: "lock".to_string(),
        code: None,
    }
}

/// Whether a failed OS file lock means the filesystem or platform has no
/// such lock (some network and FUSE filesystems), rather than a genuine
/// failure.
///
/// `ENOLCK` is deliberately not included: it also reports a transient
/// shortage (a full kernel lock table, an unreachable NFS lock manager), and
/// silently dropping a native writer to the marker protocol alone then would
/// lose the OS lock's guarantee. It fails the write instead.
fn os_lock_unsupported(error: &std::io::Error) -> bool {
    if error.kind() == std::io::ErrorKind::Unsupported {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(
            error.raw_os_error(),
            Some(code) if code == libc::EOPNOTSUPP || code == libc::ENOTSUP || code == libc::ENOSYS
        )
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// `OpenOptions` that create a new file exclusively, owner-only (`0600`) on
/// Unix from the moment it exists.
fn owner_only_create_new() -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// Publish the lock file `path` holding `content` atomically: write a
/// private temp sibling, then hard-link it to `path` (which fails with
/// `AlreadyExists` when the lock is held), then remove the temp name.
/// Returns `None` when the temp file cannot be prepared, so the caller falls
/// back to an exclusive create.
fn link_lock_file(path: &Path, content: &[u8]) -> Option<std::io::Result<()>> {
    use std::io::Write;

    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).ok()?;
    let suffix: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let mut name = path.file_name()?.to_os_string();
    name.push(format!(".{suffix}.tmp"));
    let staged = path.with_file_name(name);

    // A restrictive umask strips owner read from the creation mode; restore
    // 0o600 so the writer can re-read its own marker.
    let written = owner_only_create_new().open(&staged).and_then(|mut file| {
        #[cfg(unix)]
        apply_staging_mode(&file, 0o600)?;
        file.write_all(content)
    });
    if written.is_err() {
        let _ = std::fs::remove_file(&staged);
        return None;
    }
    let linked = std::fs::hard_link(&staged, path);
    let _ = std::fs::remove_file(&staged);
    Some(linked)
}

/// Write `content` to an already-`create_new`-opened lock `file` at `path`,
/// setting owner-only permissions on success.
///
/// Split out of [`NativeHostPlatform::try_create_lock_file`] so the
/// write-failure cleanup path below is directly unit-testable (see
/// `try_create_lock_file_cleans_up_the_lock_file_when_the_write_fails`)
/// without needing to force a real `O_EXCL` create to be immediately
/// followed by a real write failure (disk full, quota, etc.) end-to-end.
fn write_lock_file_contents(
    path: &Path,
    mut file: std::fs::File,
    content: &[u8],
) -> Result<(), VaultError> {
    use std::io::Write;

    if let Err(e) = file.write_all(content) {
        // The caller's `create_new` already succeeded, so an empty (or
        // partially written) lock file now exists at `path`. Leaving it
        // behind on this error path would create a permanent phantom
        // lock: every future acquirer sees the path occupied and treats
        // it as genuine contention, with no marker content for
        // `take_over_if_stale` (in `vaultkeeper-core`) to ever recognize
        // as its own stale format — it would sit there forever. Clean it
        // up before returning the write failure. Best-effort: if the
        // delete itself also fails (e.g. the same disk-full condition
        // that caused the write to fail), there is nothing more this
        // function can do about it — the write error is still the one
        // that matters to the caller.
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(VaultError::Filesystem {
            message: format!("Failed to write lock file {}: {e}", path.display()),
            path: path.display().to_string(),
            permission: "lock".to_string(),
            code: None,
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Best-effort — a permission-setting failure on an already
        // successfully created/written lock file is not itself a
        // reason to fail lock acquisition.
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use vaultkeeper_core::SecretValue;

    #[test]
    fn same_dir_matches_alternate_spellings_of_one_directory() {
        let dir = tempfile::TempDir::new().unwrap();
        let real = dir.path().join("vaultkeeper");
        std::fs::create_dir(&real).unwrap();
        let mut trailing = real.clone().into_os_string();
        trailing.push("/");
        assert!(same_dir(&real, Path::new(&trailing)));
        assert!(same_dir(&real, &dir.path().join(".").join("vaultkeeper")));
        #[cfg(unix)]
        {
            let alias = dir.path().join("alias");
            std::os::unix::fs::symlink(&real, &alias).unwrap();
            assert!(same_dir(&real, &alias));
        }
        assert!(!same_dir(&real, dir.path()));
        // A directory that doesn't exist yet still compares by its path.
        let missing = dir.path().join("missing");
        assert!(same_dir(&missing, &dir.path().join(".").join("missing")));
        // ...unless its spelling contains `..`, which is never collapsed
        // lexically (Windows `absolute` would), in either argument position.
        let dotted = dir.path().join("other").join("..").join("missing");
        assert!(!same_dir(&missing, &dotted));
        assert!(!same_dir(&dotted, &missing));
        assert!(!same_dir(&dotted, &dotted));
        // An existing `..` spelling is resolved by the kernel and still matches.
        let existing_dotted = real.join("..").join("vaultkeeper");
        assert!(same_dir(&real, &existing_dotted));
    }

    /// A config directory that doesn't exist yet is still matched through a
    /// symlinked parent: `~/.config` -> `~/cfg` makes `~/cfg/vaultkeeper` the
    /// machine default, while a `..` in the missing tail never matches.
    #[cfg(unix)]
    #[test]
    fn same_dir_follows_symlinked_parent_of_missing_config_dir() {
        let home = tempfile::TempDir::new().unwrap();
        let cfg = home.path().join("cfg");
        std::fs::create_dir(&cfg).unwrap();
        std::os::unix::fs::symlink(&cfg, home.path().join(".config")).unwrap();
        let default = home.path().join(".config").join("vaultkeeper");

        assert!(same_dir(&cfg.join("vaultkeeper"), &default));
        assert!(same_dir(&default, &cfg.join("vaultkeeper")));
        assert!(!same_dir(
            &cfg.join("missing").join("..").join("vaultkeeper"),
            &default
        ));
        assert!(!same_dir(
            &home.path().join("other").join("vaultkeeper"),
            &default
        ));
    }

    /// The machine-default config dir is the only location that keeps the
    /// legacy fallback, so a host built for it must offer the legacy store.
    #[test]
    fn platform_default_config_dir_has_legacy_home_store() {
        let host = NativeHostPlatform::new(NativeHostPlatform::platform_default_config_dir());

        assert_eq!(
            host.legacy_file_store_dir(),
            resolve_home_dir()
                .map(|home| home.join(".vaultkeeper").join("file"))
                .as_deref()
        );
        if resolve_home_dir().is_some() {
            assert!(host.legacy_file_store_dir().is_some());
        }
    }

    /// A caller-selected config directory is an isolation boundary and must
    /// never enroll the account's retired home store for deletion.
    #[test]
    fn isolated_config_dir_has_no_legacy_home_store() {
        let config_dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(config_dir.path().to_path_buf());

        assert!(host.legacy_file_store_dir().is_none());
    }

    /// The Unix account fallback must identify a real home, never the shared
    /// temporary directory formerly used when HOME was absent.
    #[cfg(unix)]
    #[test]
    fn unix_account_home_is_not_the_shared_tmp_fallback() {
        // A uid without a passwd entry (common in minimal containers) yields
        // `None`, which is itself the safe outcome; only `/tmp` is forbidden.
        let legacy_dir = unix_account_home_dir().map(|home| home.join(".vaultkeeper").join("file"));
        assert_ne!(
            legacy_dir,
            Some(PathBuf::from("/tmp").join(".vaultkeeper").join("file"))
        );
    }

    /// Overlapping first-use commits must keep the target selected by their
    /// locks even if the original config alias changes while one is queued.
    #[cfg(unix)]
    #[tokio::test]
    async fn first_use_keeps_its_manifest_directory_when_config_alias_is_retargeted() {
        use std::future::{Future, poll_fn};
        use std::os::unix::fs::symlink;
        use std::task::Poll;
        use vaultkeeper_core::identity::manifest::{is_trusted, load_manifest};
        use vaultkeeper_core::identity::trust::verify_trust_pending;

        let root = tempfile::tempdir().unwrap();
        let original = root.path().join("original");
        let replacement = root.path().join("replacement");
        let alias = root.path().join("config");
        let next_alias = root.path().join("next-config");
        fs::create_dir(&original).unwrap();
        fs::create_dir(&replacement).unwrap();
        symlink(&original, &alias).unwrap();
        symlink(&replacement, &next_alias).unwrap();
        let alias_host = NativeHostPlatform::new(alias.clone());
        let original_host = NativeHostPlatform::new(original.clone());
        let replacement_host = NativeHostPlatform::new(replacement);

        let first = root.path().join("first-app");
        let second = root.path().join("second-app");
        fs::write(&first, b"first executable").unwrap();
        fs::write(&second, b"second executable").unwrap();
        let first_path = first.to_str().unwrap();
        let second_path = second.to_str().unwrap();
        let first = verify_trust_pending(&alias_host, first_path, None)
            .await
            .unwrap();
        let second = verify_trust_pending(&replacement_host, second_path, None)
            .await
            .unwrap();

        let original_lock = original_host
            .lock_trust_manifest(
                &original.join("trust-manifest.json.lock"),
                "00000000-0000-4000-8000-000000000001",
            )
            .await
            .unwrap();
        let mut first_commit = std::pin::pin!(first.commit(&alias_host));
        poll_fn(|cx| {
            // The native lock stages its candidate before yielding to wait.
            assert!(first_commit.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        fs::rename(next_alias, alias).unwrap();
        second.commit(&replacement_host).await.unwrap();
        drop(original_lock);
        first_commit.await.unwrap();

        let first_manifest = load_manifest(&original_host).await.unwrap();
        let second_manifest = load_manifest(&replacement_host).await.unwrap();
        assert_eq!(first_manifest.len(), 1);
        assert!(is_trusted(
            &first_manifest,
            first_path,
            &first.identity.hash
        ));
        assert_eq!(second_manifest.len(), 1);
        assert!(is_trusted(
            &second_manifest,
            second_path,
            &second.identity.hash
        ));
        assert_eq!(fs::read_dir(original).unwrap().count(), 1);
    }

    /// Ordinary persistence can recover from a missing link primitive.
    /// A write-permission failure must still propagate to the caller.
    #[test]
    fn hard_link_unavailability_preserves_permission_errors() {
        use std::io::{Error, ErrorKind};

        assert!(hard_link_unavailable(&Error::from(ErrorKind::Unsupported)));
        assert!(!hard_link_unavailable(&Error::from(
            ErrorKind::PermissionDenied
        )));
        #[cfg(unix)]
        {
            assert!(hard_link_unavailable(&Error::from_raw_os_error(
                libc::EPERM
            )));
            assert!(!hard_link_unavailable(&Error::from_raw_os_error(
                libc::EACCES
            )));
        }
        #[cfg(windows)]
        {
            assert!(hard_link_unavailable(&Error::from_raw_os_error(1)));
            assert!(hard_link_unavailable(&Error::from_raw_os_error(50)));
            assert!(!hard_link_unavailable(&Error::from_raw_os_error(5)));
        }
    }

    /// Native publication stages have a dedicated namespace that cannot be
    /// mistaken for persistent key material or the publication lock itself,
    /// including on case-insensitive filesystems.
    #[test]
    fn publication_stage_names_do_not_alias_protocol_entries() {
        for ticket in 0..PUBLICATION_STAGE_NAMES {
            let name = publication_stage_name(ticket);
            assert_eq!(name.len(), ".v00".len());
            assert!(name.starts_with(".v"));
            for reserved in [".key", ".k.r", ".vkl"] {
                assert!(!name.eq_ignore_ascii_case(reserved));
            }
        }
    }

    /// Link and fallback publishers use the same lock. A link cannot expose
    /// a second name while an earlier fallback writer is still committing.
    #[test]
    fn a_linker_waits_for_a_renamer_before_creating_the_destination() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join(".key");
        let lock =
            PublicationLock::acquire(dir.path(), |err| VaultError::Other(err.to_string())).unwrap();
        let linker = {
            let key = key.clone();
            std::thread::spawn(move || publish_local_file(&key, b"linker", 0o600, false, false))
        };
        // A lock stage is evidence that the linker has reached acquisition.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().starts_with(".vkt-"))
        {
            assert!(
                std::time::Instant::now() < deadline,
                "linker did not reach publication"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(!key.exists());
        fs::write(dir.path().join("renamed"), b"renamer").unwrap();
        fs::rename(dir.path().join("renamed"), &key).unwrap();
        drop(lock);

        assert!(!linker.join().unwrap().unwrap());
        assert_eq!(fs::read(&key).unwrap(), b"renamer");
    }

    /// A writer whose link finds the destination present adopts it; while a
    /// renamer that checked before that file appeared still holds `.vkl`, the
    /// file is about to be replaced and must not be read yet.
    #[test]
    fn an_adopter_waits_for_a_pending_rename_before_reading_the_destination() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join(".key");
        fs::write(&key, b"linker").unwrap();
        let lock =
            PublicationLock::acquire(dir.path(), |err| VaultError::Other(err.to_string())).unwrap();
        let adopter = {
            let key = key.clone();
            std::thread::spawn(move || {
                let adopted = publish_local_file(&key, b"adopter", 0o600, false, false);
                (adopted, fs::read(&key))
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(
            !adopter.is_finished(),
            "adopter must wait for the renamer's lock"
        );
        fs::write(dir.path().join("renamed"), b"renamer").unwrap();
        fs::rename(dir.path().join("renamed"), &key).unwrap();
        drop(lock);

        let (adopted, read) = adopter.join().unwrap();
        assert!(!adopted.unwrap());
        assert_eq!(read.unwrap(), b"renamer");
    }

    /// Issue #469, at the host: a key read while a renamer holds `.vkl` must
    /// not return the linker's provisional key. The renamer releases only
    /// after the reader has had ample time to return, so an unsettled read
    /// fails the first assertion; a settled one returns the renamer's key.
    #[test]
    fn a_key_read_waits_for_a_pending_rename_and_returns_the_renamed_key() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join(".key");
        // 1. A renamer finds the key absent and takes `.vkl`.
        let lock =
            PublicationLock::acquire(dir.path(), |err| VaultError::Other(err.to_string())).unwrap();
        // 2. A linker then publishes its key.
        fs::write(&key, b"linker").unwrap();
        // 3. A writer reads the key it is about to seal a record under.
        let (sent, read) = std::sync::mpsc::channel();
        let reader = {
            let key = key.clone();
            std::thread::spawn(move || sent.send(read_settled_file(&key)).unwrap())
        };
        if let Ok(early) = read.recv_timeout(std::time::Duration::from_millis(300)) {
            panic!("key read returned while `.vkl` was held: {early:?}");
        }
        // 4. The rename installs the renamer's key and releases `.vkl`.
        fs::write(dir.path().join("renamed"), b"renamer").unwrap();
        fs::rename(dir.path().join("renamed"), &key).unwrap();
        drop(lock);

        assert_eq!(read.recv().unwrap().unwrap(), b"renamer");
        reader.join().unwrap();
    }

    /// Issue #469 through the no-follow read the file store uses for `.key`
    /// (issue #471): `read_regular_file` must settle exactly as `read_file`
    /// does, or a store would seal under the linker's provisional key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_regular_key_read_waits_for_a_pending_rename_and_returns_the_renamed_key() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join(".key");
        let lock =
            PublicationLock::acquire(dir.path(), |err| VaultError::Other(err.to_string())).unwrap();
        fs::write(&key, b"linker").unwrap();
        let reader = {
            let host = NativeHostPlatform::new(dir.path().to_path_buf());
            let key = key.clone();
            tokio::spawn(async move { host.read_regular_file(&key, 1024).await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !reader.is_finished(),
            "regular key read returned while `.vkl` was held"
        );
        fs::write(dir.path().join("renamed"), b"renamer").unwrap();
        fs::rename(dir.path().join("renamed"), &key).unwrap();
        drop(lock);

        assert_eq!(reader.await.unwrap().unwrap(), b"renamer");
    }

    /// Both an active and an interrupted publisher can expose two names. Only
    /// a file with one remaining name can pass a checked read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn checked_reads_wait_for_publication_cleanup_and_refuse_a_leftover_stage() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join(".keys.wrap");
        let stage = dir.path().join(".interrupted-stage");
        let lock =
            PublicationLock::acquire(dir.path(), |err| VaultError::Other(err.to_string())).unwrap();
        fs::write(&stage, [7u8; 32]).unwrap();
        fs::hard_link(&stage, &key).unwrap();
        let reader = {
            let host = NativeHostPlatform::new(dir.path().to_path_buf());
            let key = key.clone();
            tokio::spawn(async move { host.read_regular_file(&key, 32).await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!reader.is_finished());
        fs::remove_file(&stage).unwrap();
        drop(lock);
        assert_eq!(reader.await.unwrap().unwrap(), [7u8; 32]);

        fs::hard_link(&key, &stage).unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        for result in [
            host.read_regular_file(&key, 32).await,
            host.read_file(&key).await,
        ] {
            let Err(VaultError::Filesystem {
                message,
                path,
                code,
                ..
            }) = result
            else {
                panic!("expected a hard-link refusal, got {result:?}");
            };
            assert_eq!(code.as_deref(), Some("EMLINK"));
            assert_eq!(Path::new(&path), key);
            assert!(message.contains("hard link"), "{message}");
            assert!(message.contains("outside the store"), "{message}");
            let locator = if cfg!(windows) {
                "fsutil hardlink list"
            } else {
                "-samefile"
            };
            assert!(message.contains(locator), "{message}");
            assert!(message.contains("remove the extra"), "{message}");
        }
        assert!(stage.exists());
        fs::remove_file(&stage).unwrap();
        assert_eq!(host.read_regular_file(&key, 32).await.unwrap(), [7u8; 32]);
    }

    #[tokio::test]
    async fn token_state_fingerprint_refuses_a_second_name_for_the_cached_inode() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("keys.enc");
        let extra = dir.path().join("keys.enc.alias");
        fs::write(&state, b"key state").unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let previous = host.file_fingerprint(&state).await.unwrap();
        fs::hard_link(&state, &extra).unwrap();
        let result = host.file_fingerprint(&state).await;
        assert!(
            matches!(result, Err(VaultError::Filesystem { code: Some(code), message, .. })
            if code == "EMLINK" && message.contains("remove the extra"))
        );
        fs::remove_file(&extra).unwrap();
        assert_eq!(host.file_fingerprint(&state).await.unwrap(), previous);
    }

    /// Only key material waits for `.vkl`; other reads in the directory
    /// return at once, so a held lock cannot stall them.
    #[test]
    fn a_non_key_read_does_not_wait_for_a_held_publication_lock() {
        let dir = tempfile::tempdir().unwrap();
        let entry = dir.path().join("entry.enc");
        fs::write(&entry, b"entry").unwrap();
        let _lock =
            PublicationLock::acquire(dir.path(), |err| VaultError::Other(err.to_string())).unwrap();
        let started = std::time::Instant::now();
        assert_eq!(read_settled_file(&entry).unwrap(), b"entry");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    /// With `.vkl` free, a key read returns the current file without waiting,
    /// and a missing key still reports `ENOENT`.
    #[test]
    fn a_key_read_without_a_publication_lock_returns_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join(".key");
        match read_settled_file(&key) {
            Err(VaultError::Filesystem { code, .. }) => assert_eq!(code.as_deref(), Some("ENOENT")),
            other => panic!("expected ENOENT, got {other:?}"),
        }
        fs::write(&key, b"key").unwrap();
        assert_eq!(read_settled_file(&key).unwrap(), b"key");
    }

    /// The reusable settle step runs the caller's read once for a non-key
    /// path, and for a key path discards that read and returns a second one
    /// made after `.vkl` is seen free, so any host read method can be wrapped
    /// with one call.
    #[test]
    fn settle_key_read_rereads_key_files_through_the_given_read() {
        use std::cell::Cell;
        let dir = tempfile::tempdir().unwrap();
        for (name, expected_reads) in [("entry.enc", 1), (".key", 2), ("keys.enc", 2)] {
            let path = dir.path().join(name);
            let reads = Cell::new(0u8);
            let bytes = settle_key_read(&path, || {
                reads.set(reads.get() + 1);
                Ok(vec![reads.get()])
            })
            .unwrap();
            assert_eq!(reads.get(), expected_reads, "{name}");
            assert_eq!(bytes, vec![expected_reads], "{name}");
        }
    }

    /// A failure to take `.vkl` during a settled key read names the lock,
    /// where it can be fixed, not the key file.
    #[test]
    fn a_settle_lock_failure_names_the_publication_lock() {
        let key = Path::new("/store/.key");
        let lock = Path::new("/store/.vkl");
        let error = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        match settle_lock_error(key, lock, error) {
            VaultError::Filesystem {
                message,
                path,
                permission,
                ..
            } => {
                assert_eq!(path, lock.display().to_string());
                assert_eq!(permission, "lock");
                assert!(message.contains("/store/.vkl"), "{message}");
                assert!(message.contains("/store/.key"), "{message}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    /// Issue #469, end to end: a native file-store write that opens a key a
    /// linker published while a renamer held `.vkl` must seal under the key
    /// the renamer installs, so the record stays decryptable after reopening.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_store_racing_a_pending_key_rename_seals_under_the_renamed_key() {
        use std::sync::Arc;
        use vaultkeeper_core::backend::{FileBackend, SecretBackend};

        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().to_path_buf();
        let store = config_dir.join("file");
        create_dir_all_secure(&store).unwrap();
        fs::write(store.join(".keep"), b"").unwrap();
        let open = || FileBackend::new(Arc::new(NativeHostPlatform::new(config_dir.clone())));

        // 1. A renamer finds the key absent and takes `.vkl`.
        let lock =
            PublicationLock::acquire(&store, |err| VaultError::Other(err.to_string())).unwrap();
        // 2. A linker then publishes K_L.
        let key = store.join(".key");
        fs::write(&key, [1u8; 32]).unwrap();
        // 3. A native writer opens the key and seals a record.
        let writer = {
            let backend = open();
            tokio::spawn(async move { backend.store("secret", &"value".into()).await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        // 4. The rename installs K_R and releases `.vkl`.
        fs::write(store.join("renamed"), [2u8; 32]).unwrap();
        fs::rename(store.join("renamed"), &key).unwrap();
        drop(lock);

        writer.await.unwrap().unwrap();
        assert_eq!(fs::read(&key).unwrap(), [2u8; 32]);
        assert_eq!(
            open().retrieve("secret").await.unwrap().as_bytes(),
            b"value"
        );
    }

    /// The native fallback refuses to replace an existing destination.
    #[test]
    fn rename_fallback_never_replaces_an_existing_destination() {
        let dir = tempfile::tempdir().unwrap();
        let (stage, key) = (dir.path().join("stage"), dir.path().join(".key"));
        fs::write(&stage, b"second").unwrap();
        fs::write(&key, b"first").unwrap();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            assert!(!rename_no_replace(&stage, &key).unwrap());
            assert_eq!(fs::read(&key).unwrap(), b"first");
            assert!(stage.exists());
        }
        fs::remove_file(&key).unwrap();
        assert!(rename_no_replace(&stage, &key).unwrap());
        assert_eq!(fs::read(&key).unwrap(), b"second");
    }

    /// Issue #476: the core tells a directory at `keys.enc`/`.keys.wrap`
    /// from other read failures by `EISDIR`. Unix reports it as
    /// `IsADirectory`, Windows as access denied, so both paths must map to
    /// the same code; a missing file still reports `ENOENT`.
    #[tokio::test]
    async fn read_file_reports_eisdir_for_a_directory_and_enoent_for_a_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());

        let subdir = dir.path().join("keys.enc");
        fs::create_dir(&subdir).unwrap();
        let err = host.read_file(&subdir).await.unwrap_err();
        assert!(
            matches!(&err, VaultError::Filesystem { code: Some(code), permission, .. }
                if code == "EISDIR" && permission == "read"),
            "{err:?}"
        );

        let missing = dir.path().join("missing");
        let err = host.read_file(&missing).await.unwrap_err();
        assert!(
            matches!(&err, VaultError::Filesystem { code: Some(code), .. } if code == "ENOENT"),
            "{err:?}"
        );
    }

    /// Regression test for PR #135 review feedback: `file_exists` must map a
    /// genuine "does not exist" (ENOENT) to `Ok(false)`, not lose that
    /// distinction the way `Path::exists()` does.
    #[tokio::test]
    async fn file_exists_returns_false_for_missing_path() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let missing = dir.path().join("does-not-exist");
        assert!(!host.file_exists(&missing).await.unwrap());
    }

    #[tokio::test]
    async fn file_exists_returns_true_for_existing_path() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let present = dir.path().join("present.txt");
        fs::write(&present, b"hi").unwrap();
        assert!(host.file_exists(&present).await.unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_exists_recognizes_dangling_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dangling");
        std::os::unix::fs::symlink("missing", &path).unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        assert!(host.file_exists(&path).await.unwrap());
    }

    /// Regression test for PR #135 review feedback: `Path::exists()`
    /// swallows every error (including EACCES) and reports `false`, which
    /// would let `FileBackend::retrieve()`'s exists-probe misreport a
    /// permission failure as "does not exist". `file_exists` must instead
    /// surface a genuine stat failure (here: an inaccessible parent
    /// directory) as `VaultError::Filesystem`.
    #[cfg(unix)]
    #[tokio::test]
    async fn file_exists_surfaces_filesystem_error_when_probe_is_denied() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let blocked_dir = dir.path().join("blocked");
        fs::create_dir(&blocked_dir).unwrap();
        let entry = blocked_dir.join("secret.enc");
        fs::write(&entry, b"data").unwrap();
        // Remove search permission on the parent so stat'ing the child fails
        // with EACCES rather than ENOENT.
        fs::set_permissions(&blocked_dir, fs::Permissions::from_mode(0o000)).unwrap();

        let result = host.file_exists(&entry).await;
        // Restore permissions unconditionally so the tempdir can be cleaned up.
        fs::set_permissions(&blocked_dir, fs::Permissions::from_mode(0o700)).unwrap();

        match result {
            // Running with elevated privileges (e.g. root in CI) bypasses
            // permission bits entirely, so there's nothing to assert.
            Ok(_) => {}
            Err(VaultError::Filesystem { permission, .. }) => assert_eq!(permission, "read"),
            Err(other) => panic!("expected VaultError::Filesystem, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------
    // Issue #239: `exec` gains `ExecOptions { stdin, env, cwd }`.
    // -----------------------------------------------------------------

    /// `ExecOptions::default()` (all fields `None`) must reproduce the
    /// pre-#239 3-argument `exec(cmd, args, stdin)` behavior exactly (AC1):
    /// no stdin, inherited environment, inherited cwd.
    #[cfg(unix)]
    #[tokio::test]
    async fn exec_with_default_options_behaves_like_pre_239_exec() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let output = host
            .exec("echo", &["hello"], ExecOptions::default())
            .await
            .unwrap();
        assert_eq!(output.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "hello");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exec_respects_cwd_option() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("marker.txt"), b"hi").unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let output = host
            .exec(
                "ls",
                &[],
                ExecOptions {
                    cwd: Some(dir.path()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&output.stdout).contains("marker.txt"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exec_respects_env_option() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let output = host
            .exec(
                "sh",
                &["-c", "echo $VAULTKEEPER_TEST_VAR"],
                ExecOptions {
                    env: Some(&[("VAULTKEEPER_TEST_VAR", "hello-239")]),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "hello-239");
    }

    /// AC7 regression: exec failures must classify as `VaultError::Exec`
    /// (distinct from the `HostFilesystemError`/`VaultError::Filesystem`
    /// contract, which is unchanged by #239) even when a *new* option
    /// (`cwd`) is what caused the failure — spawning with a nonexistent
    /// working directory fails at `Command::spawn`.
    #[cfg(unix)]
    #[tokio::test]
    async fn exec_with_nonexistent_cwd_fails_as_exec_error() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let missing_cwd = dir.path().join("does-not-exist");
        let result = host
            .exec(
                "echo",
                &["hi"],
                ExecOptions {
                    cwd: Some(&missing_cwd),
                    ..Default::default()
                },
            )
            .await;
        match result {
            Err(VaultError::Exec { command, .. }) => assert_eq!(command, "echo"),
            other => panic!("expected VaultError::Exec, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------
    // Issue #255: config/key/secret storage directories must be created
    // 0o700 (owner-only), matching the TS library's
    // `fs.mkdir(dir, { recursive: true, mode: 0o700 })` contract.
    // -----------------------------------------------------------------

    /// AC1 + AC3: a directory implicitly created by `write_file` (via its
    /// parent-directory mkdir step) must end up `0o700` on Unix, not
    /// whatever the umask would otherwise produce (e.g. `0o755`).
    #[cfg(unix)]
    #[tokio::test]
    async fn write_file_creates_missing_parent_dir_as_0700() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let nested = dir.path().join("fresh-config-dir");
        let target = nested.join("keys.enc");

        host.write_file(&target, b"secret", 0o600).await.unwrap();

        let mode = fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "freshly created parent dir must be 0o700");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secure_write_replaces_legacy_inode() {
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let target = dir.path().join("key");
        fs::write(&target, b"old").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o666)).unwrap();
        let mut previous = fs::File::open(&target).unwrap();
        host.write_file(&target, b"replacement", 0o600)
            .await
            .unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"replacement");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let mut bytes = Vec::new();
        previous.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"old");
    }

    /// A symlinked destination (for example a dotfile-managed config.json)
    /// is written through, as a plain open would: the bytes land at the link
    /// target, the link survives, and the staged file is published beside the
    /// target so old descriptors still see only the previous bytes.
    #[cfg(unix)]
    #[tokio::test]
    async fn secure_write_follows_destination_symlinks() {
        use std::io::Read;
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let real_dir = dir.path().join("dotfiles");
        let vault_dir = dir.path().join("vault");
        fs::create_dir(&real_dir).unwrap();
        fs::create_dir(&vault_dir).unwrap();
        let host = NativeHostPlatform::new(vault_dir.clone());

        // Relative link through a second link, both to an existing file.
        let target = real_dir.join("config.json");
        fs::write(&target, b"old").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        let mut previous = fs::File::open(&target).unwrap();
        symlink("../dotfiles/config.json", vault_dir.join("hop")).unwrap();
        let link = vault_dir.join("config.json");
        symlink("hop", &link).unwrap();
        host.write_file(&link, b"replacement", 0o600).await.unwrap();
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&target).unwrap(), b"replacement");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let mut bytes = Vec::new();
        previous.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"old");

        // A dangling link names the file to create.
        let dangling = vault_dir.join("profile.json");
        symlink(real_dir.join("new.json"), &dangling).unwrap();
        host.write_file(&dangling, b"created", 0o600).await.unwrap();
        assert!(
            fs::symlink_metadata(&dangling)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(real_dir.join("new.json")).unwrap(), b"created");

        // No staging entries are left beside either the link or the target.
        let mut names: Vec<_> = fs::read_dir(&vault_dir)
            .unwrap()
            .chain(fs::read_dir(&real_dir).unwrap())
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "config.json",
                "config.json",
                "hop",
                "new.json",
                "profile.json"
            ]
        );

        // A symlink loop still fails rather than spinning.
        let looped = vault_dir.join("loop");
        symlink("loop", &looped).unwrap();
        assert!(matches!(
            host.write_file(&looped, b"x", 0o600).await,
            Err(VaultError::Filesystem { .. })
        ));
    }

    #[cfg(unix)]
    thread_local! {
        /// Impersonate another effective user in [`effective_uid`].
        pub(super) static FAKE_EUID: std::cell::Cell<Option<u32>> =
            const { std::cell::Cell::new(None) };
        /// Report every symlink as owned by this user in [`link_owner`].
        pub(super) static FAKE_LINK_OWNER: std::cell::Cell<Option<u32>> =
            const { std::cell::Cell::new(None) };
    }

    /// Clear the identity fakes when a test ends, even by panicking.
    #[cfg(unix)]
    struct FakeIdsGuard;

    #[cfg(unix)]
    impl Drop for FakeIdsGuard {
        fn drop(&mut self) {
            FAKE_EUID.with(|fake| fake.set(None));
            FAKE_LINK_OWNER.with(|fake| fake.set(None));
        }
    }

    /// Make every symlink look owned by a non-root user other than both the
    /// writer and the owner of the link's directory (the writer, in these
    /// tests), until the [`FakeIdsGuard`] drops.
    #[cfg(unix)]
    fn make_link_foreign() {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        FAKE_LINK_OWNER.with(|fake| fake.set(Some(euid.wrapping_add(1).max(1))));
    }

    /// A chain of exactly 40 links resolves, as it does for the kernel's own
    /// path lookup; a 41st link fails with `ELOOP`.
    #[cfg(unix)]
    #[tokio::test]
    async fn secure_write_follows_exactly_forty_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let target = dir.path().join("target");
        fs::write(&target, b"old").unwrap();
        let mut previous = String::from("target");
        for hop in 1..=41 {
            let name = format!("link{hop}");
            symlink(&previous, dir.path().join(&name)).unwrap();
            previous = name;
        }
        // Linux's kernel agrees on both sides of the boundary. macOS stops
        // at 32 links per lookup, so only the host resolver is checked there.
        #[cfg(target_os = "linux")]
        {
            assert_eq!(fs::read(dir.path().join("link40")).unwrap(), b"old");
            assert_eq!(
                fs::read(dir.path().join("link41"))
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ELOOP)
            );
        }

        host.write_file(&dir.path().join("link40"), b"forty", 0o600)
            .await
            .unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"forty");
        assert!(
            fs::symlink_metadata(dir.path().join("link1"))
                .unwrap()
                .file_type()
                .is_symlink()
        );

        match host
            .write_file(&dir.path().join("link41"), b"forty-one", 0o600)
            .await
        {
            Err(VaultError::Filesystem { message, .. }) => {
                assert!(message.contains("symbolic links"), "{message}");
            }
            other => panic!("expected ELOOP, got {other:?}"),
        }
        assert_eq!(fs::read(&target).unwrap(), b"forty");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 42);
    }

    /// The kernel's third `fs.protected_symlinks` exemption: a link whose
    /// owner also owns its sticky, world-writable directory is followed even
    /// by another user.
    #[cfg(unix)]
    #[tokio::test]
    async fn secure_write_follows_symlink_owned_by_its_directory_owner() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let _guard = FakeIdsGuard;
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
        let victim = dir.path().join("target");
        fs::write(&victim, b"old").unwrap();
        let link = shared.join("config.json");
        symlink(&victim, &link).unwrap();
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        if euid == 0 {
            // Root's own links are always trusted, so give the directory
            // and the link a shared, non-root owner.
            std::os::unix::fs::chown(&shared, Some(4242), Some(4242)).unwrap();
            FAKE_LINK_OWNER.with(|fake| fake.set(Some(4242)));
        } else {
            // The link and directory belong to the real user; write as another.
            FAKE_EUID.with(|fake| fake.set(Some(euid.wrapping_add(1))));
        }
        let host = NativeHostPlatform::new(shared.clone());
        host.write_file(&link, b"followed", 0o600).await.unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"followed");
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    /// Following a destination link in user space must not bypass Linux's
    /// `fs.protected_symlinks`: another user's link planted in a sticky,
    /// world-writable directory must not redirect the write to a victim file.
    #[cfg(unix)]
    #[tokio::test]
    async fn secure_write_refuses_foreign_symlink_in_sticky_shared_dir() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("shared");
        let victim_dir = dir.path().join("victim");
        fs::create_dir(&shared).unwrap();
        fs::create_dir(&victim_dir).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
        let victim = victim_dir.join("important");
        fs::write(&victim, b"keep").unwrap();
        let link = shared.join("config.json");
        symlink(&victim, &link).unwrap();
        let guard = FakeIdsGuard;
        make_link_foreign();
        let host = NativeHostPlatform::new(shared.clone());

        let result = host.write_file(&link, b"clobber", 0o600).await;
        match result {
            Err(VaultError::Filesystem { message, path, .. }) => {
                assert!(message.contains(&link.display().to_string()), "{message}");
                assert_eq!(path, link.display().to_string());
            }
            other => panic!("expected a filesystem error, got {other:?}"),
        }
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_dir(&shared).unwrap().count(), 1);
        assert_eq!(fs::read_dir(&victim_dir).unwrap().count(), 1);

        // Outside a sticky world-writable directory, the link is followed.
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        host.write_file(&link, b"followed", 0o600).await.unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"followed");

        // A link owned by the writer is followed even in a sticky directory.
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
        drop(guard);
        host.write_file(&link, b"own link", 0o600).await.unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"own link");
    }

    #[cfg(unix)]
    #[test]
    fn fsync_rejections_from_unsupporting_filesystems_are_tolerated() {
        for code in [libc::EINVAL, libc::ENOSYS, libc::ENOTSUP, libc::EOPNOTSUPP] {
            assert!(fsync_unsupported(&std::io::Error::from_raw_os_error(code)));
        }
        for code in [libc::EIO, libc::ENOSPC, libc::EDQUOT, libc::EBADF] {
            assert!(!fsync_unsupported(&std::io::Error::from_raw_os_error(code)));
        }
        assert!(!fsync_unsupported(&std::io::Error::other("no errno")));
    }

    #[cfg(windows)]
    #[test]
    fn flush_rejections_from_unsupporting_volumes_are_tolerated() {
        // ERROR_INVALID_FUNCTION and ERROR_NOT_SUPPORTED.
        for code in [1, 50] {
            assert!(fsync_unsupported(&std::io::Error::from_raw_os_error(code)));
        }
        // ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE, ERROR_DISK_FULL.
        for code in [5, 6, 112] {
            assert!(!fsync_unsupported(&std::io::Error::from_raw_os_error(code)));
        }
        assert!(!fsync_unsupported(&std::io::Error::other("no errno")));
    }

    /// `write_file_if_absent` must establish and verify the requested mode
    /// before any key bytes reach the staged inode, even when the umask
    /// strips owner bits from the creation mode.
    #[cfg(unix)]
    #[test]
    fn publish_if_absent_sets_mode_before_writing() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::ExitStatusExt;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().unwrap();
        #[cfg(target_os = "macos")]
        grant_inherited_read(dir.path());
        let mut child = Command::new("/bin/sh")
            .args(["-c", "umask 0277; exec \"$@\"", "vaultkeeper-test"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "host::tests::publish_if_absent_interrupted_child",
            ])
            .env("VAULTKEEPER_TEST_INTERRUPT_DIR", dir.path())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let staging = loop {
            let staging = fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .map(|path| if path.is_dir() { path.join("c") } else { path })
                .find(|path| fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() > 0));
            if staging.is_some()
                || child.try_wait().unwrap().is_some()
                || Instant::now() >= deadline
            {
                break staging;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        child.kill().unwrap();
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
        let staging = staging.expect("child must pause after writing staged bytes");
        let metadata = fs::metadata(&staging).unwrap();
        assert_eq!(metadata.len(), 1024);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        #[cfg(target_os = "macos")]
        assert_eq!(acl_listing(&staging).lines().count(), 1);
        assert!(!dir.path().join("wrap-key").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn publish_if_absent_interrupted_child() {
        let Some(dir) = std::env::var_os("VAULTKEEPER_TEST_INTERRUPT_DIR").map(PathBuf::from)
        else {
            return;
        };
        let host = NativeHostPlatform::new(dir.clone());
        host.write_file_if_absent(&dir.join("wrap-key"), &[1; 16 * 1024], 0o600)
            .await
            .unwrap();
    }

    /// The staging name must fit wherever a short key filename does: a
    /// storage directory with only 16 bytes to spare under `PATH_MAX` worked
    /// before staging was introduced and must keep working.
    #[cfg(unix)]
    #[tokio::test]
    async fn secure_write_fits_long_storage_paths() {
        let dir = tempfile::tempdir().unwrap();
        // Budget with the kernel's spelling of the parent. On macOS the
        // stage has exactly the same budget as the four-byte key name.
        let stage_bytes = if cfg!(target_os = "macos") { 4 } else { 16 };
        let budget = usize::try_from(libc::PATH_MAX).unwrap() - 1 - 1 - stage_bytes;
        let mut storage = fs::canonicalize(dir.path()).unwrap();
        while storage.as_os_str().len() < budget {
            let remaining = budget - storage.as_os_str().len() - 1;
            storage.push("d".repeat(remaining.clamp(1, 200)));
        }
        assert_eq!(storage.as_os_str().len(), budget);
        fs::create_dir_all(&storage).unwrap();
        let host = NativeHostPlatform::new(storage.clone());
        let key = storage.join(".key");
        host.write_file(&key, &[7; 32], 0o600).await.unwrap();
        assert_eq!(fs::read(&key).unwrap(), [7; 32]);
        assert_eq!(fs::read_dir(&storage).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn secure_write_cleans_up_after_write_failure() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        for umask in ["000", "0777"] {
            let dir = tempfile::tempdir().unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
            let child = Command::new("/bin/sh")
                .args([
                    "-c",
                    "umask \"$1\"; shift; ulimit -c 0; ulimit -f 1 || exit; trap \"$1\" XFSZ; shift; exec \"$@\"",
                    "vaultkeeper-test",
                    umask,
                    "",
                ])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", "host::tests::secure_write_limited_child"])
                .env("VAULTKEEPER_TEST_WRITE_DIR", dir.path())
                .output()
                .unwrap();
            assert!(child.status.success(), "{child:?}");

            let existing = dir.path().join("existing-key");
            assert_eq!(fs::read(&existing).unwrap(), b"old fixture");
            assert_eq!(
                fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert!(!dir.path().join("missing-key").exists());

            let staging: Vec<_> = fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| *path != existing)
                .collect();
            assert_eq!(staging.len(), 0);
        }
    }

    /// Prove the fixture has an effective read grant despite an owner-only mode.
    #[cfg(target_os = "macos")]
    fn grant_inherited_read(dir: &Path) {
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            std::process::Command::new("/bin/chmod")
                .args(["+a", "everyone allow read,file_inherit,directory_inherit"])
                .arg(dir)
                .status()
                .unwrap()
                .success()
        );
        let probe = dir.join("acl-probe");
        fs::write(&probe, []).unwrap();
        fs::set_permissions(&probe, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(acl_listing(&probe).contains("everyone inherited allow read"));
        fs::remove_file(probe).unwrap();
    }

    /// Inspect ACL entries separately from the file's Unix mode bits.
    #[cfg(target_os = "macos")]
    fn acl_listing(path: &Path) -> String {
        let output = std::process::Command::new("/bin/ls")
            .arg("-led")
            .arg(path)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// Publishing a key within an inheriting directory must preserve owner-only access.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn secure_write_excludes_inherited_read_acl() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        grant_inherited_read(dir.path());
        let parent_acl = acl_listing(dir.path());
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let target = dir.path().join("key");
        host.write_file(&target, &[1; 32], 0o600).await.unwrap();
        assert_eq!(fs::read(&target).unwrap(), [1; 32]);
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let acl = acl_listing(&target);
        assert_eq!(acl.lines().count(), 1, "unexpected ACL: {acl}");
        assert!(
            acl_listing(dir.path())
                .lines()
                .skip(1)
                .eq(parent_acl.lines().skip(1))
        );
        assert_eq!(
            fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    /// Keys created without replacement (the file-store master key and the
    /// wrapping key) must be as free of inherited grants as replaced ones.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn exclusive_publication_excludes_inherited_read_acl() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        grant_inherited_read(dir.path());
        let parent_acl = acl_listing(dir.path());
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let linked = dir.path().join(".key");
        assert!(
            host.publish_file_if_absent(&linked, &[1; 32])
                .await
                .unwrap()
        );
        let exclusive = dir.path().join(".keys.wrap");
        assert!(
            host.write_file_if_absent(&exclusive, &[1; 32], 0o600)
                .await
                .unwrap()
        );
        for published in [&linked, &exclusive] {
            assert_eq!(fs::read(published).unwrap(), [1; 32]);
            assert_eq!(
                fs::metadata(published).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let acl = acl_listing(published);
            assert_eq!(acl.lines().count(), 1, "unexpected ACL: {acl}");
        }
        assert!(
            acl_listing(dir.path())
                .lines()
                .skip(1)
                .eq(parent_acl.lines().skip(1))
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    /// An interrupted write must leave any partial staging inode private and
    /// must not replace the previously published key.
    #[cfg(unix)]
    #[test]
    fn secure_write_interrupted_after_partial_write() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::ExitStatusExt;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("existing-key");
        fs::write(&existing, b"old fixture").unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o600)).unwrap();
        #[cfg(target_os = "macos")]
        grant_inherited_read(dir.path());
        let mut child = Command::new("/bin/sh")
            .args(["-c", "umask 000; exec \"$@\"", "vaultkeeper-test"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "host::tests::secure_write_interrupted_child"])
            .env("VAULTKEEPER_TEST_INTERRUPT_DIR", dir.path())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let staging = loop {
            let staging = fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .map(|path| if path.is_dir() { path.join("c") } else { path })
                .find(|path| *path != existing && fs::metadata(path).is_ok_and(|m| m.len() > 0));
            if let Some(path) = staging {
                break Some(path);
            }
            if child.try_wait().unwrap().is_some() || Instant::now() >= deadline {
                break None;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        child.kill().unwrap();
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
        let staging = staging.expect("child must pause after writing staged bytes");
        let metadata = fs::metadata(&staging).unwrap();
        assert_eq!(metadata.len(), 1024);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        #[cfg(target_os = "macos")]
        {
            let acl = acl_listing(&staging);
            assert_eq!(acl.lines().count(), 1, "unexpected ACL: {acl}");
        }
        assert_eq!(fs::read(&existing).unwrap(), b"old fixture");
        assert_eq!(
            fs::metadata(existing).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secure_write_interrupted_child() {
        let Some(dir) = std::env::var_os("VAULTKEEPER_TEST_INTERRUPT_DIR").map(PathBuf::from)
        else {
            return;
        };
        let host = NativeHostPlatform::new(dir.clone());
        host.write_file(&dir.join("existing-key"), &[1; 16 * 1024], 0o600)
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secure_write_limited_child() {
        let Some(dir) = std::env::var_os("VAULTKEEPER_TEST_WRITE_DIR").map(PathBuf::from) else {
            return;
        };
        let host = NativeHostPlatform::new(dir.clone());
        let existing = dir.join("existing-key");
        host.write_file(&existing, b"old fixture", 0o600)
            .await
            .unwrap();
        for path in [dir.join("missing-key"), existing] {
            assert!(matches!(
                host.write_file(&path, &[1; 16 * 1024], 0o600).await,
                Err(VaultError::Filesystem { permission, .. }) if permission == "write"
            ));
        }
    }

    /// AC2: an already-existing directory with broader permissions must be
    /// left untouched by `write_file` — no chmod-on-startup surprise for a
    /// directory an operator deliberately made more permissive.
    ///
    /// With the atomic `DirBuilder`-based implementation, this exercises the
    /// `AlreadyExists` branch of `create_dir_all_secure` directly (there is
    /// no longer a separate `exists()` pre-check to short-circuit through),
    /// so it genuinely proves the guard, not just an early return.
    #[cfg(unix)]
    #[tokio::test]
    async fn write_file_leaves_existing_wider_permission_dir_untouched() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let existing = dir.path().join("already-here");
        fs::create_dir(&existing).unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
        let target = existing.join("keys.enc");

        host.write_file(&target, b"secret", 0o600).await.unwrap();

        let mode = fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o755,
            "pre-existing directory permissions must be left untouched"
        );
    }

    /// AC1 regression for review feedback on #255: when multiple levels are
    /// missing, *every* directory the call creates must land `0o700`, not
    /// just the immediate (leaf) parent. The original implementation ran
    /// plain `create_dir_all` (all missing levels at the umask default) and
    /// then `set_permissions` on only the final path component, so an
    /// intermediate directory like `grandparent` here could be left at
    /// e.g. `0o755` under a permissive umask.
    #[cfg(unix)]
    #[tokio::test]
    async fn create_dir_all_secure_tightens_every_newly_created_level() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("grandparent").join("parent").join("leaf");

        super::create_dir_all_secure(&target).unwrap();

        for level in [
            dir.path().join("grandparent"),
            dir.path().join("grandparent").join("parent"),
            target.clone(),
        ] {
            let mode = fs::metadata(&level).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode,
                0o700,
                "every newly created directory (not just the leaf) must be 0o700: {}",
                level.display()
            );
        }
    }

    /// AC1 + AC2 regression: when an intermediate ancestor already exists
    /// with broader permissions, it must be left untouched while the
    /// directories actually created underneath it are still tightened to
    /// `0o700`.
    #[cfg(unix)]
    #[tokio::test]
    async fn create_dir_all_secure_preserves_existing_ancestor_while_tightening_new_ones() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let ancestor = dir.path().join("existing-ancestor");
        fs::create_dir(&ancestor).unwrap();
        fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o755)).unwrap();
        let target = ancestor.join("new-parent").join("leaf");

        super::create_dir_all_secure(&target).unwrap();

        let ancestor_mode = fs::metadata(&ancestor).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            ancestor_mode, 0o755,
            "pre-existing ancestor permissions must be left untouched"
        );
        let new_parent_mode = fs::metadata(ancestor.join("new-parent"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            new_parent_mode, 0o700,
            "newly created directory under an existing ancestor must still be 0o700"
        );
    }

    /// Regression test for the TOCTOU race flagged in #255 review: a
    /// `path.exists()` pre-check followed by an unconditional
    /// `set_permissions` after `create_dir_all` leaves a window in which a
    /// concurrent actor can create the target directory (with whatever
    /// permissions it chooses) between the check and the create/chmod —
    /// and the old code would then unconditionally chmod that
    /// concurrently-created directory to `0o700`, silently overriding
    /// permissions someone else deliberately set (an AC2 violation that
    /// only manifests under real concurrency, not in a single-threaded
    /// call). The atomic `DirBuilder::mode` + `AlreadyExists`-as-no-op
    /// implementation has no such window: mode is set atomically at
    /// creation, and losing the creation race never triggers a
    /// `set_permissions` call at all. This test races many iterations of
    /// "concurrent creator wins" against `create_dir_all_secure` and
    /// asserts the concurrent creator's permissions always survive.
    #[cfg(unix)]
    #[test]
    fn create_dir_all_secure_never_reclaims_a_concurrently_created_directory() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, Ordering};

        for _ in 0..25 {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("racing-dir");
            let barrier = Barrier::new(2);
            let concurrent_actor_won = AtomicBool::new(false);

            std::thread::scope(|scope| {
                scope.spawn(|| {
                    barrier.wait();
                    // Simulate a concurrent actor racing to create the same
                    // directory with deliberately wider permissions.
                    if fs::create_dir(&target).is_ok() {
                        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
                        concurrent_actor_won.store(true, Ordering::SeqCst);
                    }
                });

                barrier.wait();
                let _ = super::create_dir_all_secure(&target);
            });

            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            if concurrent_actor_won.load(Ordering::SeqCst) {
                assert_eq!(
                    mode, 0o755,
                    "a directory created concurrently by another actor must never be \
                     reclaimed/re-chmodded by create_dir_all_secure"
                );
            } else {
                assert_eq!(
                    mode, 0o700,
                    "when create_dir_all_secure wins the creation race it must still \
                     produce 0o700"
                );
            }
        }
    }

    /// Signing-key private material (issue #289) is sealed under
    /// `<config_dir>/signing/`, a directory `FileBackend::generate_signing_key`
    /// creates the same way every other storage directory is created — via
    /// the host's implicit parent-dir creation. Mirrors the `file/`-dir
    /// permission tests above: driven through the real production path
    /// (`FileBackend` + `NativeHostPlatform`, not the generic `write_file`
    /// helper directly), this proves `signing/` itself, not just an
    /// arbitrary directory, lands owner-only `0o700` and is never left at a
    /// permissive umask default.
    #[cfg(unix)]
    #[tokio::test]
    async fn generate_signing_key_creates_signing_dir_as_0700() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;
        use vaultkeeper_core::backend::{FileBackend, SigningBackend};
        use vaultkeeper_core::types::SigningAlgorithm;

        let dir = tempfile::tempdir().unwrap();
        let host = Arc::new(NativeHostPlatform::new(dir.path().to_path_buf()));
        let backend = FileBackend::new(host);

        backend
            .generate_signing_key("cli-signing-key", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();

        let signing_dir = dir.path().join("signing");
        let mode = fs::metadata(&signing_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o700,
            "freshly created signing/ dir must be 0o700, got {mode:o}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn racing_signing_creators_agree_with_a_reopened_native_store() {
        use std::sync::Arc;
        use tokio::sync::Barrier;
        use vaultkeeper_core::backend::{FileBackend, SigningBackend};
        use vaultkeeper_core::types::SigningAlgorithm;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let enroll = |barrier: Arc<Barrier>, backend: FileBackend| async move {
            barrier.wait().await;
            backend
                .generate_signing_key("release", SigningAlgorithm::MlDsa87)
                .await?;
            backend.get_public_key("release").await
        };
        let barrier = Arc::new(Barrier::new(2));
        let open = || FileBackend::new(Arc::new(NativeHostPlatform::new(root.clone())));
        let first = tokio::spawn(enroll(Arc::clone(&barrier), open()));
        let second = tokio::spawn(enroll(barrier, open()));

        let (winner, loser) = match (first.await.unwrap(), second.await.unwrap()) {
            (Ok(key), Err(err)) | (Err(err), Ok(key)) => (key, err),
            outcome => panic!("expected one successful enrollment, got {outcome:?}"),
        };
        assert!(matches!(loser, VaultError::SigningKeyAlreadyExists { .. }));
        let persisted = open().get_public_key("release").await.unwrap();
        assert_eq!(winner.public_key_pem, persisted.public_key_pem);
        assert_eq!(winner.kid, persisted.kid);
        assert_eq!(winner.algorithm, persisted.algorithm);
        assert_eq!(fs::read_dir(root.join("signing")).unwrap().count(), 1);
    }

    /// Create `root/<components>` so that the directory's path is exactly
    /// `len` bytes. Each `mkdir` names a path no longer than `len`.
    #[cfg(target_os = "linux")]
    fn deep_dir(root: &Path, len: usize) -> PathBuf {
        let mut dir = root.to_path_buf();
        loop {
            let used = dir.as_os_str().len();
            let remaining = len - used - 1; // one byte for the separator
            if remaining == 0 {
                break;
            }
            // Leave at least two bytes for a final separator and name.
            let take = if remaining > 200 {
                (remaining - 2).min(200)
            } else {
                remaining
            };
            dir.push("d".repeat(take));
            fs::create_dir(&dir).unwrap();
            if take == remaining {
                break;
            }
        }
        assert_eq!(dir.as_os_str().len(), len);
        dir
    }

    /// Recovery must distinguish an impossible backup path from other resolution failures.
    #[cfg(unix)]
    #[tokio::test]
    async fn canonicalize_reports_overlong_paths_without_hiding_other_errors() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let overlong = dir.path().join("x".repeat(300));
        assert!(matches!(
            host.canonicalize_path(&overlong).await,
            Err(VaultError::Filesystem { code: Some(code), .. }) if code == "ENAMETOOLONG"
        ));
        let cycle = dir.path().join("cycle");
        std::os::unix::fs::symlink(&cycle, &cycle).unwrap();
        assert!(matches!(
            host.canonicalize_path(&cycle).await,
            Err(VaultError::Filesystem { .. })
        ));
    }

    /// A store whose directory leaves room only for its shortest entry name
    /// (`61.enc`, the entry for ID `a`, at `PATH_MAX - 1` bytes) still stores,
    /// reads, and deletes. Its ordinary 19-byte stage name does not fit there,
    /// so publication falls back to a compact stage name (#468).
    ///
    /// The store is created at a short path and then moved into place: a
    /// fresh store's first write also scans `signing-keys/` beside its
    /// entries for records sealed under its key, and that longer path cannot
    /// be listed at this depth, so key creation there fails closed.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn file_store_at_the_path_limit_publishes_through_a_compact_stage() {
        use std::sync::Arc;
        use vaultkeeper_core::backend::{FileBackend, SecretBackend};

        // Linux PATH_MAX counts the terminating NUL.
        const PATH_MAX: usize = libc::PATH_MAX as usize;
        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().join("config");
        let open = |store: &Path| {
            let mut config = vaultkeeper_core::config::default_config();
            config.backends[0].path = Some(store.display().to_string());
            FileBackend::from_config(
                Arc::new(NativeHostPlatform::new(config_dir.clone())),
                &config,
            )
            .unwrap()
        };
        let shallow = dir.path().join("s");
        open(&shallow).store("b", &"other".into()).await.unwrap();
        let parent = deep_dir(dir.path(), PATH_MAX - 1 - "/s/61.enc".len());
        let custom = parent.join("s");
        fs::rename(&shallow, &custom).unwrap();
        let entry = custom.join("61.enc");
        assert_eq!(entry.as_os_str().len(), PATH_MAX - 1);
        // The ordinary stage name cannot be created beside the entry.
        assert_eq!(
            fs::File::create(custom.join(".0123456789abcdef.t"))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENAMETOOLONG)
        );

        let backend = open(&custom);
        backend.store("a", &"first".into()).await.unwrap();
        backend.store("a", &"second".into()).await.unwrap();
        assert!(entry.exists());
        assert_eq!(
            open(&custom).retrieve("a").await.unwrap().as_bytes(),
            b"second"
        );
        assert_eq!(
            open(&custom).retrieve("b").await.unwrap().as_bytes(),
            b"other"
        );
        backend.delete("a").await.unwrap();
        assert!(!open(&custom).exists("a").await.unwrap());

        // No stage, compact or ordinary, is left behind.
        let names: Vec<_> = fs::read_dir(&custom)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| !matches!(name.as_str(), ".key" | ".keep"))
            .filter(|name| !name.starts_with("61.") && !name.starts_with("62."))
            .collect();
        assert!(names.is_empty(), "leftover stages: {names:?}");
    }

    /// Publication reports `ENAMETOOLONG` only where nothing was published:
    /// a destination name the platform cannot hold is refused with that
    /// code, but other failures in the publication (here, creating the
    /// parent directory) carry no code, so a caller never answers them by
    /// retrying under a shorter name (#468).
    #[cfg(unix)]
    #[test]
    fn publication_tags_only_unpublished_name_failures_as_too_long() {
        let dir = tempfile::tempdir().unwrap();
        let too_long = "n".repeat(300);

        let refused = publish_local_file(&dir.path().join(&too_long), b"x", 0o600, false, false);
        assert!(matches!(
            refused,
            Err(VaultError::Filesystem { code: Some(ref code), .. }) if code == "ENAMETOOLONG"
        ));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);

        let in_overlong_dir = publish_local_file(
            &dir.path().join(&too_long).join("e"),
            b"x",
            0o600,
            false,
            false,
        );
        assert!(
            matches!(
                in_overlong_dir,
                Err(VaultError::Filesystem { code: None, .. })
            ),
            "{in_overlong_dir:?}"
        );
    }

    /// An entry whose name is at the platform's `NAME_MAX` (a 125-byte ID,
    /// hex-encoded to 250 bytes plus a four-byte suffix) still round-trips:
    /// the stage name is independent of the entry name's length.
    #[cfg(unix)]
    #[tokio::test]
    async fn file_store_entry_name_near_name_max_round_trips() {
        use std::sync::Arc;
        use vaultkeeper_core::backend::{FileBackend, SecretBackend};

        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().join("config");
        let custom = dir.path().join("custom");
        let open = || {
            let mut config = vaultkeeper_core::config::default_config();
            config.backends[0].path = Some(custom.display().to_string());
            FileBackend::from_config(
                Arc::new(NativeHostPlatform::new(config_dir.clone())),
                &config,
            )
            .unwrap()
        };
        let id = "i".repeat(125);
        let backend = open();
        backend.store(&id, &"value".into()).await.unwrap();
        let longest = fs::read_dir(&custom)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().len())
            .max()
            .unwrap();
        assert_eq!(longest, 254);
        assert_eq!(open().retrieve(&id).await.unwrap().as_bytes(), b"value");
        backend.delete(&id).await.unwrap();
        assert!(!open().exists(&id).await.unwrap());
    }

    /// The master key of a configured file store lives beside its entries.
    /// Overlapping first writes there must still publish one key, so every
    /// secret remains readable after reopening, and the key is owner-only.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn racing_first_writes_to_a_configured_store_agree_on_one_key() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;
        use tokio::sync::Barrier;
        use vaultkeeper_core::backend::{FileBackend, SecretBackend};

        for round in 0..10 {
            let dir = tempfile::tempdir().unwrap();
            let config_dir = dir.path().join("config");
            let custom = dir.path().join("custom");
            let open = || {
                let mut config = vaultkeeper_core::config::default_config();
                config.backends[0].path = Some(custom.display().to_string());
                FileBackend::from_config(
                    Arc::new(NativeHostPlatform::new(config_dir.clone())),
                    &config,
                )
                .unwrap()
            };
            let barrier = Arc::new(Barrier::new(4));
            let writers: Vec<_> = (0..4)
                .map(|i| {
                    let (barrier, backend) = (Arc::clone(&barrier), open());
                    tokio::spawn(async move {
                        barrier.wait().await;
                        let value = SecretValue::from(format!("v{i}").into_bytes());
                        backend.store(&format!("s{i}"), &value).await
                    })
                })
                .collect();
            for writer in writers {
                writer.await.unwrap().unwrap();
            }

            let reopened = open();
            for i in 0..4 {
                assert_eq!(
                    reopened
                        .retrieve(&format!("s{i}"))
                        .await
                        .unwrap()
                        .as_bytes(),
                    format!("v{i}").as_bytes(),
                    "round {round}"
                );
            }
            let key = custom.join(".key");
            assert_eq!(
                fs::metadata(&key).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert!(!config_dir.join("file").join(".key").exists());
        }
    }

    /// A complete candidate left by an interrupted repair still selects the
    /// wrapping key for native signing enrollments in the same store.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn signing_enrollment_resumes_interrupted_wrap_key_repair() {
        use std::sync::Arc;
        use vaultkeeper_core::backend::{FileBackend, SigningBackend};
        use vaultkeeper_core::types::SigningAlgorithm;

        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join(".keys.wrap");
        let repair_path = dir.path().join(".keys.wrap.r");
        let candidate = [0x42; 32];
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        host.write_file(&key_path, &[0], 0o600).await.unwrap();
        host.write_file(&repair_path, &candidate, 0o600)
            .await
            .unwrap();

        let open = || FileBackend::new(Arc::new(NativeHostPlatform::new(dir.path().to_path_buf())));
        let enroll = |backend: FileBackend, label: &'static str| async move {
            backend
                .generate_signing_key(label, SigningAlgorithm::MlDsa87)
                .await
                .unwrap();
            backend.get_public_key(label).await.unwrap().kid
        };
        let first = tokio::spawn(enroll(open(), "first"));
        let second = tokio::spawn(enroll(open(), "second"));
        let (first_kid, second_kid) = (first.await.unwrap(), second.await.unwrap());

        assert!(fs::read(&key_path).unwrap() == candidate);
        assert!(!repair_path.exists());
        let reopened = open();
        assert_eq!(
            reopened.get_public_key("first").await.unwrap().kid,
            first_kid
        );
        assert_eq!(
            reopened.get_public_key("second").await.unwrap().kid,
            second_kid
        );
    }

    /// The valid wrapping key and its repair candidate fit in a 990-byte
    /// config directory. Installing the repair must fit there as well.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn signing_enrollment_repairs_wrap_key_at_macos_path_boundary() {
        use std::sync::Arc;
        use vaultkeeper_core::backend::{FileBackend, SigningBackend};
        use vaultkeeper_core::types::SigningAlgorithm;

        let dir = tempfile::tempdir().unwrap();
        // Resolve macOS's `/var` -> `/private/var` symlink before budgeting;
        // the kernel accounts for the canonical path during nested lookups.
        let mut root = fs::canonicalize(dir.path()).unwrap();
        while root.as_os_str().len() < 990 {
            let remaining = 989 - root.as_os_str().len();
            let component = if remaining == 201 {
                199
            } else {
                remaining.min(200)
            };
            root.push("a".repeat(component));
        }
        assert_eq!(root.as_os_str().len(), 990);
        let key_path = root.join(".keys.wrap");
        let repair_path = root.join(".keys.wrap.r");
        let candidate = [0x42; 32];
        let host = Arc::new(NativeHostPlatform::new(root));
        host.write_file(&key_path, &[0], 0o600).await.unwrap();
        host.write_file(&repair_path, &candidate, 0o600)
            .await
            .unwrap();

        let backend = FileBackend::new(host);
        backend
            .generate_signing_key("a", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        assert!(fs::read(&key_path).unwrap() == candidate);
        assert!(!repair_path.exists());
        assert!(backend.get_public_key("a").await.is_ok());
    }

    /// A malformed file-store key is repairable where `.keep`, `.key`, and
    /// `.k.r` fit and the sealed-record scan can still check `signing-keys/`.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn file_store_repairs_master_key_at_macos_path_boundary() {
        use std::sync::Arc;
        use vaultkeeper_core::backend::{FileBackend, SecretBackend};

        let dir = tempfile::tempdir().unwrap();
        // Resolve macOS's `/var` -> `/private/var` symlink before budgeting.
        let mut root = fs::canonicalize(dir.path()).unwrap();
        let budget = libc::PATH_MAX as usize - 1 - "/file/signing-keys".len();
        while root.as_os_str().len() < budget {
            let remaining = budget - 1 - root.as_os_str().len();
            let component = if remaining == 201 {
                199
            } else {
                remaining.min(200)
            };
            root.push("a".repeat(component));
        }
        assert_eq!(root.as_os_str().len(), budget);
        let storage = root.join("file");
        fs::create_dir_all(&storage).unwrap();
        fs::write(storage.join(".keep"), []).unwrap();
        fs::write(storage.join(".key"), [0]).unwrap();

        let backend = FileBackend::new(Arc::new(NativeHostPlatform::new(root)));
        backend.store("a", &"secret".into()).await.unwrap();
        assert_eq!(backend.retrieve("a").await.unwrap().as_bytes(), b"secret");
    }

    /// A configured file store is writable by whoever controls that
    /// directory. A link planted at an entry name must not let a secret
    /// operation read or overwrite a signing identity or the signing
    /// wrapping key in the config directory.
    #[cfg(unix)]
    #[tokio::test]
    async fn configured_file_store_refuses_entries_linked_to_signing_state() {
        use std::os::unix::fs::symlink;
        use std::sync::Arc;
        use vaultkeeper_core::backend::{
            FileBackend, ListableBackend, SecretBackend, SigningBackend,
        };
        use vaultkeeper_core::types::SigningAlgorithm;

        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().join("config");
        let custom = dir.path().join("custom");
        fs::create_dir_all(&custom).unwrap();
        let host = Arc::new(NativeHostPlatform::new(config_dir.clone()));
        let mut config = vaultkeeper_core::config::default_config();
        config.backends[0].path = Some(custom.display().to_string());
        let backend = FileBackend::from_config(host.clone(), &config).unwrap();
        backend
            .generate_signing_key("ident", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        let identity = fs::read_dir(config_dir.join("signing"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().is_some_and(|ext| ext == "sig"))
            .unwrap();
        let identity_bytes = fs::read(&identity).unwrap();
        let wrap = config_dir.join(".keys.wrap");
        let wrap_bytes = fs::read(&wrap).unwrap();

        // `<hex("victim")>.sec` -> the signing identity.
        let sec = custom.join("76696374696d.sec");
        symlink(&identity, &sec).unwrap();
        // `<hex("other")>.enc` -> the signing wrapping key.
        let enc = custom.join("6f74686572.enc");
        symlink(&wrap, &enc).unwrap();

        for (id, link) in [("victim", &sec), ("other", &enc)] {
            let error = backend
                .store(id, &"attacker-chosen".into())
                .await
                .unwrap_err();
            assert!(
                matches!(&error, VaultError::Filesystem { code: Some(code), .. } if code == "ELOOP"),
                "store through {} must be refused, got {error:?}",
                link.display()
            );
            assert!(backend.retrieve(id).await.is_err());
            assert!(backend.exists(id).await.is_err());
            assert!(fs::symlink_metadata(link).unwrap().file_type().is_symlink());
        }
        assert_eq!(backend.list().await.unwrap(), Vec::<String>::new());
        assert_eq!(fs::read(&identity).unwrap(), identity_bytes);
        assert_eq!(fs::read(&wrap).unwrap(), wrap_bytes);
        assert!(backend.get_public_key("ident").await.is_ok());
    }

    /// An established entry must be read before its ownership can be decided.
    /// Neither retrieval nor store can trust a planted hard link for that read.
    #[cfg(unix)]
    #[tokio::test]
    async fn configured_file_store_refuses_hard_linked_entries() {
        use std::sync::Arc;
        use vaultkeeper_core::backend::{FileBackend, SecretBackend};

        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().join("config");
        let custom = dir.path().join("custom");
        fs::create_dir_all(&custom).unwrap();
        fs::create_dir_all(&config_dir).unwrap();
        let outside = config_dir.join("victim-target");
        fs::write(&outside, b"not a secret envelope").unwrap();
        let entry = custom.join("76696374696d.enc");
        fs::hard_link(&outside, &entry).unwrap();

        let host = Arc::new(NativeHostPlatform::new(config_dir));
        let mut config = vaultkeeper_core::config::default_config();
        config.backends[0].path = Some(custom.display().to_string());
        let backend = FileBackend::from_config(host, &config).unwrap();
        for result in [
            backend.retrieve("victim").await.map(drop),
            backend.store("victim", &"value".into()).await,
        ] {
            assert!(
                matches!(result, Err(VaultError::Filesystem { code: Some(code), .. }) if code == "EMLINK")
            );
        }
        assert_eq!(fs::read(&outside).unwrap(), b"not a secret envelope");
        assert_eq!(fs::read(&entry).unwrap(), b"not a secret envelope");
        fs::remove_file(&entry).unwrap();
        backend.store("victim", &"value".into()).await.unwrap();
        assert_eq!(
            backend.retrieve("victim").await.unwrap().as_bytes(),
            b"value"
        );
    }

    /// Mutation must inspect links even when ownership follows from the name
    /// and the store already has a wrapping key.
    #[tokio::test]
    async fn keyed_store_refuses_hard_linked_presence_only_mutations() {
        use std::sync::Arc;
        use vaultkeeper_core::backend::{FileBackend, SecretBackend};

        let mut refusals = Vec::new();
        for suffix in ["enc", "sec"] {
            for operation in ["store", "delete"] {
                let dir = tempfile::tempdir().unwrap();
                let config = dir.path().join("config");
                let storage = config.join("file");
                let backend = FileBackend::new(Arc::new(NativeHostPlatform::new(config)));
                backend.store("victim", &"original".into()).await.unwrap();
                let established = storage.join("76696374696d.enc");
                let entry = established.with_extension(suffix);
                if entry != established {
                    fs::rename(&established, &entry).unwrap();
                }
                let ciphertext = fs::read(&entry).unwrap();
                let outside = dir.path().join("outside.enc");
                fs::hard_link(&entry, &outside).unwrap();
                let mutate = || async {
                    if operation == "store" {
                        backend.store("victim", &"new".into()).await
                    } else {
                        backend.delete("victim").await
                    }
                };
                let result = mutate().await;
                let expected = hard_linked_file_error(&entry);
                if let Err(VaultError::Filesystem {
                    code: Some(code),
                    path,
                    message,
                    ..
                }) = &result
                    && code == "EMLINK"
                    && Path::new(path) == entry
                    && message == &expected.to_string()
                {
                    assert_eq!(fs::read(&entry).unwrap(), ciphertext);
                    assert_eq!(fs::read(&outside).unwrap(), ciphertext);
                    fs::remove_file(outside).unwrap();
                    // An owner can still replace or unlink unreadable ciphertext.
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        fs::set_permissions(&entry, fs::Permissions::from_mode(0o000)).unwrap();
                    }
                    mutate().await.unwrap();
                } else {
                    refusals.push(format!("{operation} on .{suffix}: {result:?}"));
                }
            }
        }
        assert!(
            refusals.is_empty(),
            "expected hard-link refusals: {refusals:?}"
        );
    }

    /// Retiring both a shadow .enc and a pre-#99 record must check the old
    /// name even when the store can determine its ownership without a read.
    #[tokio::test]
    async fn retiring_older_records_refuses_a_persistent_hard_link() {
        use std::sync::Arc;
        use vaultkeeper_core::backend::{FileBackend, SecretBackend};

        for fallback in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let config = dir.path().join("config");
            let storage = config.join("file");
            let legacy = dir.path().join("legacy");
            let mut host = NativeHostPlatform::new(config);
            host.legacy_file_store_dir = Some(legacy.clone());
            let backend = FileBackend::new(Arc::new(host));
            backend.store("victim", &"original".into()).await.unwrap();
            let established = storage.join("76696374696d.enc");
            let current = established.with_extension("sec");
            let old = if fallback {
                fs::create_dir(&legacy).unwrap();
                let old = legacy.join(established.file_name().unwrap());
                fs::rename(established, &old).unwrap();
                old
            } else {
                fs::copy(&established, &current).unwrap();
                established
            };
            let outside = dir.path().join("outside.enc");
            fs::hard_link(&old, &outside).unwrap();
            let original = fs::read(&old).unwrap();
            let err = backend.delete("victim").await.unwrap_err();
            let resolved = fs::canonicalize(&old).unwrap();
            assert!(
                matches!(&err, VaultError::Filesystem { code: Some(code), path, .. }
                if code == "EMLINK" && fs::canonicalize(path).is_ok_and(|actual| actual == resolved)),
                "{err:?}"
            );
            assert_eq!(fs::read(&old).unwrap(), original);
            assert_eq!(fs::read(&outside).unwrap(), original);
            if !fallback {
                assert_eq!(fs::read(&current).unwrap(), original);
            }
            fs::remove_file(outside).unwrap();
            backend.delete("victim").await.unwrap();
        }
    }

    /// A reader of record metadata can wait for the publisher's staging link,
    /// then complete the mutation without reading the old ciphertext.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn record_mutation_waits_for_staging_link_cleanup() {
        use std::sync::Arc;
        use vaultkeeper_core::backend::{FileBackend, SecretBackend};

        let dir = tempfile::tempdir().unwrap();
        let host = Arc::new(NativeHostPlatform::new(dir.path().to_path_buf()));
        let backend = Arc::new(FileBackend::new(host));
        backend.store("victim", &"original".into()).await.unwrap();
        let storage = dir.path().join("file");
        let lock =
            PublicationLock::acquire(&storage, |err| VaultError::Other(err.to_string())).unwrap();
        let stage = storage.join("76696374696d.enc");
        let entry = storage.join("76696374696d.sec");
        fs::hard_link(&stage, &entry).unwrap();
        let updating = {
            let backend = Arc::clone(&backend);
            tokio::spawn(async move { backend.store("victim", &"new".into()).await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let finished_early = updating.is_finished();
        fs::remove_file(&stage).unwrap();
        drop(lock);
        assert!(!finished_early);
        updating.await.unwrap().unwrap();
        assert_eq!(backend.retrieve("victim").await.unwrap().as_bytes(), b"new");
    }

    /// Non-Unix (Windows) sanity check: `create_dir_all_secure` still
    /// creates the directory even though POSIX mode bits don't apply there.
    #[cfg(not(unix))]
    #[tokio::test]
    async fn write_file_creates_missing_parent_dir_on_non_unix() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let nested = dir.path().join("fresh-config-dir");
        let target = nested.join("keys.enc");

        host.write_file(&target, b"secret", 0o600).await.unwrap();

        assert!(nested.is_dir());
    }

    /// AC2 on non-Unix: an already-existing directory is left alone (no
    /// error, no attempted recreation) by `create_dir_all_secure`.
    #[cfg(not(unix))]
    #[tokio::test]
    async fn write_file_leaves_existing_dir_untouched_on_non_unix() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let existing = dir.path().join("already-here");
        fs::create_dir(&existing).unwrap();
        let target = existing.join("keys.enc");

        host.write_file(&target, b"secret", 0o600).await.unwrap();

        assert!(existing.is_dir());
    }

    // -------------------------------------------------------------------
    #[tokio::test]
    async fn exclusive_publication_preserves_complete_winning_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("nested").join(".key");
        let first = NativeHostPlatform::new(temp.path().to_path_buf());
        let second = NativeHostPlatform::new(temp.path().to_path_buf());
        assert!(
            first
                .publish_file_if_absent(&path, b"first candidate")
                .await
                .unwrap()
        );
        assert!(
            !second
                .publish_file_if_absent(&path, b"second candidate")
                .await
                .unwrap()
        );
        assert_eq!(fs::read(&path).unwrap(), b"first candidate");
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    /// Publication requires directory search and mutation, not listing. An
    /// existing owner-write/search-only vault therefore remains supported.
    #[cfg(unix)]
    #[tokio::test]
    async fn exclusive_publication_accepts_a_non_listable_parent() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o300)).unwrap();
        let path = dir.path().join(".key");
        let host = NativeHostPlatform::new(dir.path().to_path_buf());

        let result = host
            .publish_file_if_absent(&path, b"complete candidate")
            .await;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

        assert!(result.unwrap());
        assert_eq!(fs::read(path).unwrap(), b"complete candidate");
    }

    /// A valid destination at the Unix path ceiling must remain writable.
    /// The private sibling used during publication may not consume more path
    /// bytes than the shortest persistent filename (`.key`).
    #[cfg(unix)]
    #[tokio::test]
    async fn exclusive_publication_fits_at_unix_path_ceiling() {
        let temp = tempfile::tempdir().unwrap();
        let mut candidate_length = libc::PATH_MAX as usize - 1;
        let path = loop {
            let mut parent = temp.path().to_path_buf();
            let parent_length = candidate_length - "/.key".len();
            while parent.as_os_str().len() < parent_length {
                let remaining = parent_length - parent.as_os_str().len() - 1;
                parent.push("a".repeat(remaining.min(200)));
            }
            let candidate = parent.join(".key");

            // Filesystems differ slightly in how much of nominal PATH_MAX is
            // usable. Select the longest destination this filesystem proves
            // it can create, then require publication to fit beside it.
            if create_dir_all_secure(&parent).is_ok()
                && fs::write(&candidate, b"boundary probe").is_ok()
            {
                fs::remove_file(&candidate).unwrap();
                break candidate;
            }
            candidate_length -= 1;
            assert!(
                candidate_length > temp.path().as_os_str().len() + "/.key".len(),
                "test filesystem must accept a nested .key path"
            );
        };
        assert_eq!(path.as_os_str().len(), candidate_length);

        let host = NativeHostPlatform::new(temp.path().to_path_buf());
        assert!(
            host.publish_file_if_absent(&path, b"complete candidate")
                .await
                .unwrap()
        );
        assert_eq!(fs::read(path).unwrap(), b"complete candidate");
    }

    // ---------------------------------------------------------------------
    // `try_lock_exclusive`: the OS-level lock around the key-state lock
    // protocol (issue #459).
    // ---------------------------------------------------------------------

    /// Take the OS lock at `path` again after its only guard in this test
    /// was dropped, retrying for up to two seconds.
    ///
    /// An `flock` lock belongs to the open file description, not to the
    /// handle: it is released only once every descriptor for it is closed.
    /// Other tests in this binary spawn child processes concurrently, and
    /// `std::process::Command` (`posix_spawn`, a `clone` with `CLONE_VFORK`
    /// but without `CLONE_FILES`, or `fork` when `pre_exec` is set) gives
    /// each child a copy of the whole descriptor table until it reaches
    /// `exec`, where `O_CLOEXEC` closes it. A guard dropped in that window
    /// keeps its lock held by the child for a few microseconds, so the very
    /// next attempt may still see it taken (issue #497). The production
    /// waiter (`acquire_os_lock` in `vaultkeeper-core`) already retries
    /// within its budget; this does the same, while the exclusion
    /// assertions in the callers stay immediate and strict.
    async fn retake_after_release(host: &NativeHostPlatform, path: &Path) -> Box<dyn Send> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            if let Some(guard) = host.try_lock_exclusive(path).await.unwrap() {
                return guard;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the OS lock at {} was still held 2s after its guard was dropped",
                path.display()
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// A second handle, in the same process, cannot take the lock while
    /// the first guard is alive, and can once it is dropped. The lock file
    /// and a missing parent are created owner-only and the file is never
    /// deleted.
    #[tokio::test]
    async fn try_lock_exclusive_excludes_a_second_handle_until_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config");
        let host = NativeHostPlatform::new(config.clone());
        let path = config.join("keys.enc.oslock");

        let first = host.try_lock_exclusive(&path).await.unwrap();
        assert!(first.is_some());
        assert!(host.try_lock_exclusive(&path).await.unwrap().is_none());
        let other_host = NativeHostPlatform::new(config.clone());
        assert!(
            other_host
                .try_lock_exclusive(&path)
                .await
                .unwrap()
                .is_none()
        );

        drop(first);
        assert!(path.is_file(), "the OS lock file must never be deleted");
        let again = retake_after_release(&host, &path).await;
        drop(again);
        assert!(path.is_file());
        assert_eq!(fs::read(&path).unwrap(), b"");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&config).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
    }

    /// Under a restrictive umask (`0277`) the OS lock file must still be
    /// left `0600`, so every later read-write open of it succeeds and the
    /// lock can be taken again. Before the mode was restored, the file was
    /// created `0400` and every later open failed with `EACCES` (as a
    /// non-root user), so every native key-state write failed.
    #[cfg(unix)]
    #[test]
    fn try_lock_exclusive_restores_owner_read_write_under_a_restrictive_umask() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::{Command, Stdio};

        let dir = tempfile::tempdir().unwrap();
        let status = Command::new("/bin/sh")
            .args(["-c", "umask 0277; exec \"$@\"", "vaultkeeper-test"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "host::tests::try_lock_exclusive_under_umask_child",
            ])
            .env("VAULTKEEPER_TEST_OSLOCK_DIR", dir.path())
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "child failed: {status}");
        let path = dir.path().join("keys.enc.oslock");
        assert!(dir.path().join("taken-twice").exists(), "child did not run");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    /// Child half of the test above: takes the lock, releases it and takes
    /// it again, from a fresh host each time, under the parent's umask.
    #[cfg(unix)]
    #[tokio::test]
    async fn try_lock_exclusive_under_umask_child() {
        let Some(dir) = std::env::var_os("VAULTKEEPER_TEST_OSLOCK_DIR").map(PathBuf::from) else {
            return;
        };
        let path = dir.join("keys.enc.oslock");
        let first = NativeHostPlatform::new(dir.clone())
            .try_lock_exclusive(&path)
            .await
            .unwrap();
        assert!(first.is_some());
        drop(first);
        let second = NativeHostPlatform::new(dir.clone())
            .try_lock_exclusive(&path)
            .await
            .unwrap();
        assert!(second.is_some());
        drop(second);
        fs::write(dir.join("taken-twice"), b"").unwrap();
    }

    /// An existing OS lock file this user owns but cannot open read-write
    /// (`0400` or `0200`, as an earlier build left it under a restrictive
    /// umask) is still locked, and its mode is restored to `0600`.
    #[cfg(unix)]
    #[tokio::test]
    async fn try_lock_exclusive_repairs_an_existing_file_without_read_write_access() {
        use std::os::unix::fs::PermissionsExt;

        for mode in [0o400, 0o200] {
            let dir = tempfile::tempdir().unwrap();
            let host = NativeHostPlatform::new(dir.path().to_path_buf());
            let path = dir.path().join("keys.enc.oslock");
            fs::write(&path, b"").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();

            let first = host.try_lock_exclusive(&path).await.unwrap();
            assert!(first.is_some(), "mode {mode:o}");
            assert!(host.try_lock_exclusive(&path).await.unwrap().is_none());
            drop(first);
            drop(retake_after_release(&host, &path).await);
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600,
                "mode {mode:o}"
            );
        }
    }

    /// Only a filesystem without OS file locks falls back to the marker
    /// protocol alone. `ENOLCK` can be transient (a full lock table, an
    /// unreachable NFS lock manager), so it fails the write instead of
    /// silently dropping the OS lock's guarantee.
    #[cfg(unix)]
    #[test]
    fn os_lock_unsupported_excludes_enolck() {
        let error = |code| std::io::Error::from_raw_os_error(code);
        assert!(!os_lock_unsupported(&error(libc::ENOLCK)));
        assert!(!os_lock_unsupported(&error(libc::EIO)));
        assert!(os_lock_unsupported(&error(libc::EOPNOTSUPP)));
        assert!(os_lock_unsupported(&error(libc::ENOSYS)));
        assert!(os_lock_unsupported(&std::io::Error::from(
            std::io::ErrorKind::Unsupported
        )));
    }

    /// Lock exhaustion must remain a write failure and explain how to restore locking.
    #[cfg(unix)]
    #[test]
    fn os_lock_enolck_reports_cause_and_remedies() {
        let path = Path::new("/vault/keys.enc.oslock");
        let original = std::io::Error::from_raw_os_error(libc::ENOLCK);
        let error = classify_os_lock_failure(path, &original);
        match error {
            VaultError::Filesystem {
                message,
                path,
                permission,
                code,
            } => {
                assert_eq!(path, "/vault/keys.enc.oslock");
                assert_eq!(permission, "lock");
                assert_eq!(code.as_deref(), Some("ENOLCK"));
                for expected in [
                    "/vault/keys.enc.oslock",
                    "refused",
                    "OS lock",
                    "NFS",
                    "lock service",
                    "lock table",
                    "rpc.statd",
                    "lockd",
                    "local locks",
                    "only if a single machine writes the vault",
                    "local disk",
                ] {
                    assert!(message.contains(expected), "missing {expected}: {message}");
                }
                assert!(message.contains(&original.to_string()));
            }
            other => panic!("expected filesystem error, got {other:?}"),
        }
    }

    /// Only unsupported locks permit the caller's fallback; other failures stay closed.
    #[cfg(unix)]
    #[test]
    fn os_lock_failure_classification_preserves_fallback_boundary() {
        let path = Path::new("/vault/keys.enc.oslock");
        for error in [
            std::io::Error::from_raw_os_error(libc::EOPNOTSUPP),
            std::io::Error::from_raw_os_error(libc::ENOTSUP),
            std::io::Error::from_raw_os_error(libc::ENOSYS),
            std::io::Error::from(std::io::ErrorKind::Unsupported),
        ] {
            assert!(matches!(
                classify_os_lock_failure(path, &error),
                VaultError::LockingNotSupported { .. }
            ));
        }
        let io_error =
            classify_os_lock_failure(path, &std::io::Error::from_raw_os_error(libc::EIO));
        assert!(matches!(io_error, VaultError::Filesystem { .. }));
    }

    /// The OS lock is never taken through a symbolic link: the link could
    /// point every writer at different files, or at a file the attacker
    /// controls.
    #[cfg(unix)]
    #[tokio::test]
    async fn try_lock_exclusive_never_follows_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let target = dir.path().join("elsewhere");
        fs::write(&target, b"untouched").unwrap();
        let path = dir.path().join("keys.enc.oslock");
        std::os::unix::fs::symlink(&target, &path).unwrap();

        let result = host.try_lock_exclusive(&path).await;
        assert!(
            matches!(&result, Err(VaultError::Filesystem { permission, .. }) if permission == "lock"),
            "{:?}",
            result.as_ref().map(Option::is_some)
        );
        assert_eq!(fs::read(&target).unwrap(), b"untouched");
    }

    /// Issue #459 residual, closed among native writers: a writer that holds
    /// the OS lock but whose `keys.enc.lock` is gone (a mistaken taker moved
    /// it aside while it was between its fence and its publication) still
    /// excludes every other native writer. The waiter neither creates the
    /// marker lock nor touches `keys.enc` until the OS lock is released.
    /// Without the OS lock the waiter would acquire at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn native_writer_waits_for_the_os_lock_even_without_a_marker_lock() {
        use std::sync::Arc;
        use vaultkeeper_core::keys::{
            KeyMaterial, KeyStateSnapshot, load_revocation_for_validation, mutate_revocation_state,
            save_key_state,
        };

        let dir = tempfile::tempdir().unwrap();
        let host = Arc::new(NativeHostPlatform::new(dir.path().to_path_buf()));
        save_key_state(
            host.as_ref(),
            &KeyStateSnapshot {
                current: KeyMaterial {
                    id: "k-seed".to_string(),
                    key: vec![0x06; 32],
                    created_at: 1_705_314_600,
                },
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap();
        let state_path = dir.path().join("keys.enc");
        let before = fs::read(&state_path).unwrap();

        // Another native writer, as a separate handle on the same file.
        let holder = NativeHostPlatform::new(dir.path().to_path_buf())
            .try_lock_exclusive(&dir.path().join("keys.enc.oslock"))
            .await
            .unwrap()
            .expect("the OS lock is free");

        let task_host = Arc::clone(&host);
        let writer = tokio::spawn(async move {
            mutate_revocation_state(task_host.as_ref(), |state| {
                state.revoke_jti("queued-jti", 9_999_999_999);
            })
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !writer.is_finished(),
            "a native writer ran under another's OS lock"
        );
        assert!(!dir.path().join("keys.enc.lock").exists());
        assert_eq!(fs::read(&state_path).unwrap(), before);

        drop(holder);
        writer.await.unwrap().unwrap();
        let revocation = load_revocation_for_validation(host.as_ref(), 0)
            .await
            .unwrap();
        assert!(revocation.is_jti_revoked("queued-jti"));
    }

    // `try_create_lock_file` (issue #322) — real `O_EXCL` semantics, and
    // the genuinely-concurrent revocation-state guarantee it's built to
    // support.
    // -------------------------------------------------------------------

    #[tokio::test]
    async fn try_create_lock_file_succeeds_on_a_fresh_path() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let lock_path = dir.path().join("keys.enc.lock");

        host.try_create_lock_file(&lock_path, b"12345")
            .await
            .unwrap();

        assert_eq!(fs::read(&lock_path).unwrap(), b"12345");
    }

    /// The second `O_EXCL` create against an already-held lock must fail
    /// with the specific `Filesystem { permission: "lock", code: Some("EEXIST") }`
    /// shape `keys::storage`'s lock acquisition matches on to distinguish
    /// contention from a genuine I/O failure.
    #[tokio::test]
    async fn try_create_lock_file_reports_contention_as_typed_eexist() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let lock_path = dir.path().join("keys.enc.lock");

        host.try_create_lock_file(&lock_path, b"first")
            .await
            .unwrap();
        let err = host
            .try_create_lock_file(&lock_path, b"second")
            .await
            .unwrap_err();

        match err {
            VaultError::Filesystem {
                permission, code, ..
            } => {
                assert_eq!(permission, "lock");
                assert_eq!(code.as_deref(), Some("EEXIST"));
            }
            other => panic!("expected VaultError::Filesystem, got {other:?}"),
        }
        // The original holder's content must survive an unsuccessful
        // contender's create attempt untouched.
        assert_eq!(fs::read(&lock_path).unwrap(), b"first");
    }

    #[tokio::test]
    async fn try_create_lock_file_creates_missing_parent_dir() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let lock_path = dir.path().join("fresh-config-dir").join("keys.enc.lock");

        host.try_create_lock_file(&lock_path, b"x").await.unwrap();

        assert!(lock_path.exists());
    }

    /// Regression test for issue #322 review feedback: if `write_all` fails
    /// after `create_new` already succeeded, the just-created lock file must
    /// not be left behind — otherwise it becomes a permanent phantom lock
    /// (every future acquirer sees the path occupied and treats it as
    /// contention forever, since its content never matches the
    /// `take_over_if_stale` marker format).
    ///
    /// This exercises `write_lock_file_contents` (the extracted helper
    /// `try_create_lock_file` delegates to after its own `create_new`
    /// succeeds) directly, handing it a deliberately write-incapable
    /// `File` — opened read-only, so `write_all` fails immediately and
    /// deterministically with a real OS error (no rlimit/signal tricks
    /// needed, and nothing that could destabilize other tests running
    /// concurrently in the same process). This proves the exact behavior
    /// `try_create_lock_file` relies on this helper for: the real
    /// `create_new`-then-write sequence in `try_create_lock_file` above
    /// composes with it unchanged, so this is not testing an approximation
    /// of the production path — it's testing the actual cleanup code that
    /// path calls.
    #[test]
    fn try_create_lock_file_cleans_up_the_lock_file_when_the_write_fails() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("keys.enc.lock");

        // Pre-create the file exactly as `create_new` would have (empty,
        // present at `lock_path`), then hand `write_lock_file_contents` a
        // read-only handle to it so the `write_all` call inside fails.
        fs::write(&lock_path, b"").unwrap();
        let read_only_file = fs::OpenOptions::new().read(true).open(&lock_path).unwrap();

        let err = write_lock_file_contents(&lock_path, read_only_file, b"12345").unwrap_err();

        match err {
            VaultError::Filesystem { permission, .. } => assert_eq!(permission, "lock"),
            other => panic!("expected VaultError::Filesystem, got {other:?}"),
        }
        assert!(
            !lock_path.exists(),
            "a lock file must not survive a write failure that happened right after its own \
             creation — it would otherwise become a permanent phantom lock"
        );
    }

    async fn open_vault(host: &NativeHostPlatform) -> vaultkeeper_core::VaultKeeper {
        vaultkeeper_core::VaultKeeper::init(
            host,
            Some(vaultkeeper_core::vault::VaultKeeperOptions {
                skip_doctor: true,
                ..Default::default()
            }),
        )
        .await
        .unwrap()
    }

    /// Mint an unbound token so the tests exercise key publication without TOFU.
    async fn mint_shared_token(
        vault: &mut vaultkeeper_core::VaultKeeper,
        host: &NativeHostPlatform,
    ) -> Result<String, VaultError> {
        vault
            .setup(
                host,
                "token-key-test",
                "value",
                Some(&vaultkeeper_core::vault::SetupOptions {
                    skip_trust: Some(true),
                    ..Default::default()
                }),
            )
            .await
    }

    /// A caller that was already open uses the published key on its next mint
    /// and sees the configured grace period on its next authorization.
    #[tokio::test]
    async fn open_vaults_follow_published_revocation_and_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let mut reader = open_vault(&host).await;
        let mut writer = open_vault(&host).await;
        let original = mint_shared_token(&mut reader, &host).await.unwrap();

        writer.revoke_key(&host).await.unwrap();
        let replacement = mint_shared_token(&mut reader, &host).await.unwrap();
        assert_eq!(
            writer
                .authorize(&host, &replacement)
                .await
                .unwrap()
                .2
                .key_status,
            vaultkeeper_core::KeyStatus::Current
        );
        assert!(
            matches!(reader.authorize(&host, &original).await, Err(VaultError::KeyRevoked { message }) if message.contains("new token"))
        );

        writer.rotate_key(&host).await.unwrap();
        let (_, _, response) = reader.authorize(&host, &replacement).await.unwrap();
        assert_eq!(response.key_status, vaultkeeper_core::KeyStatus::Previous);
        let refreshed = response
            .rotated_jwt
            .expect("a token sealed with the current key");
        assert_eq!(
            writer
                .authorize(&host, &refreshed)
                .await
                .unwrap()
                .2
                .key_status,
            vaultkeeper_core::KeyStatus::Current
        );
    }

    /// Neither checking nor decrypting the store may fail over to cached keys.
    #[tokio::test]
    async fn open_vault_refuses_tokens_when_metadata_or_reload_fails() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let mut vault = open_vault(&host).await;
        let original = mint_shared_token(&mut vault, &host).await.unwrap();
        let path = dir.path().join("keys.enc");
        std::fs::remove_file(&path).unwrap();
        assert!(
            matches!(vault.authorize(&host, &original).await, Err(VaultError::Filesystem { message, .. }) if message.contains("Restore") && message.contains("retry"))
        );
        assert!(
            matches!(mint_shared_token(&mut vault, &host).await, Err(VaultError::Filesystem { message, .. }) if message.contains("Restore") && message.contains("retry"))
        );

        std::fs::write(path, b"damaged key state").unwrap();
        assert!(
            matches!(vault.authorize(&host, &original).await, Err(VaultError::Decryption { message, .. }) if message.contains("keys.enc") && message.contains("Restore"))
        );
        assert!(
            matches!(mint_shared_token(&mut vault, &host).await, Err(VaultError::Decryption { message, .. }) if message.contains("keys.enc") && message.contains("Restore"))
        );
    }

    /// A profile resolver can hold an open vault across calls. Lease issuance
    /// must follow the on-disk key even if that vault has not authorized a token.
    #[tokio::test]
    async fn profile_secret_lease_mints_with_the_published_replacement_key() {
        use vaultkeeper_core::backend::{InMemoryBackend, SecretBackend};
        use vaultkeeper_core::profile::{ProfileDefaults, load_profile_from_str};
        use vaultkeeper_core::{ResolveOptions, TrustTier, resolve_profile};

        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let mut reader = open_vault(&host).await;
        let mut writer = open_vault(&host).await;
        let profile = load_profile_from_str(
            r#"{"version":1,"name":"lease","entries":{"LEASE":{"secret":"shared","materialize":"lease"}}}"#,
            &ProfileDefaults { ttl_seconds: 60, trust_tier: TrustTier::Dev },
        ).unwrap();
        let backend = InMemoryBackend::new();
        backend
            .store("shared", &"profile-value".into())
            .await
            .unwrap();
        let keeper = vaultkeeper_keeper::Keeper::new(
            Box::new(backend),
            crate::native_audit::NativeAudit::new(dir.path()),
        );
        writer.revoke_key(&host).await.unwrap();
        let mut options = ResolveOptions {
            keeper: &keeper,
            vault: &mut reader,
            host: &host,
            executable_identity: None,
        };

        let env = resolve_profile(&profile, &mut options).await.unwrap();
        let (handle, _, response) = writer.authorize(&host, &env["LEASE"]).await.unwrap();
        assert_eq!(response.key_status, vaultkeeper_core::KeyStatus::Current);
        assert_eq!(
            writer.read_secret(&handle).unwrap().as_str(),
            "profile-value"
        );

        std::fs::remove_file(dir.path().join("keys.enc")).unwrap();
        assert!(
            matches!(resolve_profile(&profile, &mut options).await, Err(VaultError::Filesystem { code: Some(code), message, .. }) if code == "ENOENT" && message.contains("Restore"))
        );
    }

    /// Issue #382: a vault opened before an operator revoked the token key
    /// and recorded lease revocations cannot, by rotating later, bring the
    /// revoked key back or roll back the newer lease metadata; nor can a
    /// snapshot it took earlier be saved over the store.
    #[tokio::test]
    async fn stale_vault_cannot_restore_revoked_keys_or_lease_metadata() {
        use vaultkeeper_core::keys::{
            load_key_state, load_revocation_for_validation, save_key_state,
        };

        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let mut stale = open_vault(&host).await;
        let mut operator = open_vault(&host).await;
        let snapshot = stale.key_manager_mut().snapshot().unwrap();

        operator.revoke_key(&host).await.unwrap();
        let replacement = operator.key_manager().get_current_key().unwrap().id.clone();
        operator.revoke_lease_key(&host, "signer").await.unwrap();
        operator
            .revoke_lease_jti(&host, "revoked-lease", 9_999_999_999)
            .await
            .unwrap();
        let revocation = load_revocation_for_validation(&host, 0).await.unwrap();

        stale.rotate_key(&host).await.unwrap();
        let persisted = load_key_state(&host).await.unwrap().unwrap();
        assert_ne!(persisted.current.id, snapshot.current.id);
        assert_eq!(persisted.previous.unwrap().id, replacement);
        assert!(
            stale
                .key_manager_mut()
                .find_key_by_id(&snapshot.current.id)
                .is_none(),
            "the stale vault must adopt the on-disk state, not keep the revoked key"
        );

        let err = save_key_state(&host, &snapshot).await.unwrap_err();
        assert!(
            matches!(&err, VaultError::Filesystem { code: Some(code), .. } if code == "EEXIST"),
            "{err:?}"
        );
        let after = load_revocation_for_validation(&host, revocation.rev_state_gen)
            .await
            .unwrap();
        assert!(after.rev_state_gen > revocation.rev_state_gen);
        assert!(after.is_jti_revoked("revoked-lease"));
        assert_eq!(after.min_generation_for("signer"), 1);
    }

    /// AC10 (issues #322, #382): a real `session revoke` and a real
    /// `rotateKey` from two separately opened vaults, issued from two
    /// genuinely concurrent tasks on a multi-worker runtime against the same
    /// real `NativeHostPlatform` config directory. Both read-modify-write
    /// under the shared key-state lock, so neither writer's mutation is lost.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ac10_genuinely_concurrent_revoke_and_rotate_lose_neither_mutation() {
        use std::sync::Arc;
        use vaultkeeper_core::keys::{load_key_state, load_revocation_for_validation};

        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let mut rotation = open_vault(&host).await;
        let mut revocation = open_vault(&host).await;
        let original = rotation.key_manager().get_current_key().unwrap().id.clone();

        let host = Arc::new(host);
        let rotate_host = Arc::clone(&host);
        let revoke_host = Arc::clone(&host);
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let rotate_barrier = Arc::clone(&barrier);
        let rotate = tokio::spawn(async move {
            rotate_barrier.wait().await;
            rotation.rotate_key(rotate_host.as_ref()).await.unwrap();
        });
        let revoke = tokio::spawn(async move {
            barrier.wait().await;
            revocation
                .revoke_lease_jti(revoke_host.as_ref(), "concurrent-revoke-jti", 9_999_999_999)
                .await
                .unwrap();
        });
        rotate.await.unwrap();
        revoke.await.unwrap();

        let key_state = load_key_state(host.as_ref()).await.unwrap().unwrap();
        assert_eq!(
            key_state.previous.unwrap().id,
            original,
            "rotateKey's mutation must not be lost to a concurrent session revoke"
        );
        let revocation = load_revocation_for_validation(host.as_ref(), 0)
            .await
            .unwrap();
        assert!(
            revocation.is_jti_revoked("concurrent-revoke-jti"),
            "session revoke's mutation must not be lost to a concurrent rotateKey"
        );
    }

    /// Same shape as the revoke/rotate race above, but with many concurrent
    /// revokers racing each other — the scenario most likely to actually
    /// exercise lock contention (not just a single pairwise race that a fast
    /// filesystem might happen to serialize on its own). Every one of 24
    /// concurrently-issued revocations against a shared jti namespace must
    /// survive.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn ac10_many_genuinely_concurrent_revokers_lose_no_mutation() {
        use std::sync::Arc;
        use vaultkeeper_core::keys::{
            KeyMaterial, KeyStateSnapshot, load_revocation_for_validation, mutate_revocation_state,
            save_key_state,
        };

        const N: usize = 24;

        let dir = tempfile::tempdir().unwrap();
        let host = Arc::new(NativeHostPlatform::new(dir.path().to_path_buf()));

        save_key_state(
            host.as_ref(),
            &KeyStateSnapshot {
                current: KeyMaterial {
                    id: "k-seed".to_string(),
                    key: vec![0x03; 32],
                    created_at: 1_705_314_600,
                },
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap();

        let mut tasks = Vec::with_capacity(N);
        for i in 0..N {
            let task_host = Arc::clone(&host);
            tasks.push(tokio::spawn(async move {
                mutate_revocation_state(task_host.as_ref(), move |state| {
                    state.revoke_jti(format!("jti-{i}"), 9_999_999_999);
                })
                .await
                .unwrap();
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }

        let revocation = load_revocation_for_validation(host.as_ref(), 0)
            .await
            .unwrap();
        for i in 0..N {
            assert!(
                revocation.is_jti_revoked(&format!("jti-{i}")),
                "revocation of jti-{i} was lost to a concurrent writer"
            );
        }
    }

    /// [`NativeHostPlatform`] with a short random pause before each lock-file
    /// delete or rename, like a slow or loaded filesystem. It widens the
    /// windows between a waiter's decision that the lock is stale and its
    /// action on the lock, which is where the issue #459 race lives, so the
    /// stress test below exercises it in tens of iterations rather than
    /// thousands.
    ///
    /// The second field says whether it forwards the native OS-level lock
    /// ([`HostPlatform::try_lock_exclusive`]). Without it the host runs the
    /// `keys.enc.lock` marker protocol alone, as the TypeScript library and
    /// the WASM SDK do.
    struct SlowLockIo(NativeHostPlatform, bool);

    impl SlowLockIo {
        async fn pause_if_lock(path: &Path) {
            let is_lock = path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("keys.enc.lock"));
            if is_lock {
                let mut byte = [0u8; 1];
                getrandom::fill(&mut byte).unwrap();
                tokio::time::sleep(std::time::Duration::from_micros(u64::from(byte[0]) * 8)).await;
            }
        }
    }

    #[async_trait::async_trait]
    impl HostPlatform for SlowLockIo {
        fn key_unlock(&self) -> vaultkeeper_core::backend::KeyUnlock {
            vaultkeeper_core::backend::KeyUnlock::development_plain_key()
        }
        async fn exec(
            &self,
            cmd: &str,
            args: &[&str],
            options: vaultkeeper_core::backend::ExecOptions<'_>,
        ) -> Result<vaultkeeper_core::backend::ExecOutput, VaultError> {
            self.0.exec(cmd, args, options).await
        }
        async fn read_file(&self, path: &Path) -> Result<Vec<u8>, VaultError> {
            self.0.read_file(path).await
        }
        async fn read_regular_file(
            &self,
            path: &Path,
            max_len: u64,
        ) -> Result<Vec<u8>, VaultError> {
            self.0.read_regular_file(path, max_len).await
        }
        async fn write_file(
            &self,
            path: &Path,
            content: &[u8],
            mode: u32,
        ) -> Result<(), VaultError> {
            self.0.write_file(path, content, mode).await
        }
        async fn write_file_if_absent(
            &self,
            path: &Path,
            content: &[u8],
            mode: u32,
        ) -> Result<bool, VaultError> {
            self.0.write_file_if_absent(path, content, mode).await
        }
        async fn publish_file_if_absent(
            &self,
            path: &Path,
            content: &[u8],
        ) -> Result<bool, VaultError> {
            self.0.publish_file_if_absent(path, content).await
        }
        async fn file_exists(&self, path: &Path) -> Result<bool, VaultError> {
            self.0.file_exists(path).await
        }
        async fn canonicalize_path(&self, path: &Path) -> Result<Option<PathBuf>, VaultError> {
            self.0.canonicalize_path(path).await
        }
        async fn delete_file(&self, path: &Path) -> Result<(), VaultError> {
            Self::pause_if_lock(path).await;
            self.0.delete_file(path).await
        }
        async fn rename_file(&self, from: &Path, to: &Path) -> Result<(), VaultError> {
            Self::pause_if_lock(from).await;
            self.0.rename_file(from, to).await
        }
        async fn list_dir(&self, path: &Path) -> Result<Vec<String>, VaultError> {
            self.0.list_dir(path).await
        }
        async fn list_dir_for_lowercase_lookup(
            &self,
            path: &Path,
            include: Box<dyn for<'name> Fn(&'name str) -> bool + Send + Sync>,
        ) -> Result<Vec<String>, VaultError> {
            self.0.list_dir_for_lowercase_lookup(path, include).await
        }
        async fn try_create_lock_file(
            &self,
            path: &Path,
            content: &[u8],
        ) -> Result<(), VaultError> {
            self.0.try_create_lock_file(path, content).await
        }
        async fn file_modified_ms(&self, path: &Path) -> Result<Option<u64>, VaultError> {
            self.0.file_modified_ms(path).await
        }
        async fn try_lock_exclusive(
            &self,
            path: &Path,
        ) -> Result<Option<Box<dyn Send>>, VaultError> {
            if self.1 {
                self.0.try_lock_exclusive(path).await
            } else {
                Err(VaultError::LockingNotSupported {
                    message: "this test host runs the marker protocol alone".to_string(),
                })
            }
        }
        fn supports_atomic_rename(&self) -> bool {
            self.0.supports_atomic_rename()
        }
        fn platform(&self) -> Platform {
            self.0.platform()
        }
        fn config_dir(&self) -> &Path {
            self.0.config_dir()
        }
    }

    /// Issue #459 regression: a lock left by a crashed holder turns stale
    /// while many writers are queued. Without the OS lock, several waiters
    /// can observe the same stale marker and try to take it over at once.
    /// Before takeover was made atomic, one taker could delete the fresh lock
    /// another writer had just created, admitting two holders and losing a
    /// revocation whose call returned `Ok`. [`SlowLockIo`] widens the marker
    /// race windows.
    ///
    /// The native host holds its OS-level lock (`keys.enc.oslock`) around
    /// the marker protocol and state update, closing the fence-to-rename
    /// window among these 48 writers. Every acknowledged revocation must be
    /// on disk afterwards. A waiter can exhaust its OS-lock wait budget,
    /// which must report a timeout before it modifies state. Set
    /// `VAULTKEEPER_LOCK_STRESS_ITERATIONS` to run more rounds.
    ///
    /// It also checks that every iteration lets at least one writer through
    /// and leaves no lock and no `.stale`/`.rel` aside file behind (a phantom
    /// lock put back after its holder left would block writers until it went
    /// stale; tombstones, `.gone`, are expected and swept later).
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn stale_lock_takeover_under_many_writers_never_loses_a_revocation() {
        let iterations = stress_iterations().unwrap_or(25);
        stale_lock_stress(48, iterations, true).await;
    }

    /// The same shape with the OS-level lock hidden, so the writers run the
    /// `keys.enc.lock` marker protocol alone, as TypeScript and WASM SDK
    /// writers do. The deterministic interleaving tests in `keys::storage`
    /// are its regression guarantee; this is a smoke test of the protocol
    /// against the real filesystem.
    ///
    /// By default it runs two writers, which cannot hit the residual
    /// window: a second holder needs the holder's lock to be moved aside by
    /// a mistaken taker and a third writer to create the lock before the
    /// taker puts it back, and with two writers the taker is the only other
    /// writer, busy putting it back. So the default run cannot flake on the
    /// documented residual. It still runs concurrent stale-lock takeover
    /// against the real filesystem and checks for lost revocations and
    /// leftover lock files, but two writers rarely provoke a race, so it is
    /// a smoke test, not a regression guarantee.
    ///
    /// With `VAULTKEEPER_LOCK_STRESS_ITERATIONS` set it runs 48 writers for
    /// that many iterations. There a lost revocation is possible (about once
    /// in 1,500 iterations of this widened-window shape), which is the
    /// residual for writers without an OS lock, documented on `LockFence`;
    /// a failure in that mode reports it rather than a regression.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn marker_protocol_alone_never_loses_a_revocation_with_two_writers() {
        match stress_iterations() {
            Some(iterations) => stale_lock_stress(48, iterations, false).await,
            None => stale_lock_stress(2, 50, false).await,
        }
    }

    /// `VAULTKEEPER_LOCK_STRESS_ITERATIONS`, when set to a number.
    fn stress_iterations() -> Option<usize> {
        std::env::var("VAULTKEEPER_LOCK_STRESS_ITERATIONS")
            .ok()
            .and_then(|value| value.parse().ok())
    }

    /// Run `iterations` rounds of `writers` concurrent revokers queued on a
    /// lock left by a crashed holder that turns stale while they wait (see
    /// the tests above), on a [`SlowLockIo`] native host with or without
    /// its OS-level lock.
    async fn stale_lock_stress(writers: usize, iterations: usize, os_lock: bool) {
        use std::sync::Arc;
        use vaultkeeper_core::keys::{
            KeyMaterial, KeyStateSnapshot, load_revocation_for_validation, mutate_revocation_state,
            save_key_state,
        };

        for iteration in 0..iterations {
            let dir = tempfile::tempdir().unwrap();
            let host = Arc::new(SlowLockIo(
                NativeHostPlatform::new(dir.path().to_path_buf()),
                os_lock,
            ));
            save_key_state(
                host.as_ref(),
                &KeyStateSnapshot {
                    current: KeyMaterial {
                        id: "k-seed".to_string(),
                        key: vec![0x05; 32],
                        created_at: 1_705_314_600,
                    },
                    previous: None,
                    grace_period_expires_at_ms: None,
                },
            )
            .await
            .unwrap();

            // A crashed holder's marker that turns stale a few milliseconds
            // from now, while every writer below is already waiting on it.
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis();
            let marker = (now_ms - 30_000 + 5).to_string();
            fs::write(dir.path().join("keys.enc.lock"), marker).unwrap();

            let start = Arc::new(tokio::sync::Barrier::new(writers));
            let mut tasks = Vec::with_capacity(writers);
            for writer in 0..writers {
                let task_host = Arc::clone(&host);
                let start = Arc::clone(&start);
                tasks.push(tokio::spawn(async move {
                    start.wait().await;
                    let jti = format!("jti-{writer}");
                    let outcome = mutate_revocation_state(task_host.as_ref(), {
                        let jti = jti.clone();
                        move |state| state.revoke_jti(jti, 9_999_999_999)
                    })
                    .await;
                    (jti, outcome)
                }));
            }
            let mut succeeded = Vec::new();
            let mut failed = Vec::new();
            for task in tasks {
                let (jti, outcome) = task.await.unwrap();
                match outcome {
                    Ok(_) => succeeded.push(jti),
                    Err(error) => failed.push((jti, error)),
                }
            }

            let revocation = load_revocation_for_validation(host.as_ref(), 0)
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "iteration {iteration}: cannot read persisted revocations: {error:?}; \
                         writer errors: {failed:#?}"
                    )
                });
            for jti in &succeeded {
                assert!(
                    revocation.is_jti_revoked(jti),
                    "iteration {iteration}: {jti} was reported revoked but is not on disk \
                     ({} of {writers} writers succeeded); writer errors: {failed:#?}",
                    succeeded.len()
                );
            }
            // Native waiters may time out before entering the marker protocol.
            // This fixture expects no fence or release failures under the OS
            // lock. Marker-only writers can report lock errors.
            let os_lock_path = dir.path().join("keys.enc.oslock").display().to_string();
            for (jti, error) in &failed {
                let expected = match error {
                    VaultError::Filesystem {
                        permission,
                        path,
                        code,
                        ..
                    } if permission == "lock" => {
                        !os_lock || (path == &os_lock_path && code.as_deref() == Some("EEXIST"))
                    }
                    _ => false,
                };
                assert!(
                    expected,
                    "iteration {iteration}: unexpected error for {jti}; writer errors: {failed:#?}"
                );
                if os_lock {
                    assert!(
                        !revocation.is_jti_revoked(jti),
                        "iteration {iteration}: {jti} timed out on the OS lock and was found on disk; \
                         writer errors: {failed:#?}"
                    );
                }
            }
            assert!(
                !succeeded.is_empty(),
                "iteration {iteration}: no writer got past the stale lock; \
                 writer errors: {failed:#?}"
            );
            // Every writer has finished: no lock, and no aside file a taker
            // or releaser moved it to, may be left behind (a phantom lock
            // would block the next writer until it went stale).
            let leftovers: Vec<String> = fs::read_dir(dir.path())
                .unwrap()
                .filter_map(|entry| entry.unwrap().file_name().into_string().ok())
                .filter(|name| name == "keys.enc.lock" || name.starts_with("keys.enc.lock."))
                // Tombstones for abandoned markers stay until they are stale.
                .filter(|name| !name.ends_with(".gone"))
                .collect();
            assert!(
                leftovers.is_empty(),
                "iteration {iteration}: lock files left behind: {leftovers:?}; writer errors: {failed:#?}"
            );
            // No writer may still hold a lock: one more write gets through.
            mutate_revocation_state(host.as_ref(), |state| {
                state.revoke_jti("jti-after".to_string(), 9_999_999_999)
            })
            .await
            .unwrap_or_else(|error| {
                panic!("iteration {iteration}: a lock was never released: {error:?}")
            });
        }
    }

    /// Stale-lock takeover, exercised against the real filesystem primitive:
    /// a lock file left behind with a timestamp far in the past (simulating
    /// a holder that crashed or panicked before releasing) does not
    /// permanently wedge acquisition — a fresh `mutate_revocation_state`
    /// call still succeeds.
    #[tokio::test]
    async fn stale_lock_file_does_not_wedge_native_acquisition() {
        use vaultkeeper_core::keys::{KeyMaterial, KeyStateSnapshot};
        use vaultkeeper_core::keys::{mutate_revocation_state, save_key_state};

        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());

        save_key_state(
            &host,
            &KeyStateSnapshot {
                current: KeyMaterial {
                    id: "k-seed".to_string(),
                    key: vec![0x04; 32],
                    created_at: 1_705_314_600,
                },
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap();

        // Simulate an abandoned lock: a lock file whose acquisition
        // timestamp is far enough in the past to be considered stale.
        let lock_path = dir.path().join("keys.enc.lock");
        fs::write(&lock_path, b"0").unwrap();

        // Without takeover this would time out waiting for a lock nothing
        // will ever release.
        mutate_revocation_state(&host, |state| {
            state.revoke_jti("post-takeover-jti", 9_999_999_999);
        })
        .await
        .unwrap();
    }

    /// A zero-byte lock file — left by a writer killed between creating
    /// the file and writing its marker, or by power loss — does not block
    /// key updates forever: once the file is older than the stale threshold
    /// it is reclaimed by its modification time.
    #[tokio::test]
    async fn abandoned_empty_lock_file_is_reclaimed_by_its_age() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let mut vault = open_vault(&host).await;

        let lock_path = dir.path().join("keys.enc.lock");
        let lock = fs::File::create(&lock_path).unwrap();
        lock.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(120))
            .unwrap();
        drop(lock);

        vault.revoke_key(&host).await.unwrap();
        assert!(!lock_path.exists());
    }

    #[tokio::test]
    async fn file_modified_ms_reports_the_modification_time() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let path = dir.path().join("f");
        assert_eq!(host.file_modified_ms(&path).await.unwrap(), None);
        let file = fs::File::create(&path).unwrap();
        let then = std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_700_000_000_123);
        file.set_modified(then).unwrap();
        drop(file);
        assert_eq!(
            host.file_modified_ms(&path).await.unwrap(),
            Some(1_700_000_000_123)
        );
    }

    /// `file_modified_ms` judges the entry itself: a symbolic link or a FIFO
    /// reports `None`, so the key-state lock never reads through one.
    #[cfg(unix)]
    #[tokio::test]
    async fn file_modified_ms_reports_none_for_links_and_fifos() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let target = dir.path().join("target");
        fs::write(&target, b"x").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let fifo = dir.path().join("fifo");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        assert!(host.file_modified_ms(&target).await.unwrap().is_some());
        assert_eq!(host.file_modified_ms(&link).await.unwrap(), None);
        assert_eq!(host.file_modified_ms(&fifo).await.unwrap(), None);
    }

    /// Set the modification time of `path` itself (not a link's target)
    /// without opening it, which would block on a FIFO.
    #[cfg(unix)]
    fn backdate_entry(path: &Path, seconds_ago: i64) {
        let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let then = libc::timespec {
            tv_sec: libc::time_t::try_from(now).unwrap() - seconds_ago,
            tv_nsec: 0,
        };
        let times = [then, then];
        let result = unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                c_path.as_ptr(),
                times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
    }

    /// Review of #480 (second round): the key-state lock's sweep of stale
    /// aside files never follows a symbolic link or reads a FIFO named like
    /// an aside file. Both are left in place and the write completes; before,
    /// the sweep read through the link (deleting it when its target looked
    /// stale) and blocked forever opening the FIFO.
    #[cfg(unix)]
    #[tokio::test]
    async fn key_state_sweep_never_follows_links_or_opens_fifos() {
        use vaultkeeper_core::keys::{
            KeyMaterial, KeyStateSnapshot, load_revocation_for_validation, mutate_revocation_state,
            save_key_state,
        };

        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config");
        let host = NativeHostPlatform::new(config.clone());
        save_key_state(
            &host,
            &KeyStateSnapshot {
                current: KeyMaterial {
                    id: "k-seed".to_string(),
                    key: vec![0x07; 32],
                    created_at: 1_705_314_600,
                },
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap();

        // A stale-looking target outside the config directory.
        let target = dir.path().join("elsewhere");
        fs::write(&target, b"0").unwrap();
        backdate_entry(&target, 120);
        let link = config.join("keys.enc.lock.0123456789abcdef.stale");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        backdate_entry(&link, 120);
        let fifo = config.join("keys.enc.lock.fedcba9876543210.rel");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        backdate_entry(&fifo, 120);

        // Unblocks a reader of the FIFO (and records that one was there):
        // opening it for writing only succeeds while a reader has it open.
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let unblocker = {
            let (done, fifo) = (std::sync::Arc::clone(&done), fifo.clone());
            std::thread::spawn(move || {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                while !done.load(std::sync::atomic::Ordering::SeqCst) {
                    if let Ok(mut writer) = fs::OpenOptions::new()
                        .write(true)
                        .custom_flags(libc::O_NONBLOCK)
                        .open(&fifo)
                    {
                        let _ = writer.write_all(b"0");
                        return true;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                false
            })
        };
        let outcome = mutate_revocation_state(&host, |state| {
            state.revoke_jti("swept-jti", 9_999_999_999);
        })
        .await;
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            !unblocker.join().unwrap(),
            "the sweep opened the FIFO for reading"
        );
        outcome.unwrap();

        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(fs::symlink_metadata(&fifo).is_ok());
        assert_eq!(fs::read(&target).unwrap(), b"0");
        let revocation = load_revocation_for_validation(&host, 0).await.unwrap();
        assert!(revocation.is_jti_revoked("swept-jti"));
    }

    /// The lock is created owner-only from the start, in an owner-only
    /// directory, and leaves no temp file behind whether it wins or loses.
    #[cfg(unix)]
    #[tokio::test]
    async fn try_create_lock_file_is_owner_only_and_leaves_no_temp_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let config = dir.path().join("fresh");
        let lock_path = config.join("keys.enc.lock");

        host.try_create_lock_file(&lock_path, b"1").await.unwrap();
        host.try_create_lock_file(&lock_path, b"2")
            .await
            .unwrap_err();

        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&lock_path), 0o600);
        assert_eq!(mode(&config), 0o700);
        let names: Vec<_> = fs::read_dir(&config)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, vec!["keys.enc.lock".to_string()]);
    }

    /// Record inventories consume filenames, so a matching directory must
    /// never be opened, while a candidate that cannot be resolved for a
    /// reason other than absence is kept for the reader to report.
    #[cfg(unix)]
    #[tokio::test]
    async fn strict_listing_keeps_regular_files_and_unresolvable_candidates() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        fs::create_dir(dir.path().join("616c706861.enc")).unwrap();
        fs::write(dir.path().join("62657461.enc"), b"entry").unwrap();
        symlink("missing", dir.path().join("63.enc")).unwrap();
        symlink("a".repeat(300), dir.path().join("64.enc")).unwrap();
        symlink("a".repeat(300), dir.path().join("metadata.json")).unwrap();

        let mut names = host.list_dir(dir.path()).await.unwrap();
        names.sort();
        assert_eq!(
            names,
            [
                "616c706861.enc",
                "62657461.enc",
                "63.enc",
                "64.enc",
                "metadata.json"
            ]
        );
        assert_eq!(
            host.list_dir_for_lowercase_lookup(dir.path(), Box::new(|name| name.ends_with(".enc")))
                .await
                .unwrap(),
            ["62657461.enc", "64.enc"]
        );
        assert!(
            host.list_dir_for_lowercase_lookup(&dir.path().join("absent"), Box::new(|_| true))
                .await
                .unwrap()
                .is_empty()
        );
        let file = dir.path().join("62657461.enc");
        assert!(matches!(
            host.list_dir_for_lowercase_lookup(&file, Box::new(|_| true)).await,
            Err(VaultError::Filesystem { path, .. }) if path == file.to_string_lossy()
        ));
    }

    // Exercise file and subprocess behavior through the native host. The paired
    // secret-tool double covers argv, stdin, and error classification. The
    // YubiKey fixture isolates pathname behavior from device availability.
    #[cfg(unix)]
    mod stub_tool_backends {
        use super::*;
        use serial_test::serial;
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::sync::Arc;
        use vaultkeeper_core::backend::{
            ListableBackend, SecretBackend, SecretToolBackend, YubikeyBackend,
        };
        use vaultkeeper_stub_tools::{SENTINEL_ENV_VAR, WORLD_PATH_ENV_VAR};

        /// Locates the compiled `vk-stub-secret-tool` binary the same way
        /// `packages/cli-tests`' JS conformance runner locates the
        /// `vaultkeeper` binary: relative to the workspace's `target/debug`.
        /// `cargo test` at the workspace root always builds it first (it's
        /// a bin target of the sibling `vaultkeeper-stub-tools` crate); a
        /// scoped `cargo test -p vaultkeeper-cli` run without that crate
        /// having been built is the one case this returns `None` for.
        fn find_stub_binary() -> Option<std::path::PathBuf> {
            let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let workspace_root = manifest_dir.parent()?.parent()?;
            let candidate = workspace_root
                .join("target")
                .join("debug")
                .join("vk-stub-secret-tool");
            candidate.exists().then_some(candidate)
        }

        /// Exposes test tools on the test process's `PATH` and isolates the
        /// paired double's persisted world. This mutates the environment, hence
        /// `#[serial]`: `NativeHostPlatform::exec` inherits the process
        /// environment wholesale (it has no per-call `PATH` override), so
        /// two of these tests running concurrently would race each other's
        /// `PATH`/sentinel mutation.
        struct Fixture {
            path_dir: tempfile::TempDir,
            _world_dir: tempfile::TempDir,
            previous_path: Option<String>,
        }

        impl Fixture {
            fn new() -> Self {
                let path_dir = tempfile::tempdir().unwrap();

                // The stub is a fresh process per `exec` call, so its
                // `World` (the store `secret-tool store` writes into) must
                // be persisted to a file a later `secret-tool lookup`
                // process reads back from — otherwise every invocation
                // would see an empty world and "store" would appear to
                // silently do nothing.
                let world_dir = tempfile::tempdir().unwrap();
                let world_path = world_dir.path().join("world.json");

                let previous_path = std::env::var("PATH").ok();
                let mut new_path = path_dir.path().display().to_string();
                if let Some(existing) = &previous_path {
                    new_path.push(':');
                    new_path.push_str(existing);
                }
                // SAFETY: serialized by `#[serial]` — no concurrent reader
                // of `PATH`/the sentinel/world-path vars in this process
                // while a `Fixture` is alive.
                unsafe {
                    std::env::set_var("PATH", &new_path);
                    std::env::set_var(SENTINEL_ENV_VAR, "1");
                    std::env::set_var(WORLD_PATH_ENV_VAR, &world_path);
                }

                Self {
                    path_dir,
                    _world_dir: world_dir,
                    previous_path,
                }
            }

            /// Expose the paired double only under this fixture's test command name.
            fn with_secret_tool(stub_binary: &Path) -> Self {
                let fixture = Self::new();
                symlink(stub_binary, fixture.path_dir.path().join("secret-tool")).unwrap();
                fixture
            }

            /// Supply device responses so the inventory tests exercise the real filesystem.
            fn with_yubikey() -> Self {
                let fixture = Self::new();
                let tool = fixture.path_dir.path().join("ykman");
                fs::write(
                    &tool,
                    b"#!/bin/sh\n\
                      case \"$1\" in\n\
                      --version|list) echo test-device ;;\n\
                      otp) echo deadbeefcafe01234567deadbeefcafe01234567 ;;\n\
                      *) exit 1 ;;\n\
                      esac\n",
                )
                .unwrap();
                fs::set_permissions(tool, fs::Permissions::from_mode(0o700)).unwrap();
                fixture
            }
        }

        impl Drop for Fixture {
            fn drop(&mut self) {
                // SAFETY: see `Fixture::new`.
                unsafe {
                    match &self.previous_path {
                        Some(p) => std::env::set_var("PATH", p),
                        None => std::env::remove_var("PATH"),
                    }
                    std::env::remove_var(SENTINEL_ENV_VAR);
                    std::env::remove_var(WORLD_PATH_ENV_VAR);
                }
            }
        }

        #[tokio::test]
        #[serial(stub_tool_path_env)]
        async fn secret_tool_backend_store_retrieve_delete_round_trip_through_the_real_stub_binary()
        {
            let Some(stub_binary) = find_stub_binary() else {
                eprintln!(
                    "skipping: vk-stub-secret-tool not built at target/debug \
                     (run `cargo test` from the workspace root, not `-p vaultkeeper-cli` alone)"
                );
                return;
            };
            let _fixture = Fixture::with_secret_tool(&stub_binary);

            let config_dir = tempfile::tempdir().unwrap();
            let host =
                std::sync::Arc::new(NativeHostPlatform::new(config_dir.path().to_path_buf()));
            let backend = SecretToolBackend::new(host);

            let id = "ac2-round-trip";
            assert!(!backend.exists(id).await.unwrap());

            let value = "s3cret-value \t\r\n";
            backend.store(id, &value.into()).await.unwrap();
            assert!(backend.exists(id).await.unwrap());
            assert_eq!(
                backend.retrieve(id).await.unwrap().as_bytes(),
                value.as_bytes()
            );

            backend.delete(id).await.unwrap();
            assert!(!backend.exists(id).await.unwrap());
        }

        #[tokio::test]
        #[serial(stub_tool_path_env)]
        async fn secret_tool_backend_retrieve_of_a_never_stored_id_classifies_as_secret_not_found()
        {
            let Some(stub_binary) = find_stub_binary() else {
                eprintln!(
                    "skipping: vk-stub-secret-tool not built at target/debug \
                     (run `cargo test` from the workspace root, not `-p vaultkeeper-cli` alone)"
                );
                return;
            };
            let _fixture = Fixture::with_secret_tool(&stub_binary);

            let config_dir = tempfile::tempdir().unwrap();
            let host =
                std::sync::Arc::new(NativeHostPlatform::new(config_dir.path().to_path_buf()));
            let backend = SecretToolBackend::new(host);

            let err = backend.retrieve("never-stored-ac2").await.unwrap_err();
            assert!(
                matches!(
                    err,
                    vaultkeeper_core::errors::VaultError::SecretNotFound { .. }
                ),
                "expected SecretNotFound, got {err:?}"
            );
        }

        /// Stores must publish the directory entry itself, leaving symlink targets alone.
        #[tokio::test]
        #[serial(stub_tool_path_env)]
        async fn yubikey_overwrites_a_symlink_with_a_listed_regular_record() {
            let _fixture = Fixture::with_yubikey();
            let dir = tempfile::tempdir().unwrap();
            let host = Arc::new(NativeHostPlatform::new(dir.path().to_path_buf()));
            let storage = dir.path().join("yubikey");
            fs::create_dir(&storage).unwrap();
            let target = dir.path().join("unrelated");
            fs::write(&target, b"keep this file").unwrap();
            let record = storage.join("7a.enc");
            symlink(&target, &record).unwrap();

            YubikeyBackend::new(host.clone(), false)
                .store("z", &"value".into())
                .await
                .unwrap();

            let reopened = YubikeyBackend::new(host, false);
            assert_eq!(reopened.list().await.unwrap(), ["z"]);
            assert_eq!(reopened.retrieve("z").await.unwrap().as_bytes(), b"value");
            assert!(fs::symlink_metadata(record).unwrap().is_file());
            assert_eq!(fs::read(target).unwrap(), b"keep this file");
        }

        /// Reopening a legacy symlink keeps the credential visible and cleanup removes only the link.
        #[tokio::test]
        #[serial(stub_tool_path_env)]
        async fn yubikey_lists_a_legacy_record_stored_through_a_symlink() {
            let _fixture = Fixture::with_yubikey();
            let dir = tempfile::tempdir().unwrap();
            let host = Arc::new(NativeHostPlatform::new(dir.path().to_path_buf()));
            let storage = dir.path().join("yubikey");
            let record = storage.join("7a.enc");
            let target = storage.join("legacy-target");
            YubikeyBackend::new(host.clone(), false)
                .store("z", &"value".into())
                .await
                .unwrap();
            fs::rename(&record, &target).unwrap();
            symlink(&target, &record).unwrap();
            symlink(&storage, storage.join("61.enc")).unwrap();
            symlink(storage.join("missing"), storage.join("62.enc")).unwrap();
            symlink("63.enc", storage.join("63.enc")).unwrap();
            symlink(target.join("child"), storage.join("64.enc")).unwrap();

            assert!(
                host.list_dir(&storage)
                    .await
                    .unwrap()
                    .iter()
                    .any(|name| name == "7a.enc")
            );
            let reopened = YubikeyBackend::new(host, false);
            assert_eq!(reopened.retrieve("z").await.unwrap().as_bytes(), b"value");
            assert_eq!(reopened.list().await.unwrap(), ["z"]);
            reopened.delete("z").await.unwrap();
            assert!(reopened.list().await.unwrap().is_empty());
            assert!(target.is_file());
        }

        /// On a folding filesystem a case-only rename still aliases the canonical store path.
        #[tokio::test]
        #[serial(stub_tool_path_env)]
        async fn yubikey_lists_a_successful_store_over_an_uppercase_record_name() {
            let _fixture = Fixture::with_yubikey();
            let dir = tempfile::tempdir().unwrap();
            let host = Arc::new(NativeHostPlatform::new(dir.path().to_path_buf()));
            let backend = YubikeyBackend::new(host.clone(), false);
            backend.store("z", &"old value".into()).await.unwrap();
            let storage = dir.path().join("yubikey");
            let canonical = storage.join("7a.enc");
            let uppercase = storage.join("7A.ENC");
            fs::rename(&canonical, &uppercase).unwrap();
            let case_sensitive = !canonical.exists();
            let old_record = fs::read(&uppercase).unwrap();

            let reopened = YubikeyBackend::new(host.clone(), false);
            if case_sensitive {
                assert!(reopened.list().await.unwrap().is_empty());
            } else {
                assert_eq!(
                    reopened.retrieve("z").await.unwrap().as_bytes(),
                    b"old value"
                );
                assert_eq!(reopened.list().await.unwrap(), ["z"]);
            }
            backend.store("z", &"new value".into()).await.unwrap();

            let reopened = YubikeyBackend::new(host, false);
            assert_eq!(reopened.list().await.unwrap(), ["z"]);
            assert_eq!(
                reopened.retrieve("z").await.unwrap().as_bytes(),
                b"new value"
            );
            reopened.delete("z").await.unwrap();
            assert!(reopened.list().await.unwrap().is_empty());
            if case_sensitive {
                assert_eq!(fs::read(uppercase).unwrap(), old_record);
            }
        }

        /// Records are published owner-only through a private stage that never
        /// survives the store, and the index stays a best-effort hint.
        #[tokio::test]
        #[serial(stub_tool_path_env)]
        async fn yubikey_publishes_owner_only_records_without_leftover_stages() {
            let _fixture = Fixture::with_yubikey();
            let dir = tempfile::tempdir().unwrap();
            let host = Arc::new(NativeHostPlatform::new(dir.path().to_path_buf()));
            let backend = YubikeyBackend::new(host.clone(), false);
            backend.store("z", &"first".into()).await.unwrap();
            backend.store("z", &"second".into()).await.unwrap();
            backend.store("\u{fffd}", &"third".into()).await.unwrap();

            let storage = dir.path().join("yubikey");
            let mut names: Vec<_> = fs::read_dir(&storage)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            assert_eq!(names, ["7a.enc", "efbfbd.vk3", "metadata.json"]);
            for name in ["7a.enc", "efbfbd.vk3", "metadata.json"] {
                let mode = fs::metadata(storage.join(name))
                    .unwrap()
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o600, "{name}");
            }
            let index: serde_json::Value =
                serde_json::from_slice(&fs::read(storage.join("metadata.json")).unwrap()).unwrap();
            assert!(index["entries"]["z"].is_string());
            assert!(index["entries"]["\u{fffd}"].is_string());
            assert_eq!(backend.retrieve("z").await.unwrap().as_bytes(), b"second");
        }

        /// Ordinary inventory is independent of an index link whose target cannot be resolved.
        #[tokio::test]
        #[serial(stub_tool_path_env)]
        async fn yubikey_lists_records_when_a_legacy_index_symlink_cannot_be_resolved() {
            let _fixture = Fixture::with_yubikey();
            let dir = tempfile::tempdir().unwrap();
            let host = Arc::new(NativeHostPlatform::new(dir.path().to_path_buf()));
            let backend = YubikeyBackend::new(host.clone(), false);
            backend.store("alpha", &"first value".into()).await.unwrap();
            backend.store("beta", &"second value".into()).await.unwrap();
            let storage = dir.path().join("yubikey");
            let overlong_target = "a".repeat(300);
            let index = storage.join("metadata.json");
            fs::remove_file(&index).unwrap();
            symlink(&overlong_target, &index).unwrap();
            assert_eq!(
                fs::metadata(index).unwrap_err().raw_os_error(),
                Some(libc::ENAMETOOLONG)
            );
            symlink(&overlong_target, storage.join("unrelated.enc")).unwrap();
            // Hexadecimal bytes that cannot represent an ID are unrelated too.
            symlink(overlong_target, storage.join("ff.enc")).unwrap();

            let reopened = YubikeyBackend::new(host, false);
            assert_eq!(
                reopened.retrieve("alpha").await.unwrap().as_bytes(),
                b"first value"
            );
            assert_eq!(
                reopened.retrieve("beta").await.unwrap().as_bytes(),
                b"second value"
            );
            assert_eq!(reopened.list().await.unwrap(), ["alpha", "beta"]);

            // An unreadable record is reported without hiding the others.
            let unreadable_record = storage.join("63.enc");
            symlink("a".repeat(300), &unreadable_record).unwrap();
            assert!(matches!(
                reopened.list().await,
                Err(VaultError::InventoryIncomplete { ids, paths, .. })
                    if ids == ["alpha", "beta"]
                        && paths == [unreadable_record.to_string_lossy()]
            ));
        }

        /// An index entry remains actionable when its file keeps the version marker but is truncated.
        #[tokio::test]
        #[serial(stub_tool_path_env)]
        async fn yubikey_inventory_lists_truncated_indexed_records_for_cleanup() {
            let _fixture = Fixture::with_yubikey();
            let dir = tempfile::tempdir().unwrap();
            let host = Arc::new(NativeHostPlatform::new(dir.path().to_path_buf()));
            let backend = YubikeyBackend::new(host.clone(), false);
            backend.store("alpha", &"first value".into()).await.unwrap();
            backend.store("beta", &"second value".into()).await.unwrap();
            let storage = dir.path().join("yubikey");
            let beta = storage.join("62657461.enc");
            fs::write(
                storage.join("metadata.json"),
                br#"{"entries":{"alpha":"616c706861.enc","beta":"62657461.enc"}}"#,
            )
            .unwrap();
            fs::write(&beta, &fs::read(&beta).unwrap()[..12]).unwrap();

            let reopened = YubikeyBackend::new(host, false);
            assert!(reopened.exists("beta").await.unwrap());
            assert!(matches!(
                reopened.retrieve("beta").await,
                Err(VaultError::Decryption { .. })
            ));
            assert_eq!(reopened.list().await.unwrap(), ["alpha", "beta"]);
            reopened.delete("beta").await.unwrap();
            assert_eq!(reopened.list().await.unwrap(), ["alpha"]);
            assert!(!beta.exists());
        }

        /// A point operation resolves only the requested legacy name, while inventory audits all names.
        #[tokio::test]
        #[serial(stub_tool_path_env)]
        async fn yubikey_legacy_point_operations_ignore_unrelated_unreadable_records() {
            let _fixture = Fixture::with_yubikey();
            let dir = tempfile::tempdir().unwrap();
            let host = Arc::new(NativeHostPlatform::new(dir.path().to_path_buf()));
            let storage = dir.path().join("yubikey");
            fs::create_dir(&storage).unwrap();
            let legacy = storage.join("efbfbd.enc");
            // A v2 GCM record of "legacy value" under U+FFFD and the stub response.
            fs::write(
                &legacy,
                b"2:QkJCQkJCQkJCQkJC:tnIN+c9ZWn2Ju5v5ygVR8g==:xS9WW2ez20Tq9IIK",
            )
            .unwrap();
            fs::write(
                storage.join("metadata.json"),
                br#"{"entries":{"\ufffd":"efbfbd.enc"}}"#,
            )
            .unwrap();

            let id = "\u{fffd}";
            let unrelated = storage.join("63.enc");
            symlink("a".repeat(300), &unrelated).unwrap();
            let reopened = YubikeyBackend::new(host, false);
            assert!(reopened.exists(id).await.unwrap());
            assert_eq!(
                reopened.retrieve(id).await.unwrap().as_bytes(),
                b"legacy value"
            );
            reopened.store(id, &"new value".into()).await.unwrap();
            assert_eq!(
                reopened.retrieve(id).await.unwrap().as_bytes(),
                b"new value"
            );
            reopened.delete(id).await.unwrap();
            assert!(!reopened.exists(id).await.unwrap());
            assert!(matches!(
                reopened.list().await,
                Err(VaultError::InventoryIncomplete { ids, paths, .. })
                    if ids.is_empty() && paths == [unrelated.to_string_lossy()]
            ));
        }

        /// The compact filename preserves the exact ID when ciphertext truncation removes its AAD.
        #[tokio::test]
        #[serial(stub_tool_path_env)]
        async fn yubikey_inventory_lists_truncated_compact_records_for_cleanup() {
            let _fixture = Fixture::with_yubikey();
            let dir = tempfile::tempdir().unwrap();
            let host = Arc::new(NativeHostPlatform::new(dir.path().to_path_buf()));
            let id = "a\u{fffd}b";
            YubikeyBackend::new(host.clone(), false)
                .store(id, &"value".into())
                .await
                .unwrap();
            let record = dir.path().join("yubikey/61efbfbd62.vk3");
            fs::write(&record, &fs::read(&record).unwrap()[..12]).unwrap();

            let reopened = YubikeyBackend::new(host, false);
            assert!(matches!(
                reopened.retrieve(id).await,
                Err(VaultError::Decryption { .. })
            ));
            assert_eq!(reopened.list().await.unwrap(), [id]);
            reopened.delete(id).await.unwrap();
            assert!(reopened.list().await.unwrap().is_empty());
        }

        /// A fresh ambiguous ID fits wherever its original UTF-8 filename fit.
        #[cfg(target_os = "macos")]
        #[tokio::test]
        #[serial(stub_tool_path_env)]
        async fn yubikey_provisions_a_fresh_id_when_the_hashed_path_cannot_fit() {
            let _fixture = Fixture::with_yubikey();
            let dir = tempfile::tempdir().unwrap();
            let mut config = dir.path().canonicalize().unwrap();
            while config.as_os_str().len() < 995 {
                let remaining = 994 - config.as_os_str().len();
                let component = if remaining == 201 {
                    199
                } else {
                    remaining.min(200)
                };
                config.push("a".repeat(component));
            }
            let host = Arc::new(NativeHostPlatform::new(config));
            let backend = YubikeyBackend::new(host.clone(), false);
            let id = "\u{fffd}";
            backend.store("alpha", &"first value".into()).await.unwrap();
            backend.store(id, &"replacement".into()).await.unwrap();

            let reopened = YubikeyBackend::new(host, false);
            assert_eq!(reopened.list().await.unwrap(), ["alpha", id]);
            assert!(reopened.exists(id).await.unwrap());
            assert_eq!(
                reopened.retrieve("alpha").await.unwrap().as_bytes(),
                b"first value"
            );
            assert_eq!(
                reopened.retrieve(id).await.unwrap().as_bytes(),
                b"replacement"
            );
            reopened.delete(id).await.unwrap();
            assert!(!reopened.exists(id).await.unwrap());
            assert_eq!(reopened.list().await.unwrap(), ["alpha"]);
        }

        /// A store can replace a confirmed legacy record when only that filename fits.
        #[cfg(target_os = "macos")]
        #[tokio::test]
        #[serial(stub_tool_path_env)]
        async fn yubikey_overwrites_legacy_record_when_the_exact_path_cannot_fit() {
            let _fixture = Fixture::with_yubikey();
            let dir = tempfile::tempdir().unwrap();
            let mut config = dir.path().canonicalize().unwrap();
            while config.as_os_str().len() < 995 {
                let remaining = 994 - config.as_os_str().len();
                let component = if remaining == 201 {
                    199
                } else {
                    remaining.min(200)
                };
                config.push("a".repeat(component));
            }
            let storage = config.join("yubikey");
            fs::create_dir_all(&storage).unwrap();
            fs::write(storage.join("efbfbd.enc"), b"Salted__older cipher fixture").unwrap();
            fs::write(
                storage.join("metadata.json"),
                br#"{"entries":{"\ufffd":"efbfbd.enc"}}"#,
            )
            .unwrap();

            let host = Arc::new(NativeHostPlatform::new(config));
            let backend = YubikeyBackend::new(host.clone(), false);
            let id = "\u{fffd}";
            assert_eq!(backend.list().await.unwrap(), [id]);
            assert!(backend.exists(id).await.unwrap());
            backend.store(id, &"new value".into()).await.unwrap();

            let reopened = YubikeyBackend::new(host, false);
            assert_eq!(reopened.list().await.unwrap(), [id]);
            assert_eq!(
                reopened.retrieve(id).await.unwrap().as_bytes(),
                b"new value"
            );
            reopened.delete(id).await.unwrap();
            assert!(reopened.list().await.unwrap().is_empty());
            reopened.store(id, &"new credential".into()).await.unwrap();
            assert_eq!(reopened.list().await.unwrap(), [id]);
            assert_eq!(
                reopened.retrieve(id).await.unwrap().as_bytes(),
                b"new credential"
            );
        }

        /// A legacy credential is addressable when the exact filename would exceed PATH_MAX.
        #[cfg(target_os = "macos")]
        #[tokio::test]
        #[serial(stub_tool_path_env)]
        async fn yubikey_keeps_legacy_lookup_and_delete_when_the_exact_path_cannot_fit() {
            let _fixture = Fixture::with_yubikey();
            let dir = tempfile::tempdir().unwrap();
            let mut config = dir.path().canonicalize().unwrap();
            while config.as_os_str().len() < 1000 {
                let remaining = 999 - config.as_os_str().len();
                let component = if remaining == 201 {
                    199
                } else {
                    remaining.min(200)
                };
                config.push("a".repeat(component));
            }
            let storage = config.join("yubikey");
            fs::create_dir_all(&storage).unwrap();
            fs::write(storage.join("efbfbd.enc"), b"Salted__older cipher fixture").unwrap();
            fs::write(
                storage.join("metadata.json"),
                br#"{"entries":{"\ufffd":"efbfbd.enc"}}"#,
            )
            .unwrap();

            let host = Arc::new(NativeHostPlatform::new(config));
            let backend = YubikeyBackend::new(host, false);
            let id = "\u{fffd}";
            assert_eq!(backend.list().await.unwrap(), [id]);
            assert!(backend.exists(id).await.unwrap());
            assert!(
                matches!(backend.retrieve(id).await, Err(VaultError::Decryption { message, .. }) if message.contains("AES-256-CBC"))
            );
            backend.delete(id).await.unwrap();
            assert!(backend.list().await.unwrap().is_empty());
        }

        /// Same-directory staging must fit wherever the canonical short record fits.
        #[cfg(target_os = "macos")]
        #[tokio::test]
        #[serial(stub_tool_path_env)]
        async fn yubikey_stores_short_ids_at_the_macos_path_boundary() {
            let _fixture = Fixture::with_yubikey();
            let dir = tempfile::tempdir().unwrap();
            let mut config = dir.path().canonicalize().unwrap();
            // /yubikey/7a.enc uses 15 of the 1023 path bytes.
            while config.as_os_str().len() < 1008 {
                let remaining = 1007 - config.as_os_str().len();
                let component = if remaining == 201 {
                    199
                } else {
                    remaining.min(200)
                };
                config.push("a".repeat(component));
            }
            let storage = config.join("yubikey");
            fs::create_dir_all(&storage).unwrap();
            fs::write(storage.join("7a.enc"), b"existing record path").unwrap();

            let host = Arc::new(NativeHostPlatform::new(config));
            YubikeyBackend::new(host.clone(), false)
                .store("z", &"value".into())
                .await
                .unwrap();
            let reopened = YubikeyBackend::new(host, false);
            assert_eq!(reopened.list().await.unwrap(), ["z"]);
            assert_eq!(reopened.retrieve("z").await.unwrap().as_bytes(), b"value");
        }
    }

    /// Plant a FIFO at `path`.
    #[cfg(unix)]
    fn mkfifo(path: &Path) {
        let fifo = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: the NUL-terminated pathname remains live for the call.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    }

    /// Run `work` on its own thread and fail, rather than hang the suite, if
    /// it does not finish promptly (a blocking FIFO open never would).
    #[cfg(unix)]
    fn finishes_promptly<T: Send + 'static>(
        what: &str,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(work());
        });
        receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("{what} blocked instead of failing promptly"))
    }

    #[cfg(unix)]
    fn assert_not_regular(result: Result<Vec<u8>, VaultError>, what: &str) {
        assert!(
            matches!(&result, Err(VaultError::Filesystem { code: Some(code), .. }) if code == "ELOOP"),
            "{what} must be refused as not a regular file, got {result:?}"
        );
    }

    /// Issues #467/#471: `read_regular_file` reads a regular file, reports a
    /// missing path as `ENOENT`, and refuses links (dangling or not),
    /// directories and FIFOs, without blocking on the FIFO.
    #[cfg(unix)]
    #[test]
    fn read_regular_file_refuses_links_and_special_files() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let regular = dir.path().join("regular");
        fs::write(&regular, b"bytes").unwrap();
        let link = dir.path().join("link");
        symlink(&regular, &link).unwrap();
        let dangling = dir.path().join("dangling");
        symlink(dir.path().join("missing"), &dangling).unwrap();
        let fifo = dir.path().join("fifo");
        mkfifo(&fifo);
        let root = dir.path().to_path_buf();
        let read = |path: PathBuf| {
            let host = NativeHostPlatform::new(root.clone());
            finishes_promptly("read_regular_file", move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(host.read_regular_file(&path, 1024))
            })
        };

        assert_eq!(read(regular).unwrap(), b"bytes");
        let missing = read(dir.path().join("missing"));
        assert!(
            matches!(&missing, Err(VaultError::Filesystem { code: Some(code), .. }) if code == "ENOENT"),
            "{missing:?}"
        );
        assert_not_regular(read(link), "a link to a regular file");
        assert_not_regular(read(dangling), "a dangling link");
        assert_not_regular(read(dir.path().to_path_buf()), "a directory");
        assert_not_regular(read(fifo), "a FIFO");
        // A socket fails the open itself (`ENXIO`), not as a link does.
        let socket = dir.path().join("socket");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        assert_not_regular(read(socket), "a socket");
    }

    /// Issues #467/#471 on Windows (compile-checked only; CI does not run a
    /// Windows job): a regular file reads, a missing path is `ENOENT`, and a
    /// directory, junction, file symbolic link or directory symbolic link is
    /// refused (`ELOOP`) rather than followed. Creating a symbolic link needs
    /// Developer Mode or a privilege, so those cases are skipped, with a
    /// note, where the link cannot be created.
    #[cfg(windows)]
    #[tokio::test]
    async fn windows_read_regular_file_refuses_links_junctions_and_directories() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let assert_not_regular = |result: Result<Vec<u8>, VaultError>, what: &str| {
            assert!(
                matches!(&result, Err(VaultError::Filesystem { code: Some(code), .. }) if code == "ELOOP"),
                "{what} must be refused as not a regular file, got {result:?}"
            );
        };
        let regular = dir.path().join("regular");
        fs::write(&regular, b"bytes").unwrap();
        let target_dir = dir.path().join("target-dir");
        fs::create_dir(&target_dir).unwrap();

        assert_eq!(
            host.read_regular_file(&regular, 1024).await.unwrap(),
            b"bytes"
        );
        let missing = host
            .read_regular_file(&dir.path().join("missing"), 1024)
            .await;
        assert!(
            matches!(&missing, Err(VaultError::Filesystem { code: Some(code), .. }) if code == "ENOENT"),
            "{missing:?}"
        );
        assert_not_regular(
            host.read_regular_file(&target_dir, 1024).await,
            "a directory",
        );

        // A junction needs no privilege.
        let junction = dir.path().join("junction");
        let created = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&target_dir)
            .status()
            .is_ok_and(|status| status.success());
        if created {
            assert_not_regular(host.read_regular_file(&junction, 1024).await, "a junction");
        } else {
            eprintln!("skipping the junction case: mklink /J failed");
        }

        let file_link = dir.path().join("file-link");
        match std::os::windows::fs::symlink_file(&regular, &file_link) {
            Ok(()) => assert_not_regular(
                host.read_regular_file(&file_link, 1024).await,
                "a file symbolic link",
            ),
            Err(error) => eprintln!("skipping the file symbolic link case: {error}"),
        }
        let dir_link = dir.path().join("dir-link");
        match std::os::windows::fs::symlink_dir(&target_dir, &dir_link) {
            Ok(()) => assert_not_regular(
                host.read_regular_file(&dir_link, 1024).await,
                "a directory symbolic link",
            ),
            Err(error) => eprintln!("skipping the directory symbolic link case: {error}"),
        }
    }

    /// Data reparse points are read through on Windows, as libuv's `lstat`
    /// and the TypeScript library accept them; a name surrogate (symbolic
    /// link, junction or other redirection), an `AF_UNIX` socket or an app
    /// execution alias is refused.
    #[cfg(windows)]
    #[test]
    fn windows_only_data_reparse_tags_are_read_through() {
        // IO_REPARSE_TAG_CLOUD, IO_REPARSE_TAG_CLOUD_1..F, IO_REPARSE_TAG_DEDUP,
        // IO_REPARSE_TAG_WOF, IO_REPARSE_TAG_STORAGE_SYNC (Azure File Sync),
        // IO_REPARSE_TAG_PROJFS, IO_REPARSE_TAG_HSM, IO_REPARSE_TAG_HSM2,
        // IO_REPARSE_TAG_SIS.
        for tag in [
            0x9000_001A,
            0x9000_101A,
            0x9000_F01A,
            0x8000_0013,
            0x8000_0017,
            0x8000_001E,
            0x9000_001C,
            0xC000_0004,
            0x8000_0006,
            0x8000_0007,
        ] {
            assert!(super::windows::is_data_reparse_tag(tag), "{tag:#x}");
        }
        // IO_REPARSE_TAG_AF_UNIX, IO_REPARSE_TAG_SYMLINK,
        // IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_APPEXECLINK,
        // IO_REPARSE_TAG_LX_SYMLINK, IO_REPARSE_TAG_GLOBAL_REPARSE and an
        // arbitrary name-surrogate tag.
        for tag in [
            0x8000_0023,
            0xA000_000C,
            0xA000_0003,
            0x8000_001B,
            0xA000_001D,
            0xA000_0019,
            0x2000_1234,
        ] {
            assert!(!super::windows::is_data_reparse_tag(tag), "{tag:#x}");
        }
    }

    /// `ERROR_INVALID_FUNCTION`, `ERROR_NOT_SUPPORTED` and
    /// `ERROR_INVALID_PARAMETER` mean the file system lacks an information
    /// class, so identity falls back to `GetFileInformationByHandle`; any
    /// other error (access denied, a sharing violation) is reported as is.
    #[cfg(windows)]
    #[test]
    fn windows_unsupported_information_class_errors() {
        for code in [1, 50, 87] {
            assert!(super::windows::is_class_unsupported(Some(code)), "{code}");
        }
        for code in [5, 6, 32] {
            assert!(!super::windows::is_class_unsupported(Some(code)), "{code}");
        }
        assert!(!super::windows::is_class_unsupported(None));
    }

    /// A file larger than the cap is refused from its `fstat` size, before
    /// any of it is read: a sparse 1 TiB file returns `EFBIG` at once rather
    /// than being buffered. A file exactly at the cap is read.
    #[cfg(unix)]
    #[tokio::test]
    async fn read_regular_file_refuses_a_file_over_the_cap_without_reading_it() {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHostPlatform::new(dir.path().to_path_buf());
        let sparse = dir.path().join("sparse");
        fs::File::create(&sparse).unwrap().set_len(1 << 40).unwrap();
        let result = host.read_regular_file(&sparse, 16 * 1024 * 1024).await;
        assert!(
            matches!(&result, Err(VaultError::Filesystem { code: Some(code), .. }) if code == "EFBIG"),
            "an oversized file must be refused, got {result:?}"
        );

        let exact = dir.path().join("exact");
        fs::write(&exact, [7u8; 32]).unwrap();
        assert_eq!(host.read_regular_file(&exact, 32).await.unwrap(), [7u8; 32]);
        let result = host.read_regular_file(&exact, 31).await;
        assert!(
            matches!(&result, Err(VaultError::Filesystem { code: Some(code), .. }) if code == "EFBIG"),
            "a file one byte over the cap must be refused, got {result:?}"
        );
    }

    /// The record scan that guards creating `.keys.wrap` never follows a
    /// link or blocks on a FIFO in `signing/`, a directory a configured file
    /// store can share: a FIFO planted there counts as a dependent record
    /// (it cannot be read), so enrollment is refused promptly instead of
    /// hanging in an open that waits for a writer.
    #[cfg(unix)]
    #[test]
    fn signing_enrollment_does_not_block_on_a_fifo_planted_in_the_signing_directory() {
        use std::sync::Arc;
        use vaultkeeper_core::backend::{FileBackend, SigningBackend};
        use vaultkeeper_core::types::SigningAlgorithm;

        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().to_path_buf();
        fs::create_dir_all(config_dir.join("signing")).unwrap();
        mkfifo(&config_dir.join("signing").join("planted.enc"));
        let host_dir = config_dir.clone();
        let result = finishes_promptly("signing enrollment", move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(
                    FileBackend::new(Arc::new(NativeHostPlatform::new(host_dir)))
                        .generate_signing_key("release", SigningAlgorithm::MlDsa87),
                )
        });
        assert!(
            matches!(&result, Err(VaultError::Decryption { message, .. })
                if message.contains("planted.enc")),
            "a FIFO in signing/ must count as a sealed record, got {result:?}"
        );
        assert!(!config_dir.join(".keys.wrap").exists());
    }

    /// Issue #471: with `.keys.wrap` present, signing operations read the
    /// target id's own records in `signing/` (which a configured file store
    /// can share) without following links or blocking on a FIFO. Each
    /// operation fails promptly with `ELOOP` instead of hanging in an open
    /// that waits for a writer, or loading another identity through a link.
    #[cfg(unix)]
    #[test]
    fn signing_operations_do_not_block_on_or_follow_their_own_planted_records() {
        use std::os::unix::fs::symlink;
        use std::sync::Arc;
        use vaultkeeper_core::backend::{FileBackend, SigningBackend};
        use vaultkeeper_core::types::SigningAlgorithm;

        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().to_path_buf();
        let backend = {
            let config_dir = config_dir.clone();
            move || FileBackend::new(Arc::new(NativeHostPlatform::new(config_dir.clone())))
        };
        let run = |work: std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), VaultError>> + Send>,
        >| {
            finishes_promptly("signing operation", move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(work)
            })
        };
        let enroll = |id: &'static str| {
            let backend = backend.clone();
            run(Box::pin(async move {
                backend()
                    .generate_signing_key(id, SigningAlgorithm::MlDsa87)
                    .await
            }))
        };
        let public_key = |id: &'static str| {
            let backend = backend.clone();
            run(Box::pin(async move {
                backend().get_public_key(id).await.map(drop)
            }))
        };
        let sign = |id: &'static str| {
            let backend = backend.clone();
            run(Box::pin(async move {
                backend()
                    .sign_for_key(id, "unavailable", SigningAlgorithm::MlDsa87, b"payload")
                    .await
                    .map(drop)
            }))
        };
        let assert_refused = |result: Result<(), VaultError>, what: &str| {
            assert!(
                matches!(&result, Err(VaultError::Filesystem { code: Some(code), .. }) if code == "ELOOP"),
                "{what} must be refused as not a regular file, got {result:?}"
            );
        };

        enroll("real").unwrap();
        assert!(config_dir.join(".keys.wrap").is_file());
        let signing = config_dir.join("signing");
        // `<hex(id)>` is `62` for "b", `63` for "c", `64` for "d", `65` for "e".
        mkfifo(&signing.join("62.enc"));
        mkfifo(&signing.join("63.sig"));
        symlink(signing.join("7265616c.sig"), signing.join("64.sig")).unwrap();
        symlink(signing.join("7265616c.sig"), signing.join("65.enc")).unwrap();

        assert_refused(enroll("b"), "enrolling over a FIFO at .enc");
        assert_refused(enroll("e"), "enrolling over a link at .enc");
        for id in ["b", "c", "d", "e"] {
            assert_refused(public_key(id), id);
            assert_refused(sign(id), id);
        }
        public_key("real").unwrap();
    }

    /// A socket planted at an entry name is omitted from `list`, as a link
    /// or FIFO is, instead of being listed as an unreadable secret.
    #[cfg(unix)]
    #[tokio::test]
    async fn file_store_list_omits_a_socket_planted_as_an_entry() {
        use std::sync::Arc;
        use vaultkeeper_core::backend::{FileBackend, ListableBackend, SecretBackend};

        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("s");
        let mut config = vaultkeeper_core::config::default_config();
        config.backends[0].path = Some(store.display().to_string());
        let backend = FileBackend::from_config(
            Arc::new(NativeHostPlatform::new(dir.path().join("config"))),
            &config,
        )
        .unwrap();
        backend.store("kept", &"value".into()).await.unwrap();
        // `<hex("a")>.sec`; kept short for the socket path length limit.
        let _listener = std::os::unix::net::UnixListener::bind(store.join("61.sec")).unwrap();

        assert_eq!(backend.list().await.unwrap(), ["kept"]);
        let result = backend.retrieve("a").await;
        assert!(
            matches!(&result, Err(VaultError::Filesystem { code: Some(code), .. }) if code == "ELOOP"),
            "retrieving a socket entry must fail as not regular, got {result:?}"
        );
    }

    /// A native host whose alias checks always pass, as they do when an entry
    /// is swapped for a link after `FileBackend` checked it. Everything else
    /// is the real native host.
    #[cfg(unix)]
    struct SwappedAfterCheck(NativeHostPlatform);

    #[cfg(unix)]
    #[async_trait::async_trait]
    impl HostPlatform for SwappedAfterCheck {
        fn key_unlock(&self) -> vaultkeeper_core::backend::KeyUnlock {
            vaultkeeper_core::backend::KeyUnlock::development_plain_key()
        }
        async fn exec(
            &self,
            cmd: &str,
            args: &[&str],
            options: ExecOptions<'_>,
        ) -> Result<ExecOutput, VaultError> {
            self.0.exec(cmd, args, options).await
        }
        async fn read_file(&self, path: &Path) -> Result<Vec<u8>, VaultError> {
            self.0.read_file(path).await
        }
        async fn read_regular_file(
            &self,
            path: &Path,
            max_len: u64,
        ) -> Result<Vec<u8>, VaultError> {
            self.0.read_regular_file(path, max_len).await
        }
        async fn write_file(&self, path: &Path, bytes: &[u8], mode: u32) -> Result<(), VaultError> {
            self.0.write_file(path, bytes, mode).await
        }
        async fn write_file_if_absent(
            &self,
            path: &Path,
            bytes: &[u8],
            mode: u32,
        ) -> Result<bool, VaultError> {
            self.0.write_file_if_absent(path, bytes, mode).await
        }
        async fn publish_file_if_absent(
            &self,
            path: &Path,
            bytes: &[u8],
        ) -> Result<bool, VaultError> {
            self.0.publish_file_if_absent(path, bytes).await
        }
        async fn file_exists(&self, path: &Path) -> Result<bool, VaultError> {
            self.0.file_exists(path).await
        }
        async fn canonicalize_path(&self, path: &Path) -> Result<Option<PathBuf>, VaultError> {
            Ok(Some(path.to_path_buf()))
        }
        async fn delete_file(&self, path: &Path) -> Result<(), VaultError> {
            self.0.delete_file(path).await
        }
        async fn rename_file(&self, from: &Path, to: &Path) -> Result<(), VaultError> {
            self.0.rename_file(from, to).await
        }
        async fn list_dir(&self, path: &Path) -> Result<Vec<String>, VaultError> {
            self.0.list_dir(path).await
        }
        fn platform(&self) -> Platform {
            self.0.platform()
        }
        fn config_dir(&self) -> &Path {
            self.0.config_dir()
        }
    }

    /// Issues #467/#471: an entry or `.key` swapped for a link after the
    /// alias check is refused at the read, not followed into another store.
    /// Reading by path would follow both links and return the other store's
    /// secret.
    #[cfg(unix)]
    #[tokio::test]
    async fn file_store_refuses_entries_and_keys_swapped_for_links_after_the_check() {
        use std::os::unix::fs::symlink;
        use std::sync::Arc;
        use vaultkeeper_core::backend::{FileBackend, ListableBackend, SecretBackend};

        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().join("config");
        let open = |store: &Path, host: Arc<dyn HostPlatform>| {
            let mut config = vaultkeeper_core::config::default_config();
            config.backends[0].path = Some(store.display().to_string());
            FileBackend::from_config(host, &config).unwrap()
        };
        let native = || Arc::new(NativeHostPlatform::new(config_dir.clone()));
        let (victim, other) = (dir.path().join("victim"), dir.path().join("other"));
        open(&victim, native())
            .store("a", &"victim".into())
            .await
            .unwrap();
        open(&other, native())
            .store("a", &"other".into())
            .await
            .unwrap();
        // `<hex("a")>` is `61`; a store apart from signing uses the `.enc` name.
        let entry = |store: &Path| store.join("61.enc");
        assert!(entry(&victim).is_file() && entry(&other).is_file());
        let swapped = || {
            open(
                &victim,
                Arc::new(SwappedAfterCheck(NativeHostPlatform::new(
                    config_dir.clone(),
                ))),
            )
        };

        // Only `.key` is swapped: the entry is a copy of the other store's,
        // and following the link would decrypt it with the other store's key.
        fs::copy(entry(&other), entry(&victim)).unwrap();
        fs::remove_file(victim.join(".key")).unwrap();
        symlink(other.join(".key"), victim.join(".key")).unwrap();
        let error = swapped().retrieve("a").await.unwrap_err();
        assert!(
            matches!(&error, VaultError::Filesystem { code: Some(code), path, .. }
                if code == "ELOOP" && path.ends_with(".key")),
            "a linked .key must be refused, got {error:?}"
        );

        // Now the entry too is a link to the other store's entry.
        fs::remove_file(entry(&victim)).unwrap();
        symlink(entry(&other), entry(&victim)).unwrap();
        let error = swapped().retrieve("a").await.unwrap_err();
        assert!(
            matches!(&error, VaultError::Filesystem { code: Some(code), path, .. }
                if code == "ELOOP" && path.ends_with("61.enc")),
            "a linked entry must be refused, got {error:?}"
        );
        assert_eq!(swapped().list().await.unwrap(), Vec::<String>::new());
        assert_eq!(
            open(&other, native())
                .retrieve("a")
                .await
                .unwrap()
                .as_bytes(),
            b"other"
        );
    }

    /// Issues #467/#471: a FIFO planted at an entry name makes `retrieve`
    /// fail and `list` omit it promptly, instead of blocking forever in an
    /// open that waits for a writer.
    #[cfg(unix)]
    #[test]
    fn file_store_does_not_block_on_a_fifo_planted_as_an_entry() {
        use std::sync::Arc;
        use vaultkeeper_core::backend::{FileBackend, ListableBackend, SecretBackend};

        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().join("config");
        let store = dir.path().join("custom");
        let backend = move || {
            let mut config = vaultkeeper_core::config::default_config();
            config.backends[0].path = Some(store.display().to_string());
            (
                FileBackend::from_config(
                    Arc::new(NativeHostPlatform::new(config_dir.clone())),
                    &config,
                )
                .unwrap(),
                store.clone(),
            )
        };
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        };
        let (setup, store) = backend();
        runtime()
            .block_on(setup.store("kept", &"value".into()))
            .unwrap();
        // `<hex("a")>.sec` and `<hex("b")>.enc`.
        mkfifo(&store.join("61.sec"));
        mkfifo(&store.join("62.enc"));

        for id in ["a", "b"] {
            let backend = backend.clone();
            let result = finishes_promptly("retrieve", move || {
                runtime().block_on(backend().0.retrieve(id))
            });
            assert!(
                matches!(&result, Err(VaultError::Filesystem { code: Some(code), .. }) if code == "ELOOP"),
                "retrieving a FIFO entry must fail, got {result:?}"
            );
        }
        let listed = finishes_promptly("list", move || runtime().block_on(backend().0.list()));
        assert_eq!(listed.unwrap(), ["kept"]);
    }
}
