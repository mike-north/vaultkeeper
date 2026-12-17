//! Opens the audit file with a user-only protected DACL on Windows. The same
//! handle is checked and used for appending, without following reparse points.
use std::ffi::{CStr, CString, c_void};
use std::fs::{self, File};
use std::io::{self, Error, ErrorKind};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{
    GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorA, ConvertSidToStringSidA,
    ConvertStringSecurityDescriptorToSecurityDescriptorA, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetTokenInformation, OWNER_SECURITY_INFORMATION,
    SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_READ, FILE_SHARE_WRITE,
    GetFileInformationByHandle, OPEN_ALWAYS,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Security descriptor and SID strings returned by Win32 use LocalAlloc.
struct LocalAllocation<T>(*mut T);

impl<T> Drop for LocalAllocation<T> {
    fn drop(&mut self) {
        // SAFETY: this pointer came from a successful Win32 call documented
        // to transfer a LocalAlloc allocation to the caller.
        unsafe { LocalFree(self.0.cast()) };
    }
}

impl LocalAllocation<u8> {
    /// Copy an API-produced, nul-terminated SID or descriptor string.
    fn ascii_string(&self) -> io::Result<String> {
        // SAFETY: called only on the two string outputs, which remain live
        // for this borrow and contain a nul terminator.
        unsafe { CStr::from_ptr(self.0.cast()) }
            .to_str()
            .map(str::to_owned)
            .map_err(|_| ErrorKind::InvalidData.into())
    }
}

/// Identify the actual user principal, even if the token's default owner is
/// a group. Using a protected DACL excludes inherited grants from that group
/// or from the directory's default permissions.
fn current_user_sid() -> io::Result<String> {
    let mut token = null_mut();
    // SAFETY: the process pseudo-handle is valid and token is an output slot.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: OpenProcessToken gave this caller ownership of the handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut length = 0;
    // SAFETY: a null buffer with zero length queries the required size.
    unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut length) };
    let bytes = usize::try_from(length).map_err(|_| ErrorKind::InvalidData)?;
    if bytes < size_of::<TOKEN_USER>() {
        return Err(Error::last_os_error());
    }
    let mut buffer = vec![0usize; bytes.div_ceil(size_of::<usize>())];
    // SAFETY: the buffer is aligned for TOKEN_USER and holds at least length bytes.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            length,
            &mut length,
        )
    };
    if ok == 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: TokenUser initialized the structure and its SID points into the live buffer.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let mut sid = null_mut();
    // SAFETY: the SID is live and sid is an output pointer.
    if unsafe { ConvertSidToStringSidA(user.User.Sid, &mut sid) } == 0 {
        return Err(Error::last_os_error());
    }
    LocalAllocation(sid).ascii_string()
}

/// Compare just the owner and DACL. The system may mark a DACL as processed
/// by auto-inheritance even when its protected status excludes inherited ACEs.
fn owner_and_acl(descriptor: &LocalAllocation<c_void>) -> io::Result<String> {
    let mut acl = null_mut();
    // SAFETY: descriptor is a live security descriptor and acl is an output slot.
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorA(
            descriptor.0,
            SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut acl,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(Error::last_os_error());
    }
    Ok(LocalAllocation(acl)
        .ascii_string()?
        .replacen("D:PAI(", "D:P(", 1))
}

/// Create with an explicit owner-only descriptor, or verify that policy on
/// the existing file. No read or write of record data occurs before this check.
pub(super) fn open_private_append(path: &Path) -> io::Result<File> {
    let sid = current_user_sid()?;
    let sddl = CString::new(format!("O:{sid}D:P(A;;FA;;;{sid})"))?;
    let mut descriptor = null_mut();
    // SAFETY: sddl is a live nul-terminated string and descriptor is an output slot.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorA(
            sddl.as_ptr().cast(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(Error::last_os_error());
    }
    let expected = LocalAllocation(descriptor);
    let attrs = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
            .expect("Win32 structure size fits a DWORD"),
        lpSecurityDescriptor: expected.0,
        bInheritHandle: 0,
    };
    let parent = path
        .parent()
        .expect("audit file is inside the config directory");
    let leaf = path.file_name().expect("audit file has a fixed name");
    let absolute = fs::canonicalize(parent)?.join(leaf);
    let name: Vec<u16> = absolute.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: name is nul-terminated and attrs and its descriptor outlive
    // CreateFileW. OPEN_ALWAYS preserves existing contents and permissions.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &attrs,
            OPEN_ALWAYS,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(Error::last_os_error());
    }
    // SAFETY: the successful CreateFileW call transferred a unique handle.
    let file = unsafe { File::from_raw_handle(handle) };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle remains owned by file and info is writable.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(Error::last_os_error());
    }
    if !file.metadata()?.is_file()
        || info.nNumberOfLinks != 1
        || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let mut descriptor = null_mut();
    // SAFETY: file is live. Only the descriptor is requested as an output.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(Error::from_raw_os_error(status.cast_signed()));
    }
    let actual = LocalAllocation(descriptor);
    if owner_and_acl(&actual)? != owner_and_acl(&expected)? {
        return Err(ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}
