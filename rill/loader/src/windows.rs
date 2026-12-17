use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

// TempDir inherits its parent's ACL on Windows. Create the staging directory
// atomically with a protected DACL granting only owner rights and LocalSystem.
pub(super) fn private_child(parent: &Path) -> io::Result<PathBuf> {
    let path = parent.join("private");
    let name: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let sddl = windows_sys::w!("D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)");
    let mut descriptor = null_mut();
    // SAFETY: the SDDL is NUL terminated; descriptor receives LocalAlloc memory.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl,
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // SAFETY: name and attributes remain valid until CreateDirectoryW returns.
    let created = unsafe { CreateDirectoryW(name.as_ptr(), &attributes) };
    let error = (created == 0).then(io::Error::last_os_error);
    // SAFETY: the allocated descriptor is no longer referenced by Windows.
    unsafe { LocalFree(descriptor) };
    match error {
        Some(error) => Err(error),
        None => Ok(path),
    }
}
