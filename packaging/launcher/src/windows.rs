use std::{
    env,
    fs::Metadata,
    io,
    os::windows::{
        fs::MetadataExt,
        io::{FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::Command,
    ptr::null,
};
use windows_sys::{
    Win32::{
        Foundation::*,
        System::{JobObjects::*, Threading::*},
        UI::WindowsAndMessaging::*,
    },
    core::w,
};

pub use crate::windows_package::{UI, check_package};

pub fn base() -> io::Result<PathBuf> {
    env::var_os("APPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other("Missing APPDATA"))
}

pub fn check_dir(meta: &Metadata) -> io::Result<()> {
    const REPARSE_POINT: u32 = 0x400;
    if !meta.is_dir() || meta.file_attributes() & REPARSE_POINT != 0 {
        return Err(io::Error::other("Invalid Lumi-Rill directory"));
    }
    Ok(())
}

pub fn acquire(_: &Path) -> io::Result<Option<OwnedHandle>> {
    unsafe {
        let mutex = CreateMutexW(null(), 0, w!("Local\\LumiDesktop-9091"));
        let error = GetLastError();
        if mutex.is_null() {
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        let guard = OwnedHandle::from_raw_handle(mutex);
        if error == ERROR_ALREADY_EXISTS {
            let hwnd = FindWindowW(null(), w!("Lumi"));
            if hwnd.is_null() {
                return Err(io::Error::other("Lumi is already running"));
            }
            ShowWindow(
                hwnd,
                if IsIconic(hwnd) != 0 {
                    SW_RESTORE
                } else {
                    SW_SHOW
                },
            );
            SetForegroundWindow(hwnd);
            return Ok(None);
        }
        join_job()?;
        Ok(Some(guard))
    }
}

pub fn join_job() -> io::Result<()> {
    // Join before spawning so a worker cannot escape on a startup race.
    unsafe {
        let job = CreateJobObjectW(null(), null());
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        let handle = OwnedHandle::from_raw_handle(job);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK;
        if SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of_val(&limits) as u32,
        ) == 0
            || AssignProcessToJobObject(job, GetCurrentProcess()) == 0
        {
            return Err(io::Error::last_os_error());
        }
        // Closing this would also kill the launcher. Let process exit close it.
        std::mem::forget(handle);
        Ok(())
    }
}

pub fn configure(cmd: &mut Command) {
    // The launcher owns the only writer. CREATE_NO_WINDOW has no console
    // to signal; closing Child::stdin requests an orderly daemon shutdown.
    cmd.creation_flags(CREATE_NO_WINDOW)
        .arg("--exit-on-stdin-eof")
        .stdin(std::process::Stdio::piped());
}
pub fn cleanup(_: u32) {} // Job object owns descendants.
pub fn report(message: &str) {
    let wide: Vec<u16> = message.encode_utf16().chain([0]).collect();
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            wide.as_ptr(),
            w!("Lumi"),
            MB_ICONERROR,
        );
    }
}
