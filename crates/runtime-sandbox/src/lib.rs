//! Audited OS-level sandbox leaf crate for `teamslite-runtime`.
//!
//! All `unsafe` Win32 Job Object / Unix `prctl` FFI is isolated here so
//! `platform`, `runtime-host`, and `runtime` remain `#![forbid(unsafe_code)]`.

use std::process::{Child, Command};

use platform::{SandboxError, SandboxPolicy};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SandboxApplyError {
    #[error("sandbox policy validation failed: {0}")]
    Policy(#[from] SandboxError),
    #[error("OS sandbox setup failed: {0}")]
    Os(#[from] std::io::Error),
}

/// Describes which OS sandbox controls are active for a worker process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxStatus {
    pub enforced_mechanisms: &'static [&'static str],
}

/// Owns OS sandbox handles (such as a Windows Job Object) for the lifetime of
/// the worker process.
pub struct SandboxGuard {
    #[cfg(windows)]
    job: windows_sys::Win32::Foundation::HANDLE,
}

impl SandboxGuard {
    pub fn status(&self) -> SandboxStatus {
        #[cfg(windows)]
        {
            SandboxStatus {
                enforced_mechanisms: &[
                    "windows-job-active-process-1",
                    "windows-job-kill-on-close",
                    "windows-job-ui-restrictions",
                ],
            }
        }
        #[cfg(target_os = "linux")]
        {
            SandboxStatus {
                enforced_mechanisms: &[
                    "linux-no-new-privs",
                    "linux-pr-set-dumpable-0",
                    "linux-rlimit-core-0",
                    "linux-landlock-best-effort",
                ],
            }
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            SandboxStatus {
                enforced_mechanisms: &["process-isolation"],
            }
        }
    }
}

#[cfg(windows)]
// Safety: `HANDLE` is an owned Win32 kernel Job Object handle closed once on Drop.
unsafe impl Send for SandboxGuard {}
#[cfg(windows)]
unsafe impl Sync for SandboxGuard {}

impl Drop for SandboxGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        if !self.job.is_null() {
            // Safety: `self.job` is a valid handle returned by `CreateJobObjectW`.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.job);
            }
            self.job = std::ptr::null_mut();
        }
    }
}

/// Configures pre-spawn OS hardening on `cmd` (Unix `pre_exec` `PR_SET_NO_NEW_PRIVS`,
/// `PR_SET_DUMPABLE=0`, and `RLIMIT_CORE=0`).
pub fn configure_command(
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] cmd: &mut Command,
    policy: &SandboxPolicy,
) -> Result<(), SandboxApplyError> {
    policy.validate()?;

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        let writable_dirs = policy.writable_dirs.clone();
        let raw_program = std::path::PathBuf::from(cmd.get_program());
        let program = std::fs::canonicalize(&raw_program).unwrap_or(raw_program);
        // Safety: `prctl`, `setrlimit`, and Landlock syscalls are invoked in `pre_exec`
        // before exec'ing the untrusted worker binary.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let rlim = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_CORE, &rlim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                apply_landlock_best_effort(&writable_dirs, &program)?;
                Ok(())
            });
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_landlock_best_effort(
    writable_dirs: &[std::path::PathBuf],
    program: &std::path::Path,
) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }

    #[repr(C)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
    const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
    const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
    const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
    const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
    const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;

    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

    let read_access =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    let write_access = read_access
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG;
    let handled = write_access
        | LANDLOCK_ACCESS_FS_MAKE_CHAR
        | LANDLOCK_ACCESS_FS_MAKE_SOCK
        | LANDLOCK_ACCESS_FS_MAKE_FIFO
        | LANDLOCK_ACCESS_FS_MAKE_BLOCK
        | LANDLOCK_ACCESS_FS_MAKE_SYM;

    let attr = LandlockRulesetAttr {
        handled_access_fs: handled,
    };
    let ruleset_fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &raw const attr,
            std::mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    } as libc::c_int;
    if ruleset_fd < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) {
            return Ok(());
        }
        return Err(err);
    }

    let file_bits =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE;
    let add_path = |path: &std::path::Path, access: u64| {
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return;
        };
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let fstat_ok = unsafe { libc::fstat(fd, &mut st) } == 0;
        let is_dir = fstat_ok && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        let effective_access = if is_dir { access } else { access & file_bits };
        if effective_access != 0 {
            let path_attr = LandlockPathBeneathAttr {
                allowed_access: effective_access,
                parent_fd: fd,
            };
            unsafe {
                let _ = libc::syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH,
                    &raw const path_attr,
                    0u32,
                );
            }
        }
        unsafe {
            libc::close(fd);
        }
    };

    for ro in [
        "/usr",
        "/lib",
        "/lib64",
        "/etc/ld.so.cache",
        "/etc/ssl",
        "/etc/ca-certificates",
        "/etc/pki",
        "/etc/resolv.conf",
        "/etc/nsswitch.conf",
        "/etc/hosts",
        "/etc/host.conf",
        "/etc/gai.conf",
        "/etc/services",
        "/etc/protocols",
        "/run/systemd/resolve",
    ] {
        add_path(std::path::Path::new(ro), read_access);
    }
    add_path(
        program,
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE,
    );
    for rw in writable_dirs {
        add_path(rw, write_access);
    }

    let restricted = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
    unsafe {
        libc::close(ruleset_fd);
    }
    if restricted < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Attaches post-spawn OS sandbox restrictions to `child` (on Windows, assigns
/// the child to a restricted Job Object with `ActiveProcessLimit = 1`,
/// `KILL_ON_JOB_CLOSE`, and UI clipboard/desktop restrictions).
pub fn attach_child(
    #[cfg_attr(not(windows), allow(unused_variables))] child: &Child,
    policy: &SandboxPolicy,
) -> Result<SandboxGuard, SandboxApplyError> {
    policy.validate()?;

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_DESKTOP,
            JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS,
            JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
            JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };

        // Safety: Creating an anonymous Job Object with null security attributes/name.
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            return Err(std::io::Error::last_os_error().into());
        }

        // Safety: Zero-initialized POD struct populated before `SetInformationJobObject`.
        let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        ext.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        ext.BasicLimitInformation.ActiveProcessLimit = 1;

        let ok_ext = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw const ext).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok_ext == 0 {
            let err = std::io::Error::last_os_error();
            unsafe { CloseHandle(job) };
            return Err(err.into());
        }

        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_EXITWINDOWS
                | JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                | JOB_OBJECT_UILIMIT_GLOBALATOMS,
        };
        let ok_ui = unsafe {
            SetInformationJobObject(
                job,
                JobObjectBasicUIRestrictions,
                (&raw const ui).cast(),
                std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            )
        };
        if ok_ui == 0 {
            let err = std::io::Error::last_os_error();
            unsafe { CloseHandle(job) };
            return Err(err.into());
        }

        // Safety: `child.as_raw_handle()` is a valid process handle owned by `Child`.
        let proc_handle = child.as_raw_handle();
        let assigned = unsafe { AssignProcessToJobObject(job, proc_handle) };
        if assigned == 0 {
            let err = std::io::Error::last_os_error();
            unsafe { CloseHandle(job) };
            return Err(err.into());
        }

        Ok(SandboxGuard { job })
    }

    #[cfg(not(windows))]
    {
        Ok(SandboxGuard {})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn rejects_invalid_sandbox_policy() {
        let mut bad = SandboxPolicy::strict_runtime(std::env::temp_dir().join("sbx-test"));
        bad.allow_subprocess = true;
        let mut cmd = Command::new("cmd");
        assert!(matches!(
            configure_command(&mut cmd, &bad),
            Err(SandboxApplyError::Policy(_))
        ));

        let bad_rel = SandboxPolicy::strict_runtime(PathBuf::from("relative"));
        assert!(matches!(
            configure_command(&mut cmd, &bad_rel),
            Err(SandboxApplyError::Policy(_))
        ));
    }

    #[cfg(windows)]
    #[test]
    fn attaches_windows_job_object_to_child_process() {
        let policy = SandboxPolicy::strict_runtime(std::env::temp_dir().join("sbx-win-test"));
        let mut cmd = Command::new("cmd");
        cmd.args(["/C", "exit", "0"]);
        configure_command(&mut cmd, &policy).unwrap();
        let mut child = cmd.spawn().unwrap();
        let guard = attach_child(&child, &policy).unwrap();
        assert!(!guard.status().enforced_mechanisms.is_empty());
        let status = child.wait().unwrap();
        assert!(status.success());
    }
}
