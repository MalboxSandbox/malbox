//! Collector subprocesses with bounded teardown. A Windows job also cleans
//! up descendants if the guest runtime exits without running destructors.

use std::io;
#[cfg(windows)]
use std::os::windows::io::OwnedHandle;
use std::process::{self, ChildStderr, Command, ExitStatus};
use std::time::{Duration, Instant};

/// A subprocess owned for its entire lifetime by one collector.
#[derive(Debug)]
pub struct Child {
    process: process::Child,
    #[cfg(windows)]
    job: Option<OwnedHandle>,
    cleanup_needed: bool,
}

impl Child {
    /// Start a command. On Windows, add `CREATE_SUSPENDED` to `creation_flags`
    /// so the process cannot start descendants before joining its job. On
    /// other platforms the flags are ignored.
    ///
    /// # Errors
    /// Returns the OS error if spawning, assigning the job or resuming fails.
    pub fn spawn(command: &mut Command, creation_flags: u32) -> io::Result<Self> {
        #[cfg(windows)]
        let job = {
            use std::os::windows::process::CommandExt;
            use windows_sys::Win32::System::Threading::CREATE_SUSPENDED;
            command.creation_flags(creation_flags | CREATE_SUSPENDED);
            windows::new_job()?
        };
        #[cfg(not(windows))]
        let _ = creation_flags;
        let child = Self {
            process: command.spawn()?,
            #[cfg(windows)]
            job: Some(job),
            cleanup_needed: true,
        };
        #[cfg(windows)]
        if let Some(job) = &child.job {
            windows::assign_and_resume(job, &child.process)?;
        }
        Ok(child)
    }

    /// Process ID, including after the process has been reaped.
    pub fn id(&self) -> u32 {
        self.process.id()
    }

    /// Take the child's stderr pipe, if configured.
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.process.stderr.take()
    }

    /// Poll the child and reap it if it has exited.
    ///
    /// # Errors
    /// Returns the OS error if the process cannot be queried.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let status = self.process.try_wait()?;
        if status.is_some() {
            self.cleanup_needed = false;
        }
        Ok(status)
    }

    /// Stop the child and give the OS up to two seconds to reap it.
    ///
    /// # Errors
    /// Returns the OS error on kill/wait failure or `TimedOut` if the child
    /// still has not exited. Never wait indefinitely after a failed kill.
    pub fn kill_and_wait(&mut self) -> io::Result<ExitStatus> {
        self.cleanup_needed = false;
        let killed = self.process.kill();
        #[cfg(windows)]
        drop(self.job.take());
        let started = Instant::now();
        loop {
            if let Some(status) = self.try_wait()? {
                return Ok(status);
            }
            if let Err(error) = killed {
                return Err(error);
            }
            if started.elapsed() >= Duration::from_secs(2) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "child did not exit after kill",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if self.cleanup_needed {
            let _ = self.kill_and_wait();
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::os::windows::process::ChildExt;
    use std::process;
    use std::ptr;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::ResumeThread;

    pub(super) fn new_job() -> io::Result<OwnedHandle> {
        // SAFETY: null arguments request default security and an unnamed job.
        let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the successful call returned a new, exclusively owned handle.
        let job = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let size = u32::try_from(size_of_val(&info)).map_err(io::Error::other)?;
        // SAFETY: `info` has the selected class and size and stays alive for the call.
        if unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                size,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    pub(super) fn assign_and_resume(job: &OwnedHandle, process: &process::Child) -> io::Result<()> {
        // SAFETY: both owners outlive the call, which does not consume the handles.
        if unsafe { AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the suspended main thread belongs to the live process handle.
        if unsafe { ResumeThread(process.main_thread_handle().as_raw_handle()) } == u32::MAX {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn termination_reaps_the_child() {
        let mut child = Child::spawn(Command::new("sleep").arg("30"), 0).expect("spawn sleep");
        let status = child.kill_and_wait().expect("kill sleep");
        assert!(!status.success());
        assert_eq!(child.try_wait().expect("poll reaped child"), Some(status));
    }
}
