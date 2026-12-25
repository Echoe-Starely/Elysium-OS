//! Original traced SIGSYS termination data, not evidence of its signal source.
use super::trace::{MAX_EVENTS, MAX_TASKS};
use std::{fmt, io};

/// Read-only diagnostic data. A saved PID or syscall never grants authority to
/// resume, signal or identify a process, including after a reboot or PID reuse.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SigsysTermination {
    pid: u32,
    status: i32,
    syscall: u64,
    events: u32,
    tasks: u32,
}
impl SigsysTermination {
    pub fn pid(self) -> u32 {
        self.pid
    }
    pub fn terminal_status(self) -> i32 {
        self.status
    }
    pub fn syscall(self) -> u64 {
        self.syscall
    }
    pub fn events(self) -> u32 {
        self.events
    }
    pub fn tasks(self) -> u32 {
        self.tasks
    }
    pub(crate) fn from_observation(
        pid: u32,
        status: i32,
        syscall: u64,
        events: usize,
        tasks: usize,
    ) -> io::Result<Self> {
        Self::from_words([
            pid as u64,
            status as u64,
            syscall,
            events as u64,
            tasks as u64,
        ])
    }
    pub(crate) fn words(self) -> [u64; 5] {
        [
            self.pid as u64,
            self.status as u64,
            self.syscall,
            self.events as u64,
            self.tasks as u64,
        ]
    }
    pub(crate) fn from_words(words: [u64; 5]) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid SIGSYS termination");
        let value = Self {
            pid: u32::try_from(words[0]).map_err(|_| invalid())?,
            status: i32::try_from(words[1]).map_err(|_| invalid())?,
            syscall: words[2],
            events: u32::try_from(words[3]).map_err(|_| invalid())?,
            tasks: u32::try_from(words[4]).map_err(|_| invalid())?,
        };
        // This is the terminal wait value returned by PTRACE_GETEVENTMSG at
        // EXIT, not the preceding SIGTRAP stop. The core-dump bit is retained.
        // The event limit is checked first, so SIGSYS data cannot claim 4097.
        if value.pid == 0
            || value.pid > i32::MAX as u32
            || value.status > 255
            || !libc::WIFSIGNALED(value.status)
            || libc::WTERMSIG(value.status) != libc::SIGSYS
            || value.events == 0
            || value.events > MAX_EVENTS as u32
            || value.tasks == 0
            || value.tasks > MAX_TASKS as u32
        {
            return Err(invalid());
        }
        // orig_rax is preserved as u64, including an unsupported syscall value.
        // Observing SIGSYS alone does not identify seccomp as the signal source.
        Ok(value)
    }
}
impl fmt::Display for SigsysTermination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "tracee SIGSYS: pid={} syscall={}",
            self.pid, self.syscall
        )
    }
}
impl fmt::Debug for SigsysTermination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.to_string(), f)
    }
}
impl std::error::Error for SigsysTermination {}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sigsys_data_preserves_terminal_signal_full_syscall_and_existing_error_text() {
        let value = SigsysTermination::from_words([7, 159, u64::MAX, 47, 4]).unwrap();
        let error = io::Error::other(value);
        assert_eq!(error.raw_os_error(), None);
        assert_eq!(error.get_ref().unwrap().downcast_ref(), Some(&value));
        assert_eq!(value.words(), [7, 159, u64::MAX, 47, 4]);
        assert_eq!(value.terminal_status(), 159);
        assert_eq!(libc::WTERMSIG(value.terminal_status()), libc::SIGSYS);
        assert_eq!(value.syscall(), u64::MAX);
        assert_eq!(
            format!("{error:?}"),
            "Custom { kind: Other, error: \"tracee SIGSYS: pid=7 syscall=18446744073709551615\" }"
        );
        assert!(SigsysTermination::from_words([7, 31, 130, 1, 1]).is_ok());
    }
    #[test]
    fn sigsys_data_refuses_stop_status_wrong_signal_and_out_of_range_metadata() {
        for words in [
            [0, 159, 130, 47, 4],
            [u64::MAX, 159, 130, 47, 4],
            [7, 0, 130, 47, 4],
            [7, 9, 130, 47, 4],
            [7, 0x6057f, 130, 47, 4],
            [7, u64::MAX, 130, 47, 4],
            [7, 159, 130, 0, 4],
            [7, 159, 130, 4097, 4],
            [7, 159, 130, 47, 0],
            [7, 159, 130, 47, 65],
        ] {
            assert!(SigsysTermination::from_words(words).is_err(), "{words:?}");
        }
        assert!(SigsysTermination::from_observation(7, -1, 130, 1, 1).is_err());
        assert!(SigsysTermination::from_observation(7, 159, 130, usize::MAX, 1).is_err());
    }
}
