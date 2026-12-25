//! Bounded trace failure data. Diagnostic only; never a task or recovery token.
use std::{fmt, io};

pub(super) const MAX_TASKS: usize = 64;
pub(super) const MAX_EVENTS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum TraceRefusalKind {
    EventLimit = 1,
    TaskLimit = 2,
    InitialStop = 3,
    ExitSignal = 4,
    BirthSignal = 5,
    DuplicateBirth = 6,
    ExecSignal = 7,
    NonleaderExec = 8,
    UnknownEvent = 9,
    WaitStatus = 10,
}
impl TraceRefusalKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::EventLimit => "trace event limit exceeded",
            Self::TaskLimit => "trace task limit exceeded",
            Self::InitialStop => "unexpected initial stop",
            Self::ExitSignal => "unexpected exit-event signal",
            Self::BirthSignal => "unexpected birth-event signal",
            Self::DuplicateBirth => "duplicate birth-event task",
            Self::ExecSignal => "unexpected exec-event signal",
            Self::NonleaderExec => "nonleader exec transition",
            Self::UnknownEvent => "unsupported trace event",
            Self::WaitStatus => "unsupported wait status",
        }
    }
}

/// Immutable observation of the original trace. A stored PID is never authority
/// to signal a process, particularly after a reboot or a possible PID reuse.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TraceRefusal {
    kind: TraceRefusalKind,
    pid: u32,
    status: u32,
    events: u32,
    tasks: u32,
}
impl TraceRefusal {
    pub fn kind(self) -> TraceRefusalKind {
        self.kind
    }
    pub fn pid(self) -> u32 {
        self.pid
    }
    pub fn raw_status(self) -> i32 {
        self.status as i32
    }
    pub fn events(self) -> u32 {
        self.events
    }
    pub fn tasks(self) -> u32 {
        self.tasks
    }

    pub(crate) fn from_observation(
        kind: TraceRefusalKind,
        pid: u32,
        status: i32,
        events: usize,
        tasks: usize,
    ) -> Option<Self> {
        Self::from_words([
            kind as u32,
            pid,
            status as u32,
            u32::try_from(events).ok()?,
            u32::try_from(tasks).ok()?,
        ])
        .ok()
    }
    pub(crate) fn words(self) -> [u32; 5] {
        [
            self.kind as u32,
            self.pid,
            self.status,
            self.events,
            self.tasks,
        ]
    }
    pub(crate) fn from_words(words: [u32; 5]) -> io::Result<Self> {
        let invalid =
            || io::Error::new(io::ErrorKind::InvalidData, "invalid bounded trace refusal");
        let kind = match words[0] {
            1 => TraceRefusalKind::EventLimit,
            2 => TraceRefusalKind::TaskLimit,
            3 => TraceRefusalKind::InitialStop,
            4 => TraceRefusalKind::ExitSignal,
            5 => TraceRefusalKind::BirthSignal,
            6 => TraceRefusalKind::DuplicateBirth,
            7 => TraceRefusalKind::ExecSignal,
            8 => TraceRefusalKind::NonleaderExec,
            9 => TraceRefusalKind::UnknownEvent,
            10 => TraceRefusalKind::WaitStatus,
            _ => return Err(invalid()),
        };
        let value = Self {
            kind,
            pid: words[1],
            status: words[2],
            events: words[3],
            tasks: words[4],
        };
        if value.pid == 0
            || value.pid > i32::MAX as u32
            || value.events == 0
            || value.events > MAX_EVENTS as u32 + 1
            || value.tasks == 0
            || value.tasks > MAX_TASKS as u32
        {
            return Err(invalid());
        }
        let status = value.raw_status();
        // Exit/signal termination is handled before the trace event counter.
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            return Err(invalid());
        }
        if kind == TraceRefusalKind::EventLimit {
            return if value.events == MAX_EVENTS as u32 + 1 {
                Ok(value)
            } else {
                Err(invalid())
            };
        }
        if value.events > MAX_EVENTS as u32 {
            return Err(invalid());
        }
        if kind == TraceRefusalKind::WaitStatus {
            return if !libc::WIFEXITED(status)
                && !libc::WIFSIGNALED(status)
                && !libc::WIFSTOPPED(status)
            {
                Ok(value)
            } else {
                Err(invalid())
            };
        }
        if !libc::WIFSTOPPED(status) {
            return Err(invalid());
        }
        let event = status >> 16;
        let trap = libc::WSTOPSIG(status) == libc::SIGTRAP;
        let birth = [
            libc::PTRACE_EVENT_FORK,
            libc::PTRACE_EVENT_VFORK,
            libc::PTRACE_EVENT_CLONE,
        ]
        .contains(&event);
        let valid = match kind {
            TraceRefusalKind::TaskLimit => birth && trap && value.tasks == MAX_TASKS as u32,
            TraceRefusalKind::InitialStop => true,
            TraceRefusalKind::ExitSignal => event == libc::PTRACE_EVENT_EXIT && !trap,
            TraceRefusalKind::BirthSignal => birth && !trap,
            TraceRefusalKind::DuplicateBirth => birth && trap && value.tasks < MAX_TASKS as u32,
            TraceRefusalKind::ExecSignal => event == libc::PTRACE_EVENT_EXEC && !trap,
            TraceRefusalKind::NonleaderExec => event == libc::PTRACE_EVENT_EXEC && trap,
            TraceRefusalKind::UnknownEvent => ![
                0,
                libc::PTRACE_EVENT_FORK,
                libc::PTRACE_EVENT_VFORK,
                libc::PTRACE_EVENT_CLONE,
                libc::PTRACE_EVENT_EXEC,
                libc::PTRACE_EVENT_EXIT,
            ]
            .contains(&event),
            TraceRefusalKind::EventLimit | TraceRefusalKind::WaitStatus => unreachable!(),
        };
        if valid { Ok(value) } else { Err(invalid()) }
    }
}
impl fmt::Display for TraceRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "synchronous exec supervision refused: {}; pid={}; stop={:#x}; events={}; tasks={}",
            self.kind.label(),
            self.pid,
            self.raw_status(),
            self.events,
            self.tasks
        )
    }
}
impl fmt::Debug for TraceRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Preserve the existing io::Error debug text; callers do not have to
        // parse a new Rust struct representation to report the original error.
        fmt::Debug::fmt(&self.to_string(), f)
    }
}
impl std::error::Error for TraceRefusal {}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compact_trace_data_preserves_real_status_and_existing_error_text() {
        let value = TraceRefusal::from_words([1, 4037, 0xd7f, 4097, 4]).unwrap();
        let error = io::Error::other(value);
        assert_eq!(error.raw_os_error(), None);
        assert_eq!(
            error.get_ref().unwrap().downcast_ref::<TraceRefusal>(),
            Some(&value)
        );
        assert_eq!(value.words(), [1, 4037, 0xd7f, 4097, 4]);
        assert_eq!(value.kind(), TraceRefusalKind::EventLimit);
        assert_eq!(value.pid(), 4037);
        assert_eq!(value.raw_status(), 0xd7f);
        assert_eq!(value.events(), 4097);
        assert_eq!(value.tasks(), 4);
        assert_eq!(
            format!("{error:?}"),
            "Custom { kind: Other, error: \"synchronous exec supervision refused: trace event limit exceeded; pid=4037; stop=0xd7f; events=4097; tasks=4\" }"
        );
    }
    #[test]
    fn trace_data_refuses_unknown_codes_overflows_and_inconsistent_budgets() {
        for words in [
            [0, 1, 0xd7f, 4097, 4],
            [11, 1, 0xd7f, 4097, 4],
            [1, 0, 0xd7f, 4097, 4],
            [1, u32::MAX, 0xd7f, 4097, 4],
            [1, 1, 0, 4097, 4],
            [1, 1, 9, 4097, 4],
            [1, 1, 0xd7f, 4096, 4],
            [1, 1, 0xd7f, 4098, 4],
            [1, 1, 0xd7f, 4097, 0],
            [1, 1, 0xd7f, 4097, 65],
            [2, 1, 0x1057f, 8, 63],
            [2, 1, 0xd7f, 8, 64],
            [8, 1, 0xd7f, 8, 4],
            [10, 1, 0x57f, 8, 4],
        ] {
            assert!(TraceRefusal::from_words(words).is_err(), "{words:?}");
        }
        assert!(TraceRefusal::from_words([2, 1, 0x1057f, 8, 64]).is_ok());
        assert!(TraceRefusal::from_words([8, 1, 0x4057f, 8, 4]).is_ok());
        assert!(TraceRefusal::from_words([10, 1, 0xffff, 8, 4]).is_ok());
        assert!(
            TraceRefusal::from_observation(TraceRefusalKind::EventLimit, 1, 0xd7f, usize::MAX, 4)
                .is_none()
        );
    }
}
