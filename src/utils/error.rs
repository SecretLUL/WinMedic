//! Typed operation errors pairing a coarse [`ErrorKind`] with user-facing text.

use std::fmt;

/// Coarse category for command and repair failures so callers do not grep prose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Timeout,
    ElevationRequired,
    AccessDenied,
    InUse,
    Cancelled,
    BackupFailed,
    RestorePointMissing,
    Dism,
    Sfc,
    Panic,
    Other,
}

impl ErrorKind {
    /// Static token used in opt-in repair failure telemetry.
    pub fn telemetry_token(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::ElevationRequired => "elevation_required",
            Self::AccessDenied => "access_denied",
            Self::InUse => "locked_files",
            Self::Cancelled => "cancelled",
            Self::BackupFailed => "backup_failed",
            Self::RestorePointMissing => "restore_point_missing",
            Self::Dism => "dism_error",
            Self::Sfc => "sfc_error",
            Self::Panic => "panic",
            Self::Other => "other",
        }
    }

    /// Classify an OS I/O error directly from Win32 error codes and [`std::io::ErrorKind`].
    pub fn from_io_error(err: &std::io::Error) -> Self {
        match err.raw_os_error() {
            Some(740) => return Self::ElevationRequired,
            Some(5 | 1260) => return Self::AccessDenied,
            Some(32 | 33) => return Self::InUse,
            _ => {}
        }
        match err.kind() {
            std::io::ErrorKind::TimedOut => Self::Timeout,
            std::io::ErrorKind::PermissionDenied => Self::AccessDenied,
            _ => Self::Other,
        }
    }

    /// Best-effort classifier for legacy plain-text error messages not yet converted to [`OpError`].
    pub fn classify_text(error: &str) -> Self {
        if crate::utils::cmd::is_timeout(error) {
            return Self::Timeout;
        }
        let lower = error.to_ascii_lowercase();
        if error.contains("os error 740") || error.contains("ELEVATION_REQUIRED") {
            Self::ElevationRequired
        } else if error.contains("os error 5")
            || error.contains("ACCESS_DENIED")
            || lower.contains("access is denied")
            || lower.contains("access denied")
        {
            Self::AccessDenied
        } else if lower.contains("all locked") || lower.contains("still in use") {
            Self::InUse
        } else if lower.contains("stopped unexpectedly") {
            Self::Panic
        } else if lower.contains("dism") {
            Self::Dism
        } else if lower.contains("sfc") {
            Self::Sfc
        } else if lower.contains("restore point") {
            Self::RestorePointMissing
        } else {
            Self::Other
        }
    }
}

/// User-facing error text paired with a typed [`ErrorKind`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpError {
    pub kind: ErrorKind,
    pub message: String,
}

impl OpError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn timeout(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Timeout, message)
    }

    pub fn access_denied(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::AccessDenied, message)
    }

    pub fn in_use(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::InUse, message)
    }

    pub fn cancelled(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Cancelled, message)
    }

    pub fn backup_failed(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::BackupFailed, message)
    }

    pub fn panic(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Panic, message)
    }

    pub fn other(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Other, message)
    }

    pub fn from_io(message: impl Into<String>, err: &std::io::Error) -> Self {
        Self::new(ErrorKind::from_io_error(err), message)
    }

    /// Wrap a legacy plain-text error while inferring its [`ErrorKind`].
    pub fn from_message(message: impl Into<String>) -> Self {
        let message = message.into();
        let kind = ErrorKind::classify_text(&message);
        Self { kind, message }
    }

    pub fn is_timeout(&self) -> bool {
        self.kind == ErrorKind::Timeout
    }

    pub fn as_str(&self) -> &str {
        &self.message
    }

    /// Append text to the message while preserving the original [`ErrorKind`].
    pub fn with_suffix(mut self, suffix: &str) -> Self {
        self.message.push_str(suffix);
        self
    }
}

impl fmt::Display for OpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for OpError {}

impl AsRef<str> for OpError {
    fn as_ref(&self) -> &str {
        &self.message
    }
}

impl From<OpError> for String {
    fn from(err: OpError) -> Self {
        err.message
    }
}

impl From<String> for OpError {
    fn from(message: String) -> Self {
        Self::from_message(message)
    }
}

impl From<&str> for OpError {
    fn from(message: &str) -> Self {
        Self::from_message(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_classification_io_and_suffix_preservation() {
        for (raw, want) in [
            (740, ErrorKind::ElevationRequired),
            (5, ErrorKind::AccessDenied),
            (1260, ErrorKind::AccessDenied),
            (32, ErrorKind::InUse),
            (33, ErrorKind::InUse),
            (2, ErrorKind::Other),
        ] {
            let io_err = std::io::Error::from_raw_os_error(raw);
            assert_eq!(ErrorKind::from_io_error(&io_err), want, "os error {raw}");
        }
        assert_eq!(
            ErrorKind::from_io_error(&std::io::Error::new(std::io::ErrorKind::TimedOut, "t")),
            ErrorKind::Timeout
        );
        // Explicit kind survives reworded messages that contain no legacy keywords.
        let err = OpError::backup_failed("Could not save snapshot").with_suffix(" (aborted)");
        assert_eq!(err.kind, ErrorKind::BackupFailed);
        assert_eq!(err.kind.telemetry_token(), "backup_failed");
        assert_eq!(err.to_string(), "Could not save snapshot (aborted)");
        assert!(OpError::timeout("custom wording").is_timeout());
    }
}
