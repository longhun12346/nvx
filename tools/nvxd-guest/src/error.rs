//! The host program's errors.
//!
//! `nvx` 0.2 lets a caller read an [`nvx::Error`], its [`ErrorKind`] and its message, but no
//! longer build one. The host program's own failures, of its launch, its store of staged images,
//! its shares and its snapshots, are therefore an [`Error`] of its own, with the same kinds, so
//! that the sidecar classifies both alike; an `nvx` error converts into one and keeps its kind,
//! its message and its source.

use std::fmt;

pub use nvx::ErrorKind;

/// A failure of the host program, with its kind, a message, and the error that caused it, if any.
#[derive(Debug)]
pub struct Error {
    /// The kind of failure.
    kind: ErrorKind,
    /// What failed.
    message: String,
    /// The error that caused it, if any.
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

/// The result of an operation of the host program.
pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    /// A failure of `kind` that `message` describes.
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            source: None,
        }
    }

    /// Something that the operation needs is missing or not ready.
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Unavailable, message)
    }

    /// The operation refuses its input, or the host cannot do what it asks.
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Unsupported, message)
    }

    /// A host I/O operation failed.
    pub fn io(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Io, message)
    }

    /// A peer broke a protocol.
    pub fn protocol(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Protocol, message)
    }

    /// A deadline passed.
    pub fn timed_out(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::TimedOut, message)
    }

    /// A failure whose classification has no more specific kind.
    pub fn other(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Other, message)
    }

    /// A required object was not found.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotFound, message)
    }

    /// Returns the error with `source` as its cause.
    #[must_use]
    pub fn with_source(mut self, source: impl Into<Box<dyn std::error::Error + Send + Sync + 'static>>) -> Self {
        self.source = Some(source.into());
        self
    }

    /// Returns the kind of failure.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Returns what failed.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Error {
    /// Writes the message alone, as `nvx` does: the source is [`std::error::Error::source`]'s.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_deref().map(|source| source as &(dyn std::error::Error + 'static))
    }
}

impl From<nvx::Error> for Error {
    fn from(error: nvx::Error) -> Self {
        let (kind, message, source) = error.into_parts();
        Self {
            kind,
            message,
            source,
        }
    }
}
