use std::fmt;
use std::io;

#[derive(Debug)]
pub enum KanaError {
    Crypto(String),
    Io(io::Error),
    InvalidInput(&'static str),
    NotFound,
    AuthFailed { attempts_remaining: u32 },
    LockedOut { retry_after_ms: u64 },
    Unsupported(&'static str),
    Internal(String),
}

impl fmt::Display for KanaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KanaError::Crypto(msg) => write!(f, "crypto error: {msg}"),
            KanaError::Io(err) => write!(f, "io error: {err}"),
            KanaError::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            KanaError::NotFound => write!(f, "not found"),
            KanaError::AuthFailed { attempts_remaining } => {
                write!(
                    f,
                    "authentication failed ({attempts_remaining} attempts remaining)"
                )
            }
            KanaError::LockedOut { retry_after_ms } => {
                write!(f, "locked out, retry after {retry_after_ms} ms")
            }
            KanaError::Unsupported(what) => write!(f, "unsupported: {what}"),
            KanaError::Internal(msg) => write!(f, "internal error: {msg}"),
        }
    }
}

impl std::error::Error for KanaError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            KanaError::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for KanaError {
    fn from(err: io::Error) -> Self {
        KanaError::Io(err)
    }
}

impl From<String> for KanaError {
    fn from(msg: String) -> Self {
        KanaError::Internal(msg)
    }
}

pub type Result<T> = std::result::Result<T, KanaError>;
