use std::fmt;

/// Errors returned by HAL operations, mapped to the negative errno values the
/// Android face daemon expects from `face_device_t` methods.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HalError {
    InvalidArgument(String),
    NotSupported,
    NotOpen,
    NotFound,
    Io(String),
    Backend(String),
    /// A raw negative status returned by a vendor library.
    Vendor(i32),
}

impl HalError {
    /// Android status code (`status_t` is negative errno on failure).
    pub fn status(&self) -> i32 {
        match self {
            HalError::InvalidArgument(_) => -22,          // EINVAL
            HalError::NotSupported => -38,                // ENOSYS
            HalError::NotOpen => -19,                     // ENODEV
            HalError::NotFound => -2,                     // ENOENT
            HalError::Io(_) | HalError::Backend(_) => -5, // EIO
            HalError::Vendor(status) => *status,
        }
    }
}

impl fmt::Display for HalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HalError::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            HalError::NotSupported => f.write_str("operation not supported"),
            HalError::NotOpen => f.write_str("face backend is not open"),
            HalError::NotFound => f.write_str("not found"),
            HalError::Io(msg) => write!(f, "io error: {msg}"),
            HalError::Backend(msg) => write!(f, "backend error: {msg}"),
            HalError::Vendor(status) => write!(f, "vendor status: {status}"),
        }
    }
}

impl std::error::Error for HalError {}
