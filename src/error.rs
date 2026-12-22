use std::fmt;
use std::io;

/// Errors produced while reading or writing `.bt` files.
#[derive(Debug)]
pub enum Error {
    /// Underlying I/O failure.
    Io(io::Error),
    /// The file does not start with the `BlTa` magic number.
    BadMagic,
    /// The file uses a format version this library does not understand.
    UnsupportedVersion(u16),
    /// The reserved header field is not zero.
    BadReserved,
    /// The header/index checksum does not match.
    HeaderChecksumMismatch { expected: u32, actual: u32 },
    /// A payload's checksum does not match its index record.
    PayloadChecksumMismatch {
        index: usize,
        expected: u32,
        actual: u32,
    },
    /// An index record is malformed (e.g. points inside the header/index or overflows).
    InvalidRecord { index: usize },
    /// The file is shorter than its header claims.
    Truncated,
    /// A blob index was out of range.
    NoSuchRecord { index: usize, count: usize },
    /// The writer received a different number of blobs than announced.
    RecordCountMismatch { expected: u32, written: u32 },
    /// A payload exceeds the maximum length of `u32::MAX` bytes.
    PayloadTooLarge,
    /// The writer was given a blob for an index slot that already holds one.
    SlotAlreadyFilled { index: usize },
    /// The header plus index (`len` bytes) exceeds the reader's configured
    /// [`max_index_len`](crate::ReaderOptions::max_index_len).
    IndexTooLarge { len: u64, max: usize },
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::BadMagic => f.write_str("not a blob table file (bad magic number)"),
            Error::UnsupportedVersion(v) => write!(f, "unsupported blob table version {v}"),
            Error::BadReserved => f.write_str("reserved header field is not zero"),
            Error::HeaderChecksumMismatch { expected, actual } => write!(
                f,
                "header/index checksum mismatch (expected {expected:#010x}, got {actual:#010x})"
            ),
            Error::PayloadChecksumMismatch {
                index,
                expected,
                actual,
            } => write!(
                f,
                "payload {index} checksum mismatch (expected {expected:#010x}, got {actual:#010x})"
            ),
            Error::InvalidRecord { index } => write!(f, "index record {index} is invalid"),
            Error::Truncated => f.write_str("file is truncated"),
            Error::NoSuchRecord { index, count } => {
                write!(f, "record {index} out of range (file has {count} records)")
            }
            Error::RecordCountMismatch { expected, written } => {
                write!(f, "expected {expected} records, {written} were written")
            }
            Error::PayloadTooLarge => f.write_str("payload larger than u32::MAX bytes"),
            Error::SlotAlreadyFilled { index } => {
                write!(f, "index slot {index} is already filled")
            }
            Error::IndexTooLarge { len, max } => write!(
                f,
                "header and index are {len} bytes, more than the {max}-byte limit"
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Error::Truncated
        } else {
            Error::Io(e)
        }
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        match e {
            Error::Io(e) => e,
            Error::Truncated => io::Error::new(io::ErrorKind::UnexpectedEof, e),
            other => io::Error::new(io::ErrorKind::InvalidData, other),
        }
    }
}
