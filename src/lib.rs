#![doc = include_str!("../README.md")]
//!
//! Reader and writer for the Blob Tape (`.bt`) file format.
//!
//! A `.bt` file is a 16-byte header, an index of 16-byte records, then the raw
//! payloads. All integers are little-endian; checksums are CRC32C. See
//! `docs/format.txt` for the layout.
//!
//! Opening a file streams the header and index through a rolling buffer of
//! `buffer_size` bytes (8 KiB by default); indexes that fit in the buffer are
//! read in a single I/O call.
//!
//! ```
//! use std::io::{Cursor, Read};
//! use blob_tape::{Reader, Writer};
//!
//! # fn main() -> Result<(), blob_tape::Error> {
//! let mut w = Writer::new(Cursor::new(Vec::new()), 2)?;
//! w.add_blob(b"hello")?;
//! w.add_blob_from(&b"world"[..])?;
//! let file = w.finish()?.into_inner();
//!
//! let mut r = Reader::open(Cursor::new(file))?;
//! assert_eq!(r.records().len(), 2);
//!
//! let mut s = String::new();
//! r.open_blob(0)?.read_to_string(&mut s)?;          // checksum verified
//! assert_eq!(s, "hello");
//!
//! let mut raw = Vec::new();
//! r.open_blob_unchecked(1)?.read_to_end(&mut raw)?; // checksum skipped
//! assert_eq!(raw, b"world");
//! # Ok(())
//! # }
//! ```
//!
//! # Concurrent reads
//!
//! [`Reader`] works with any `Read + Seek` source, so blob streams opened through it
//! share one cursor and only one can be open at a time. If the source also
//! implements [`ReadAt`] (positional reads: [`std::fs::File`], `Cursor<Vec<u8>>`,
//! byte slices, and `&`/`Box`/`Arc` of those), the `_at` methods
//! ([`Reader::open_blob_at`], [`Reader::read_blob_at`], …) take `&self` and can open
//! any number of streams at once, from many threads:
//!
//! ```
//! # use std::io::Cursor;
//! # use blob_tape::{Reader, Writer};
//! # fn main() -> Result<(), blob_tape::Error> {
//! # let mut w = Writer::new(Cursor::new(Vec::new()), 3)?;
//! # for b in [&b"a"[..], b"b", b"c"] { w.add_blob(b)?; }
//! # let file = Cursor::new(w.finish()?.into_inner());
//! let reader = Reader::open(file)?; // e.g. a std::fs::File
//! let reader = &reader;
//! std::thread::scope(|s| {
//!     for i in 0..reader.len() {
//!         s.spawn(move || reader.read_blob_at(i).unwrap());
//!     }
//! });
//! # Ok(())
//! # }
//! ```
//!
//! # Sans-IO use
//!
//! [`Reader`] and [`Writer`] use `std::io`. The format logic underneath them is
//! available on its own in the [`sansio`] module, which works on byte slices
//! only: feed a [`sansio::BlobTapeParser`] the byte windows it asks for
//! ([`sansio::Progress::Need`]) until it yields a [`sansio::BlobTape`] (header
//! and index verified), then locate and check payloads with
//! [`sansio::BlobTape::payload_range`] and [`sansio::BlobTape::verify_blob`],
//! and build files with [`sansio::IndexEncoder`]. Use it with async IO, `mmap`,
//! HTTP range requests or any other transport.

mod error;
mod format;
mod read_at;
mod reader;
pub mod sansio;
mod writer;

pub use error::{Error, Result};
pub use format::{HEADER_LEN, INDEX_RECORD_LEN, MAGIC, RecordInfo, VERSION};
pub use read_at::ReadAt;
pub use reader::{BlobReader, BlobReaderAt, DEFAULT_BUFFER_SIZE, Reader, ReaderOptions};
pub use sansio::{
    BlobTape, BlobTapeParser, BlobVerifier, Checksum, IndexEncoder, PayloadParser, Progress,
    verify_blob,
};
pub use writer::Writer;
