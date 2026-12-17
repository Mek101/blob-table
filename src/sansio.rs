//! IO-free core of the format: parse the index, check payloads and encode the
//! index using byte slices only.
//!
//! These types never read or write anything themselves. They tell you which
//! bytes they need and you fetch them however you like: async IO, `mmap`, HTTP
//! range requests, io_uring… The `std::io` [`Reader`](crate::Reader) and
//! [`Writer`](crate::Writer) are built on top of them.
//!
//! All offsets are relative to the start of the `.bt` data.
//!
//! # Reading
//!
//! ```
//! use blob_tape::sansio::{Index, Parse, verify_blob};
//! # fn main() -> Result<(), blob_tape::Error> {
//! # let mut enc = blob_tape::sansio::IndexEncoder::new(1);
//! # enc.push_blob(b"hello")?;
//! # let mut file = enc.finish()?;
//! # file.extend_from_slice(b"hello");
//! // Fetch a first chunk of the file (one request), then more only if asked to.
//! let mut buf = file[..file.len().min(4096)].to_vec();
//! let index = loop {
//!     match Index::parse(&buf)? {
//!         Parse::Complete(index) => break index,
//!         // `needed` comes from the file itself: check it against the file size
//!         // before allocating.
//!         Parse::Incomplete { needed } => buf = file[..needed as usize].to_vec(),
//!     }
//! };
//!
//! let rec = index.record(0)?;
//! let start = rec.offset as usize;
//! let payload = &file[start..start + rec.length as usize]; // fetch the blob's range
//! verify_blob(0, rec, payload)?;
//! assert_eq!(payload, b"hello");
//! # Ok(())
//! # }
//! ```
//!
//! # Writing without seeking
//!
//! When every blob's length and checksum are known up front, the whole file can
//! be written front to back, so the sink doesn't need to seek:
//!
//! ```
//! use blob_tape::sansio::IndexEncoder;
//! # fn main() -> Result<(), blob_tape::Error> {
//! let blobs: [&[u8]; 2] = [b"hello", b"world"];
//! let mut enc = IndexEncoder::new(blobs.len() as u32);
//! for blob in blobs {
//!     enc.push_blob(blob)?; // or `push(length, checksum)` if computed elsewhere
//! }
//! let mut out = enc.finish()?; // header + index
//! for blob in blobs {
//!     out.extend_from_slice(blob); // payloads, in the same order
//! }
//! # let mut r = blob_tape::Reader::open(std::io::Cursor::new(out))?;
//! # assert_eq!(r.read_blob(1)?, b"world");
//! # Ok(())
//! # }
//! ```

use crate::error::{Error, Result};
use crate::format::{
    HEADER_LEN, Header, INDEX_RECORD_LEN, MAGIC, RecordInfo, VERSION, header_index_checksum,
};

/// Byte offset (relative to the file start) where the index ends.
fn index_end(record_count: u32) -> u64 {
    HEADER_LEN as u64 + u64::from(record_count) * INDEX_RECORD_LEN as u64
}

/// The decoded and verified header and index of a `.bt` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index {
    version: u16,
    records: Vec<RecordInfo>,
}

/// Result of [`Index::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parse {
    /// The header and index were complete and valid.
    Complete(Index),
    /// More bytes are needed: call again with at least the first `needed` bytes.
    ///
    /// `needed` is derived from the (not yet verified) header, so a corrupt file
    /// can ask for a huge amount: compare it with the source size before
    /// allocating.
    Incomplete { needed: u64 },
}

impl Index {
    /// Parses the header and index from `buf`, which holds bytes from the start of
    /// the `.bt` data (any prefix of it; extra bytes after the index are ignored).
    ///
    /// Verifies the magic number, version, reserved field and header/index
    /// checksum, and that every record points past the index without overflowing.
    pub fn parse(buf: &[u8]) -> Result<Parse> {
        if buf.len() < HEADER_LEN {
            // Prefer "not a .bt file" over "need more" for unrelated data.
            let magic_len = buf.len().min(MAGIC.len());
            if buf[..magic_len] != MAGIC[..magic_len] {
                return Err(Error::BadMagic);
            }
            return Ok(Parse::Incomplete {
                needed: HEADER_LEN as u64,
            });
        }
        let header_bytes: &[u8; HEADER_LEN] = buf[..HEADER_LEN].try_into().unwrap();
        let header = Header::decode(header_bytes)?;
        let needed = index_end(header.record_count);
        if (buf.len() as u64) < needed {
            return Ok(Parse::Incomplete { needed });
        }
        // Fits in usize: `buf` is at least this long.
        let needed = needed as usize;

        let index_bytes = &buf[HEADER_LEN..needed];
        let actual = header_index_checksum(header_bytes, index_bytes);
        if actual != header.checksum {
            return Err(Error::HeaderChecksumMismatch {
                expected: header.checksum,
                actual,
            });
        }

        let records = index_bytes
            .as_chunks::<INDEX_RECORD_LEN>()
            .0
            .iter()
            .enumerate()
            .map(|(index, chunk)| {
                let rec = RecordInfo::decode(chunk);
                let valid = rec.offset >= needed as u64
                    && rec.offset.checked_add(u64::from(rec.length)).is_some();
                if valid {
                    Ok(rec)
                } else {
                    Err(Error::InvalidRecord { index })
                }
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(Parse::Complete(Index {
            version: header.version,
            records,
        }))
    }

    /// Format version of the file.
    pub fn version(&self) -> u16 {
        self.version
    }

    /// All blob records in file order.
    pub fn records(&self) -> &[RecordInfo] {
        &self.records
    }

    /// Number of blobs in the file.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether the file contains no blobs.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// The record of blob `index`.
    pub fn record(&self, index: usize) -> Result<&RecordInfo> {
        self.records.get(index).ok_or(Error::NoSuchRecord {
            index,
            count: self.records.len(),
        })
    }

    /// Size of the header plus index in bytes; payloads start at or after it.
    pub fn encoded_len(&self) -> u64 {
        index_end(self.records.len() as u32)
    }
}

/// Running CRC32C, the checksum used throughout the format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Checksum(u32);

impl Checksum {
    /// A checksum over no data.
    pub fn new() -> Self {
        Checksum(0)
    }

    /// Adds `data` to the checksum.
    pub fn update(&mut self, data: &[u8]) {
        self.0 = crc32c::crc32c_append(self.0, data);
    }

    /// The checksum of all data added so far.
    pub fn value(&self) -> u32 {
        self.0
    }
}

/// Checks a blob's payload against its index record, fed in chunks.
#[derive(Debug, Clone)]
pub struct BlobVerifier {
    index: usize,
    expected: u32,
    remaining: u32,
    crc: Checksum,
}

impl BlobVerifier {
    /// Starts checking blob `index`, described by `rec`.
    pub fn new(index: usize, rec: &RecordInfo) -> Self {
        BlobVerifier {
            index,
            expected: rec.checksum,
            remaining: rec.length,
            crc: Checksum::new(),
        }
    }

    /// Adds the next chunk of payload. Fails with [`Error::PayloadOverrun`] if it
    /// goes past the record's length (and then ignores the chunk).
    pub fn update(&mut self, data: &[u8]) -> Result<()> {
        if data.len() > self.remaining as usize {
            return Err(Error::PayloadOverrun { index: self.index });
        }
        self.crc.update(data);
        self.remaining -= data.len() as u32;
        Ok(())
    }

    /// Payload bytes still expected.
    pub fn remaining(&self) -> u32 {
        self.remaining
    }

    /// Checks the payload: [`Error::Truncated`] if bytes are missing,
    /// [`Error::PayloadChecksumMismatch`] if the checksum differs.
    pub fn finish(&self) -> Result<()> {
        if self.remaining > 0 {
            return Err(Error::Truncated);
        }
        let actual = self.crc.value();
        if actual != self.expected {
            return Err(Error::PayloadChecksumMismatch {
                index: self.index,
                expected: self.expected,
                actual,
            });
        }
        Ok(())
    }
}

/// Checks a whole payload of blob `index` against its record in one call.
pub fn verify_blob(index: usize, rec: &RecordInfo, data: &[u8]) -> Result<()> {
    let mut verifier = BlobVerifier::new(index, rec);
    verifier.update(data)?;
    verifier.finish()
}

/// Builds the header and index for a file with a known number of blobs.
///
/// Payloads go right after the index, in the order they are pushed: the first at
/// [`IndexEncoder::data_start`], each next one at [`IndexEncoder::next_offset`].
#[derive(Debug, Clone)]
pub struct IndexEncoder {
    record_count: u32,
    records: Vec<RecordInfo>,
    next_offset: u64,
}

impl IndexEncoder {
    /// Starts an index for exactly `record_count` blobs.
    pub fn new(record_count: u32) -> Self {
        IndexEncoder {
            record_count,
            records: Vec::with_capacity(record_count as usize),
            next_offset: index_end(record_count),
        }
    }

    /// Number of blobs the index was created for.
    pub fn record_count(&self) -> u32 {
        self.record_count
    }

    /// Size of the header plus index: where the first payload goes.
    pub fn data_start(&self) -> u64 {
        index_end(self.record_count)
    }

    /// Where the next pushed payload goes.
    pub fn next_offset(&self) -> u64 {
        self.next_offset
    }

    /// Number of blobs pushed so far.
    pub fn written(&self) -> u32 {
        self.records.len() as u32
    }

    /// Records the next blob from its length and CRC32C, returning its record.
    pub fn push(&mut self, length: u32, checksum: u32) -> Result<RecordInfo> {
        if self.written() >= self.record_count {
            return Err(Error::RecordCountMismatch {
                expected: self.record_count,
                written: self.written() + 1,
            });
        }
        let rec = RecordInfo {
            offset: self.next_offset,
            length,
            checksum,
        };
        self.next_offset = self
            .next_offset
            .checked_add(u64::from(length))
            .ok_or(Error::PayloadTooLarge)?;
        self.records.push(rec);
        Ok(rec)
    }

    /// Records the next blob from its payload, computing length and checksum.
    pub fn push_blob(&mut self, data: &[u8]) -> Result<RecordInfo> {
        let length = u32::try_from(data.len()).map_err(|_| Error::PayloadTooLarge)?;
        self.push(length, crc32c::crc32c(data))
    }

    /// Encodes the header and index, to be written at the start of the file.
    /// Fails if a different number of blobs than announced was pushed.
    pub fn finish(&self) -> Result<Vec<u8>> {
        let written = self.written();
        if written != self.record_count {
            return Err(Error::RecordCountMismatch {
                expected: self.record_count,
                written,
            });
        }
        let mut buf = Vec::with_capacity(HEADER_LEN + self.records.len() * INDEX_RECORD_LEN);
        buf.resize(HEADER_LEN, 0);
        for rec in &self.records {
            buf.extend_from_slice(&rec.encode());
        }
        let mut header = Header {
            version: VERSION,
            record_count: self.record_count,
            checksum: 0,
        };
        let (header_bytes, index_bytes) = buf.split_at_mut(HEADER_LEN);
        header.checksum = header_index_checksum(&header.encode(), index_bytes);
        header_bytes.copy_from_slice(&header.encode());
        Ok(buf)
    }
}
