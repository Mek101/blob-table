//! IO-free core of the format: parse and verify the header and index, check
//! payloads and encode the index using byte slices only.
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
//! Parsing is a two-phase process: feed the header first, then whatever bytes
//! the parser still needs. Once [`Progress::Complete`] yields a [`BlobTape`],
//! the header and index are verified and the tape can locate and check blobs.
//!
//! ```
//! use blob_tape::sansio::{BlobTapeParser, Progress};
//! # fn main() -> Result<(), blob_tape::Error> {
//! # let mut enc = blob_tape::sansio::IndexEncoder::new(1);
//! # enc.push_blob(b"hello")?;
//! # let mut file = enc.finish()?;
//! # file.extend_from_slice(b"hello");
//! // Fetch the header (one request), then the index (another, only if needed).
//! let mut parser = BlobTapeParser::new();
//! let blob_tape = match parser.feed(&file[..16])? {
//!     Progress::Complete(blob_tape) => blob_tape,
//!     Progress::Incomplete { needed } => {
//!         // `needed` is how many more bytes the parser needs; compare it with
//!         // the file size before allocating.
//!         let index = &file[16..16 + needed as usize];
//!         match parser.feed(index)? {
//!             Progress::Complete(blob_tape) => blob_tape,
//!             Progress::Incomplete { .. } => unreachable!("file is complete"),
//!         }
//!     }
//! };
//!
//! // Header and index are verified. Locate, fetch and check one blob.
//! let range = blob_tape.payload_range(0)?;
//! let payload = &file[range.start as usize..range.end as usize];
//! blob_tape.verify_blob(0, payload)?;
//! assert_eq!(payload, b"hello");
//!
//! // For chunked checks, get a verifier instead.
//! let mut verifier = blob_tape.verifier(0)?;
//! for chunk in payload.chunks(2) {
//!     verifier.update(chunk)?;
//! }
//! verifier.finish()?;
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

use std::ops::Range;

use crate::error::{Error, Result};
use crate::format::{
    HEADER_LEN, Header, INDEX_RECORD_LEN, MAGIC, RecordInfo, VERSION, header_index_checksum,
};

/// Byte offset (relative to the file start) where the index ends.
fn index_end(record_count: u32) -> u64 {
    HEADER_LEN as u64 + u64::from(record_count) * INDEX_RECORD_LEN as u64
}

/// Incremental, IO-free parser for the header and index of a `.bt` file.
///
/// Feed it bytes from the start of the stream, in order, until
/// [`Progress::Complete`] yields a [`BlobTape`]. The parser keeps only the
/// header and index bytes it needs; anything fed past the end of the index is
/// ignored.
#[derive(Debug, Clone)]
pub struct BlobTapeParser {
    buffered: Vec<u8>,
    state: ParserState,
}

#[derive(Debug, Clone)]
enum ParserState {
    NeedHeader,
    NeedIndex { record_count: u32 },
    Done,
}

impl Default for BlobTapeParser {
    fn default() -> Self {
        BlobTapeParser {
            buffered: Vec::new(),
            state: ParserState::NeedHeader,
        }
    }
}

impl BlobTapeParser {
    /// Starts parsing from the first byte of a `.bt` stream.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends `data` to the bytes seen so far and makes as much progress as possible.
    ///
    /// `data` must be the next bytes of the file, in order from the start. After
    /// [`Progress::Complete`] is returned, further calls fail with
    /// [`Error::AlreadyComplete`].
    pub fn feed(&mut self, data: &[u8]) -> Result<Progress> {
        let mut rest = data;
        loop {
            match self.state {
                ParserState::Done => return Err(Error::AlreadyComplete),
                ParserState::NeedHeader => {
                    let room = HEADER_LEN - self.buffered.len();
                    let take = room.min(rest.len());
                    self.buffered.extend_from_slice(&rest[..take]);
                    rest = &rest[take..];
                    if self.buffered.len() < HEADER_LEN {
                        // Prefer "not a .bt file" over "need more" for unrelated data.
                        let magic_len = self.buffered.len().min(MAGIC.len());
                        if self.buffered[..magic_len] != MAGIC[..magic_len] {
                            return Err(Error::BadMagic);
                        }
                        return Ok(Progress::Incomplete {
                            needed: (HEADER_LEN - self.buffered.len()) as u64,
                        });
                    }
                    let header_bytes: &[u8; HEADER_LEN] =
                        self.buffered[..HEADER_LEN].try_into().unwrap();
                    let header = Header::decode(header_bytes)?;
                    self.state = ParserState::NeedIndex {
                        record_count: header.record_count,
                    };
                }
                ParserState::NeedIndex { record_count } => {
                    let needed = index_end(record_count) as usize;
                    let room = needed - self.buffered.len();
                    let take = room.min(rest.len());
                    self.buffered.extend_from_slice(&rest[..take]);
                    if self.buffered.len() < needed {
                        return Ok(Progress::Incomplete {
                            needed: (needed - self.buffered.len()) as u64,
                        });
                    }

                    let header_bytes: &[u8; HEADER_LEN] =
                        self.buffered[..HEADER_LEN].try_into().unwrap();
                    let header = Header::decode(header_bytes)?;
                    let index_bytes = &self.buffered[HEADER_LEN..needed];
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

                    self.state = ParserState::Done;
                    return Ok(Progress::Complete(BlobTape {
                        version: header.version,
                        records,
                    }));
                }
            }
        }
    }
}

/// Result of [`BlobTapeParser::feed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    /// More bytes are needed: feed at least `needed` more bytes (additional, not
    /// a total from the start of the file).
    ///
    /// `needed` is derived from the (not yet verified) header, so a corrupt file
    /// can ask for a huge amount: compare it with the source size before
    /// allocating.
    Incomplete { needed: u64 },
    /// The header and index were complete and valid. The parser is done.
    Complete(BlobTape),
}

/// The decoded and verified header and index of a `.bt` file.
///
/// There is no public constructor: a [`BlobTape`] is only produced by
/// [`BlobTapeParser::feed`] returning [`Progress::Complete`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobTape {
    version: u16,
    records: Vec<RecordInfo>,
}

impl BlobTape {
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

    /// Byte range of blob `index`'s payload, relative to the start of the `.bt` data.
    pub fn payload_range(&self, index: usize) -> Result<Range<u64>> {
        let rec = self.record(index)?;
        Ok(rec.offset..rec.offset + u64::from(rec.length))
    }

    /// Starts a chunked checksum check of blob `index`'s payload.
    pub fn verifier(&self, index: usize) -> Result<BlobVerifier> {
        let rec = self.record(index)?;
        Ok(BlobVerifier::new(index, rec))
    }

    /// Checks blob `index`'s whole payload in one call.
    pub fn verify_blob(&self, index: usize, data: &[u8]) -> Result<()> {
        let mut verifier = self.verifier(index)?;
        verifier.update(data)?;
        verifier.finish()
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
///
/// Prefer [`BlobTape::verify_blob`] when you already have a [`BlobTape`].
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
