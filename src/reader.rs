use std::io::{self, Read, Seek, SeekFrom};

use crate::error::{Error, Result};
use crate::format::{
    HEADER_LEN, Header, INDEX_RECORD_LEN, MAGIC, RecordInfo, header_index_checksum,
};
use crate::read_at::ReadAt;

/// Default number of bytes read speculatively when opening a file.
pub const DEFAULT_PREFETCH_SIZE: usize = 8 * 1024;

/// Default cap on the size of the header plus index, in bytes (about 4M records).
pub const DEFAULT_MAX_INDEX_LEN: usize = 64 * 1024 * 1024;

/// Options controlling how a [`Reader`] opens a file.
#[derive(Debug, Clone, Copy)]
pub struct ReaderOptions {
    /// Bytes read in the first I/O call when opening. If the header and the whole
    /// index fit in this many bytes (`16 + 16 * record_count`), opening performs a
    /// single read; otherwise one additional read fetches the rest of the index.
    pub prefetch_size: usize,
    /// Largest header plus index (`16 + 16 * record_count` bytes) that opening will
    /// load into memory. Larger files fail with [`Error::IndexTooLarge`] before any
    /// allocation, so a corrupt or hostile (e.g. sparse) file cannot exhaust memory.
    /// Set to `usize::MAX` to disable.
    pub max_index_len: usize,
}

impl Default for ReaderOptions {
    fn default() -> Self {
        ReaderOptions {
            prefetch_size: DEFAULT_PREFETCH_SIZE,
            max_index_len: DEFAULT_MAX_INDEX_LEN,
        }
    }
}

/// Reads a `.bt` file from any seekable source.
///
/// The header and index are loaded and verified when the reader is opened;
/// payloads are only read when a blob is opened.
#[derive(Debug)]
pub struct Reader<R> {
    inner: R,
    base: u64,
    version: u16,
    records: Vec<RecordInfo>,
}

impl<R: Read + Seek> Reader<R> {
    /// Opens a `.bt` file starting at the source's current position, with default options.
    pub fn open(src: R) -> Result<Self> {
        Self::open_with(src, ReaderOptions::default())
    }

    /// Opens a `.bt` file starting at the source's current position.
    pub fn open_with(mut src: R, opts: ReaderOptions) -> Result<Self> {
        let base = src.stream_position()?;
        // Size of the `.bt` data as seen from `base`: everything up to the end of the source.
        let end = src.seek(SeekFrom::End(0))?;
        src.seek(SeekFrom::Start(base))?;
        let avail = end.saturating_sub(base);

        // Speculative read: header plus as much of the index as fits. Never larger
        // than the source or the index limit, so `prefetch_size` cannot force a
        // big allocation either.
        let prefetch = opts
            .prefetch_size
            .min(opts.max_index_len)
            .min(usize::try_from(avail).unwrap_or(usize::MAX))
            .max(HEADER_LEN);
        let mut buf = Vec::new();
        buf.try_reserve_exact(prefetch).map_err(alloc_err)?;
        buf.resize(prefetch, 0);
        let mut filled = 0usize;
        let mut needed: Option<u64> = None;
        loop {
            // Stop as soon as we hold everything we need, without an extra EOF probe.
            if let Some(n) = needed
                && filled as u64 >= n
            {
                break;
            }
            if filled == buf.len() {
                break;
            }
            let got = match src.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            filled += got;
            if needed.is_none() && filled >= HEADER_LEN {
                let header = Header::decode(buf[..HEADER_LEN].try_into().unwrap())?;
                needed = Some(index_end(header.record_count));
            }
        }
        if filled < HEADER_LEN {
            // Prefer "not a .bt file" over "truncated" for short unrelated files.
            let magic_len = filled.min(MAGIC.len());
            if buf[..magic_len] != MAGIC[..magic_len] {
                return Err(Error::BadMagic);
            }
            return Err(Error::Truncated);
        }

        let header = Header::decode(buf[..HEADER_LEN].try_into().unwrap())?;
        let needed = index_end(header.record_count);
        // Checked before allocating: guards against corrupt huge record counts.
        if needed > avail {
            return Err(Error::Truncated);
        }
        if needed > opts.max_index_len as u64 {
            return Err(Error::IndexTooLarge {
                len: needed,
                max: opts.max_index_len,
            });
        }

        if (filled as u64) < needed {
            if filled < buf.len() {
                // The source hit EOF before the index ended (it shrank while opening).
                return Err(Error::Truncated);
            }
            // Fits in usize: bounded by `max_index_len` above.
            let needed = needed as usize;
            buf.try_reserve_exact(needed - buf.len())
                .map_err(alloc_err)?;
            buf.resize(needed, 0);
            src.read_exact(&mut buf[filled..])?;
            filled = needed;
        }
        let needed = needed as usize;
        debug_assert!(filled >= needed);

        let header_bytes: &[u8; HEADER_LEN] = buf[..HEADER_LEN].try_into().unwrap();
        let index_bytes = &buf[HEADER_LEN..needed];
        let actual = header_index_checksum(header_bytes, index_bytes);
        if actual != header.checksum {
            return Err(Error::HeaderChecksumMismatch {
                expected: header.checksum,
                actual,
            });
        }

        let chunks = index_bytes.as_chunks::<INDEX_RECORD_LEN>().0;
        let mut records = Vec::new();
        records.try_reserve_exact(chunks.len()).map_err(alloc_err)?;
        for (index, chunk) in chunks.iter().enumerate() {
            let rec = RecordInfo::decode(chunk);
            // Payloads must lie entirely between the end of the index and the end
            // of the file; order, overlaps and gaps are allowed.
            let valid = rec.offset >= needed as u64
                && rec
                    .offset
                    .checked_add(u64::from(rec.length))
                    .is_some_and(|end| end <= avail);
            if !valid {
                return Err(Error::InvalidRecord { index });
            }
            records.push(rec);
        }

        Ok(Reader {
            inner: src,
            base,
            version: header.version,
            records,
        })
    }

    /// Opens a stream over blob `index`, verifying its checksum only if `verify` is true.
    ///
    /// The checksum is checked when the last byte is read; a mismatch makes that
    /// read fail with [`io::ErrorKind::InvalidData`] wrapping
    /// [`Error::PayloadChecksumMismatch`].
    ///
    /// Only one such stream can be open at a time; see [`Reader::open_blob_at`] for
    /// concurrent access.
    pub fn open_blob(&mut self, index: usize, verify: bool) -> Result<BlobReader<'_, R>> {
        let (offset, state) = locate(&self.records, self.base, index, verify)?;
        self.inner.seek(SeekFrom::Start(offset))?;
        Ok(BlobReader {
            inner: &mut self.inner,
            state,
        })
    }

    /// Reads blob `index` fully into memory, verifying its checksum only if `verify` is true.
    pub fn read_blob(&mut self, index: usize, verify: bool) -> Result<Vec<u8>> {
        read_all(self.open_blob(index, verify)?)
    }
}

impl<R> Reader<R> {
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

    /// Returns a reference to the underlying source.
    pub fn get_ref(&self) -> &R {
        &self.inner
    }

    /// Returns the underlying source.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

/// Concurrent access, available when the source supports positional reads ([`ReadAt`]).
///
/// These methods take `&self`: any number of [`BlobReaderAt`] streams may be open at
/// once, and since `&Reader<R>` is `Send` when `R: Sync`, they can be used from many
/// threads. They do not depend on the source's cursor; note that on Windows, reads
/// through a [`std::fs::File`] do move it (see [`ReadAt`]'s `File` implementation).
impl<R: ReadAt> Reader<R> {
    /// Opens a positional stream over blob `index`, verifying its checksum only if
    /// `verify` is true (checked as in [`Reader::open_blob`]).
    pub fn open_blob_at(&self, index: usize, verify: bool) -> Result<BlobReaderAt<'_, R>> {
        let (pos, state) = locate(&self.records, self.base, index, verify)?;
        Ok(BlobReaderAt {
            inner: &self.inner,
            pos,
            state,
        })
    }

    /// Reads blob `index` fully into memory with positional reads, verifying its checksum only if
    /// `verify` is true.
    pub fn read_blob_at(&self, index: usize, verify: bool) -> Result<Vec<u8>> {
        read_all(self.open_blob_at(index, verify)?)
    }
}

/// Maps a failed fallible allocation to an out-of-memory I/O error.
fn alloc_err(_: std::collections::TryReserveError) -> Error {
    Error::Io(io::Error::from(io::ErrorKind::OutOfMemory))
}

/// Byte offset (relative to the file start) where the index ends.
fn index_end(record_count: u32) -> u64 {
    HEADER_LEN as u64 + u64::from(record_count) * INDEX_RECORD_LEN as u64
}

/// Looks up a record, returning its absolute offset and a fresh stream state.
fn locate(
    records: &[RecordInfo],
    base: u64,
    index: usize,
    verify: bool,
) -> Result<(u64, BlobState)> {
    let rec = records.get(index).ok_or(Error::NoSuchRecord {
        index,
        count: records.len(),
    })?;
    Ok((base + rec.offset, BlobState::new(index, rec, verify)))
}

fn read_all<B: Read + BlobStream>(mut blob: B) -> Result<Vec<u8>> {
    // Fallible: a valid 4 GiB payload exceeds the address space of 32-bit targets.
    let mut out = Vec::new();
    out.try_reserve_exact(blob.state().length as usize)
        .map_err(alloc_err)?;
    blob.read_to_end(&mut out).map_err(unwrap_io)?;
    Ok(out)
}

/// Recovers a crate [`Error`] that was wrapped into an `io::Error` by a blob stream.
fn unwrap_io(e: io::Error) -> Error {
    if e.get_ref().is_some_and(|inner| inner.is::<Error>()) {
        *e.into_inner().unwrap().downcast::<Error>().unwrap()
    } else {
        e.into()
    }
}

/// Progress and checksum state of one blob stream, shared by both stream types.
#[derive(Debug)]
struct BlobState {
    index: usize,
    length: u32,
    remaining: u32,
    expected: u32,
    /// Running CRC; `None` when verification is disabled or already passed.
    crc: Option<u32>,
}

impl BlobState {
    fn new(index: usize, rec: &RecordInfo, verify: bool) -> Self {
        BlobState {
            index,
            length: rec.length,
            remaining: rec.length,
            expected: rec.checksum,
            crc: verify.then_some(0),
        }
    }

    /// Called at end of blob: verifies the checksum if still pending.
    fn verify(&mut self) -> io::Result<()> {
        match self.crc {
            Some(actual) if actual != self.expected => Err(Error::PayloadChecksumMismatch {
                index: self.index,
                expected: self.expected,
                actual,
            }
            .into()),
            _ => {
                self.crc = None;
                Ok(())
            }
        }
    }

    /// Accounts for `data` just read from the source.
    fn consume(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Err(Error::Truncated.into());
        }
        if let Some(crc) = self.crc.as_mut() {
            *crc = crc32c::crc32c_append(*crc, data);
        }
        self.remaining -= data.len() as u32;
        if self.remaining == 0 {
            // Fail on the final chunk so callers using read_exact also see the mismatch.
            self.verify()?;
        }
        Ok(data.len())
    }

    /// Shared `Read::read` skeleton; `io` performs the actual read into the given buffer.
    fn read_with(
        &mut self,
        buf: &mut [u8],
        io: impl FnOnce(&mut [u8]) -> io::Result<usize>,
    ) -> io::Result<usize> {
        if self.remaining == 0 {
            self.verify()?;
            return Ok(0);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len().min(self.remaining as usize);
        let got = io(&mut buf[..want])?;
        self.consume(&buf[..got])
    }
}

/// Access to the shared state, so accessors and helpers work for both stream types.
trait BlobStream {
    fn state(&self) -> &BlobState;
}

macro_rules! blob_accessors {
    ($ty:ident) => {
        impl<R> BlobStream for $ty<'_, R> {
            fn state(&self) -> &BlobState {
                &self.state
            }
        }

        impl<R> $ty<'_, R> {
            /// Total payload length.
            pub fn len(&self) -> u64 {
                u64::from(self.state.length)
            }

            /// Whether the payload is empty.
            pub fn is_empty(&self) -> bool {
                self.state.length == 0
            }

            /// Bytes not yet read.
            pub fn remaining(&self) -> u64 {
                u64::from(self.state.remaining)
            }

            /// Index of the blob in the file.
            pub fn index(&self) -> usize {
                self.state.index
            }
        }
    };
}

/// A stream over a single blob's payload, using the source's cursor.
/// Created by [`Reader::open_blob`] and friends.
#[derive(Debug)]
pub struct BlobReader<'a, R> {
    inner: &'a mut R,
    state: BlobState,
}

blob_accessors!(BlobReader);

impl<R: Read> Read for BlobReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let inner = &mut *self.inner;
        self.state.read_with(buf, |b| inner.read(b))
    }
}

/// A stream over a single blob's payload using positional reads; many can be open at once.
/// Created by [`Reader::open_blob_at`] and friends.
#[derive(Debug)]
pub struct BlobReaderAt<'a, R> {
    inner: &'a R,
    /// Absolute position of the next byte to read.
    pos: u64,
    state: BlobState,
}

blob_accessors!(BlobReaderAt);

impl<R: ReadAt> Read for BlobReaderAt<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let (inner, pos) = (self.inner, self.pos);
        let n = self.state.read_with(buf, |b| inner.read_at(b, pos))?;
        self.pos += n as u64;
        Ok(n)
    }
}
