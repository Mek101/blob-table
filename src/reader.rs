use std::io::{self, Read, Seek, SeekFrom};

use crate::error::{Error, Result};
use crate::format::{
    HEADER_LEN, Header, INDEX_RECORD_LEN, RecordInfo, header_index_checksum,
};

/// Default number of bytes read speculatively when opening a file.
pub const DEFAULT_PREFETCH_SIZE: usize = 8 * 1024;

/// Options controlling how a [`Reader`] opens a file.
#[derive(Debug, Clone, Copy)]
pub struct ReaderOptions {
    /// Bytes read in the first I/O call when opening. If the header and the whole
    /// index fit in this many bytes (`16 + 16 * record_count`), opening performs a
    /// single read; otherwise one additional read fetches the rest of the index.
    pub prefetch_size: usize,
}

impl Default for ReaderOptions {
    fn default() -> Self {
        ReaderOptions { prefetch_size: DEFAULT_PREFETCH_SIZE }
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

        // Speculative read: header plus as much of the index as fits.
        let mut buf = vec![0u8; opts.prefetch_size.max(HEADER_LEN)];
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
            return Err(Error::Truncated);
        }

        let header = Header::decode(buf[..HEADER_LEN].try_into().unwrap())?;
        let needed = index_end(header.record_count);

        if (filled as u64) < needed {
            if filled < buf.len() {
                // The source hit EOF before the index ended.
                return Err(Error::Truncated);
            }
            // Index larger than the prefetch: make sure the source can actually hold it
            // before allocating (guards against corrupt huge record counts).
            let here = src.stream_position()?;
            let end = src.seek(SeekFrom::End(0))?;
            if end.saturating_sub(base) < needed {
                return Err(Error::Truncated);
            }
            src.seek(SeekFrom::Start(here))?;
            let needed = usize::try_from(needed).map_err(|_| Error::Truncated)?;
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
            return Err(Error::HeaderChecksumMismatch { expected: header.checksum, actual });
        }

        let records = index_bytes
            .as_chunks::<INDEX_RECORD_LEN>()
            .0
            .iter()
            .enumerate()
            .map(|(index, chunk)| {
                let rec = RecordInfo::decode(chunk);
                let valid = rec.offset >= needed as u64
                    && rec.offset.checked_add(u64::from(rec.length)).is_some()
                    && base.checked_add(rec.offset + u64::from(rec.length)).is_some();
                if valid { Ok(rec) } else { Err(Error::InvalidRecord { index }) }
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(Reader { inner: src, base, version: header.version, records })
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

    /// Opens a stream over blob `index`, verifying its checksum.
    ///
    /// The checksum is checked when the last byte is read; a mismatch makes that
    /// read fail with [`io::ErrorKind::InvalidData`] wrapping
    /// [`Error::PayloadChecksumMismatch`].
    pub fn open_blob(&mut self, index: usize) -> Result<BlobReader<'_, R>> {
        self.open_blob_with(index, true)
    }

    /// Opens a stream over blob `index` without verifying its checksum.
    pub fn open_blob_unchecked(&mut self, index: usize) -> Result<BlobReader<'_, R>> {
        self.open_blob_with(index, false)
    }

    /// Opens a stream over blob `index`, verifying its checksum only if `verify` is true.
    pub fn open_blob_with(&mut self, index: usize, verify: bool) -> Result<BlobReader<'_, R>> {
        let rec = *self
            .records
            .get(index)
            .ok_or(Error::NoSuchRecord { index, count: self.records.len() })?;
        self.inner.seek(SeekFrom::Start(self.base + rec.offset))?;
        Ok(BlobReader {
            inner: &mut self.inner,
            index,
            length: rec.length,
            remaining: rec.length,
            expected: rec.checksum,
            crc: verify.then_some(0),
        })
    }

    /// Reads blob `index` fully into memory, verifying its checksum.
    pub fn read_blob(&mut self, index: usize) -> Result<Vec<u8>> {
        let mut blob = self.open_blob(index)?;
        let mut out = Vec::with_capacity(blob.len() as usize);
        blob.read_to_end(&mut out).map_err(unwrap_io)?;
        Ok(out)
    }

    /// Returns the underlying source.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

/// Byte offset (relative to the file start) where the index ends.
fn index_end(record_count: u32) -> u64 {
    HEADER_LEN as u64 + u64::from(record_count) * INDEX_RECORD_LEN as u64
}

/// Recovers a crate [`Error`] that was wrapped into an `io::Error` by [`BlobReader`].
fn unwrap_io(e: io::Error) -> Error {
    if e.get_ref().is_some_and(|inner| inner.is::<Error>()) {
        *e.into_inner().unwrap().downcast::<Error>().unwrap()
    } else {
        e.into()
    }
}

/// A stream over a single blob's payload. Created by [`Reader::open_blob`] and friends.
#[derive(Debug)]
pub struct BlobReader<'a, R> {
    inner: &'a mut R,
    index: usize,
    length: u32,
    remaining: u32,
    expected: u32,
    /// Running CRC; `None` when verification is disabled or already passed.
    crc: Option<u32>,
}

impl<R> BlobReader<'_, R> {
    /// Total payload length.
    pub fn len(&self) -> u64 {
        u64::from(self.length)
    }

    /// Whether the payload is empty.
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Bytes not yet read.
    pub fn remaining(&self) -> u64 {
        u64::from(self.remaining)
    }

    /// Index of the blob in the file.
    pub fn index(&self) -> usize {
        self.index
    }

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
}

impl<R: Read> Read for BlobReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            self.verify()?;
            return Ok(0);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len().min(self.remaining as usize);
        let got = self.inner.read(&mut buf[..want])?;
        if got == 0 {
            return Err(Error::Truncated.into());
        }
        if let Some(crc) = self.crc.as_mut() {
            *crc = crc32c::crc32c_append(*crc, &buf[..got]);
        }
        self.remaining -= got as u32;
        if self.remaining == 0 {
            // Fail on the final chunk so callers using read_exact also see the mismatch.
            self.verify()?;
        }
        Ok(got)
    }
}
