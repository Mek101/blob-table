use std::io::{self, Read, Seek, SeekFrom, Write};

use crate::error::{Error, Result};
use crate::format::{
    HEADER_LEN, Header, INDEX_RECORD_LEN, RecordInfo, VERSION, header_index_checksum,
};

const COPY_BUF_LEN: usize = 64 * 1024;

/// Writes a `.bt` file to a seekable sink.
///
/// The number of records must be known up front: space for the header and index
/// is reserved first, payloads are streamed straight to the sink, and
/// [`Writer::finish`] seeks back to fill in the header and index.
///
/// If writing to the sink fails (or the source given to [`Writer::add_blob_from`]
/// fails), the writer is poisoned: every later call fails and it must be discarded.
/// Calls rejected before writing anything (one blob too many, giving
/// [`Error::RecordCountMismatch`], or an oversized [`Writer::add_blob`] payload,
/// giving [`Error::PayloadTooLarge`]) leave it usable.
#[derive(Debug)]
pub struct Writer<W: Write + Seek> {
    inner: W,
    base: u64,
    /// Current write position, relative to `base`.
    pos: u64,
    record_count: u32,
    records: Vec<RecordInfo>,
    poisoned: bool,
}

impl<W: Write + Seek> Writer<W> {
    /// Starts a `.bt` file holding exactly `record_count` blobs at the sink's current position.
    pub fn new(mut dst: W, record_count: u32) -> Result<Self> {
        let base = dst.stream_position()?;
        let reserved = HEADER_LEN as u64 + u64::from(record_count) * INDEX_RECORD_LEN as u64;
        io::copy(&mut io::repeat(0).take(reserved), &mut dst)?;
        Ok(Writer {
            inner: dst,
            base,
            pos: reserved,
            record_count,
            records: Vec::with_capacity(record_count as usize),
            poisoned: false,
        })
    }

    /// Number of blobs added so far.
    pub fn written(&self) -> u32 {
        self.records.len() as u32
    }

    /// Appends a blob from memory.
    ///
    /// Fails with [`Error::RecordCountMismatch`] if all announced blobs have
    /// already been added; nothing is written and the writer stays usable.
    pub fn add_blob(&mut self, data: &[u8]) -> Result<()> {
        self.check_can_add()?;
        let length = u32::try_from(data.len()).map_err(|_| Error::PayloadTooLarge)?;
        if let Err(e) = self.inner.write_all(data) {
            self.poisoned = true;
            return Err(e.into());
        }
        self.push_record(length, crc32c::crc32c(data));
        Ok(())
    }

    /// Appends a blob streamed from `src`, returning its length.
    ///
    /// Fails with [`Error::RecordCountMismatch`] if all announced blobs have
    /// already been added; nothing is written and the writer stays usable.
    /// Any other error poisons the writer.
    pub fn add_blob_from<Rd: Read>(&mut self, mut src: Rd) -> Result<u64> {
        self.check_can_add()?;
        let mut buf = vec![0u8; COPY_BUF_LEN];
        let mut length: u64 = 0;
        let mut crc = 0u32;
        let result = loop {
            let n = match src.read(&mut buf) {
                Ok(0) => break Ok(()),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => break Err(Error::Io(e)),
            };
            length += n as u64;
            if length > u64::from(u32::MAX) {
                break Err(Error::PayloadTooLarge);
            }
            if let Err(e) = self.inner.write_all(&buf[..n]) {
                break Err(e.into());
            }
            crc = crc32c::crc32c_append(crc, &buf[..n]);
        };
        if let Err(e) = result {
            self.poisoned = true;
            return Err(e);
        }
        self.push_record(length as u32, crc);
        Ok(length)
    }

    /// Writes the header and index and returns the sink, positioned after the last payload.
    pub fn finish(mut self) -> Result<W> {
        self.check_not_poisoned()?;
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

        self.inner.seek(SeekFrom::Start(self.base))?;
        self.inner.write_all(&buf)?;
        self.inner.seek(SeekFrom::Start(self.base + self.pos))?;
        self.inner.flush()?;
        Ok(self.inner)
    }

    fn check_not_poisoned(&self) -> Result<()> {
        if self.poisoned {
            Err(Error::Io(io::Error::other(
                "writer unusable after an earlier error",
            )))
        } else {
            Ok(())
        }
    }

    fn check_can_add(&self) -> Result<()> {
        self.check_not_poisoned()?;
        if self.written() >= self.record_count {
            return Err(Error::RecordCountMismatch {
                expected: self.record_count,
                written: self.written() + 1,
            });
        }
        Ok(())
    }

    fn push_record(&mut self, length: u32, checksum: u32) {
        self.records.push(RecordInfo {
            offset: self.pos,
            length,
            checksum,
        });
        self.pos += u64::from(length);
    }
}
