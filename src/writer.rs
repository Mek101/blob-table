use std::io::{self, Read, Seek, SeekFrom, Write};

use crate::error::{Error, Result};
use crate::sansio::{Checksum, IndexEncoder};

const COPY_BUF_LEN: usize = 64 * 1024;

/// Writes a `.bt` file to a seekable sink.
///
/// The number of records must be known up front: space for the header and index
/// is reserved first, payloads are streamed straight to the sink, and
/// [`Writer::finish`] seeks back to fill in the header and index.
///
/// If any method returns an error, the writer must be discarded: later calls fail.
///
/// For sinks that can't seek, see [`IndexEncoder`].
#[derive(Debug)]
pub struct Writer<W: Write + Seek> {
    inner: W,
    base: u64,
    encoder: IndexEncoder,
    poisoned: bool,
}

impl<W: Write + Seek> Writer<W> {
    /// Starts a `.bt` file holding exactly `record_count` blobs at the sink's current position.
    pub fn new(mut dst: W, record_count: u32) -> Result<Self> {
        let base = dst.stream_position()?;
        let encoder = IndexEncoder::new(record_count);
        io::copy(&mut io::repeat(0).take(encoder.data_start()), &mut dst)?;
        Ok(Writer {
            inner: dst,
            base,
            encoder,
            poisoned: false,
        })
    }

    /// Number of blobs added so far.
    pub fn written(&self) -> u32 {
        self.encoder.written()
    }

    /// Appends a blob from memory.
    pub fn add_blob(&mut self, data: &[u8]) -> Result<()> {
        self.check_can_add()?;
        let length = u32::try_from(data.len()).map_err(|_| Error::PayloadTooLarge)?;
        if let Err(e) = self.inner.write_all(data) {
            self.poisoned = true;
            return Err(e.into());
        }
        self.record(length, crc32c::crc32c(data))
    }

    /// Appends a blob streamed from `src`, returning its length.
    pub fn add_blob_from<Rd: Read>(&mut self, mut src: Rd) -> Result<u64> {
        self.check_can_add()?;
        let mut buf = vec![0u8; COPY_BUF_LEN];
        let mut length: u64 = 0;
        let mut crc = Checksum::new();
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
            crc.update(&buf[..n]);
        };
        if let Err(e) = result {
            self.poisoned = true;
            return Err(e);
        }
        self.record(length as u32, crc.value())?;
        Ok(length)
    }

    /// Writes the header and index and returns the sink, positioned after the last payload.
    pub fn finish(mut self) -> Result<W> {
        self.check_not_poisoned()?;
        let header_and_index = self.encoder.finish()?;
        self.inner.seek(SeekFrom::Start(self.base))?;
        self.inner.write_all(&header_and_index)?;
        self.inner
            .seek(SeekFrom::Start(self.base + self.encoder.next_offset()))?;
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

    /// Checked before writing a payload, so a rejected blob writes nothing.
    fn check_can_add(&self) -> Result<()> {
        self.check_not_poisoned()?;
        if self.written() >= self.encoder.record_count() {
            return Err(Error::RecordCountMismatch {
                expected: self.encoder.record_count(),
                written: self.written() + 1,
            });
        }
        Ok(())
    }

    /// Adds the index record for a payload that has just been written.
    fn record(&mut self, length: u32, checksum: u32) -> Result<()> {
        if let Err(e) = self.encoder.push(length, checksum) {
            self.poisoned = true;
            return Err(e);
        }
        Ok(())
    }
}
