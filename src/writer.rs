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
/// Payloads are always appended to the sink, but the index slot each one is
/// recorded in can be chosen freely with [`Writer::add_blob_at`] and
/// [`Writer::add_blob_from_at`], so blobs may be added in any order.
/// [`Writer::add_blob`] and [`Writer::add_blob_from`] fill the lowest empty slot.
/// Every slot must be filled exactly once before [`Writer::finish`].
///
/// If writing to the sink fails (or the source given to [`Writer::add_blob_from`]
/// or [`Writer::add_blob_from_at`] fails), the writer is poisoned: every later
/// call fails and it must be discarded.
/// Calls rejected before writing anything leave it usable: one blob too many
/// ([`Error::RecordCountMismatch`]), a slot out of range ([`Error::NoSuchRecord`]),
/// a slot already filled ([`Error::SlotAlreadyFilled`]), or an oversized in-memory
/// payload ([`Error::PayloadTooLarge`]).
#[derive(Debug)]
pub struct Writer<W: Write + Seek> {
    inner: W,
    base: u64,
    /// Current write position, relative to `base`.
    pos: u64,
    record_count: u32,
    slots: Box<[Option<RecordInfo>]>,
    /// Number of `Some` entries in `slots`.
    filled: u32,
    /// Every slot below this index is filled.
    next_free: usize,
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
            slots: vec![None; record_count as usize].into_boxed_slice(),
            filled: 0,
            next_free: 0,
            poisoned: false,
        })
    }

    /// Number of blobs added so far.
    pub fn written(&self) -> u32 {
        self.filled
    }

    /// The next free slot. All slots below this index have been filled.
    pub fn next_free(&self) -> usize {
        self.next_free
    }

    /// Check if the writer has a blob at the index slot.
    pub fn has_blob_at(&self, slot: usize) -> bool {
        self.slots
            .get(slot)
            .map(|record_info| record_info.is_some())
            .unwrap_or(false)
    }

    /// Appends a blob from memory into the lowest empty index slot.
    ///
    /// Fails with [`Error::RecordCountMismatch`] if all announced blobs have
    /// already been added; nothing is written and the writer stays usable.
    pub fn add_blob(&mut self, data: &[u8]) -> Result<()> {
        self.check_can_add()?;
        let (length, crc) = self.write_bytes(data)?;
        let slot = self.lowest_free();
        self.place(slot, length, crc);
        Ok(())
    }

    /// Appends a blob streamed from `src` into the lowest empty index slot,
    /// returning its length.
    ///
    /// Fails with [`Error::RecordCountMismatch`] if all announced blobs have
    /// already been added; nothing is written and the writer stays usable.
    /// Any other error poisons the writer.
    pub fn add_blob_from<Rd: Read>(&mut self, src: Rd) -> Result<u64> {
        self.check_can_add()?;

        let (length, crc) = self.write_stream(src)?;
        let slot = self.lowest_free();
        self.place(slot, length, crc);

        Ok(u64::from(length))
    }

    /// Appends a blob from memory and records it in index slot `slot`.
    ///
    /// Fails with [`Error::NoSuchRecord`] if `slot` is out of range or
    /// [`Error::SlotAlreadyFilled`] if it already holds a blob; in both cases
    /// nothing is written and the writer stays usable.
    pub fn add_blob_at(&mut self, slot: usize, data: &[u8]) -> Result<()> {
        self.check_slot(slot)?;

        let (length, crc) = self.write_bytes(data)?;
        self.place(slot, length, crc);

        Ok(())
    }

    /// Appends a blob streamed from `src` and records it in index slot `slot`,
    /// returning its length.
    ///
    /// Fails with [`Error::NoSuchRecord`] if `slot` is out of range or
    /// [`Error::SlotAlreadyFilled`] if it already holds a blob; in both cases
    /// `src` is not read, nothing is written and the writer stays usable.
    /// Any other error poisons the writer.
    pub fn add_blob_from_at<Rd: Read>(&mut self, slot: usize, src: Rd) -> Result<u64> {
        self.check_slot(slot)?;

        let (length, crc) = self.write_stream(src)?;
        self.place(slot, length, crc);

        Ok(u64::from(length))
    }

    /// Writes `data` to the sink, returning its length and CRC32C.
    fn write_bytes(&mut self, data: &[u8]) -> Result<(u32, u32)> {
        let length = u32::try_from(data.len()).map_err(|_| Error::PayloadTooLarge)?;
        if let Err(e) = self.inner.write_all(data) {
            self.poisoned = true;
            return Err(e.into());
        }

        Ok((length, crc32c::crc32c(data)))
    }

    /// Copies `src` to the sink, returning its length and CRC32C.
    fn write_stream<Rd: Read>(&mut self, mut src: Rd) -> Result<(u32, u32)> {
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

        Ok((length as u32, crc))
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

        let mut buf = Vec::with_capacity(HEADER_LEN + self.slots.len() * INDEX_RECORD_LEN);
        buf.resize(HEADER_LEN, 0);
        // `filled == record_count`, so every slot is `Some`.
        for rec in self.slots.iter().flatten() {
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

    fn check_slot(&self, slot: usize) -> Result<()> {
        self.check_not_poisoned()?;
        match self.slots.get(slot) {
            None => Err(Error::NoSuchRecord {
                index: slot,
                count: self.slots.len(),
            }),
            Some(Some(_)) => Err(Error::SlotAlreadyFilled { index: slot }),
            Some(None) => Ok(()),
        }
    }

    /// Lowest empty slot. Only call when `filled < record_count`.
    fn lowest_free(&mut self) -> usize {
        while self.slots[self.next_free].is_some() {
            self.next_free += 1;
        }

        self.next_free
    }

    /// Records the payload just written at `pos` in `slot`.
    fn place(&mut self, slot: usize, length: u32, checksum: u32) {
        debug_assert!(self.slots[slot].is_none());

        self.slots[slot] = Some(RecordInfo {
            offset: self.pos,
            length,
            checksum,
        });
        self.pos += u64::from(length);
        self.filled += 1;
    }
}
