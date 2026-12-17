use std::io::{self, Read, Seek, SeekFrom};

use crate::error::{Error, Result};
use crate::format::{HEADER_LEN, RecordInfo};
use crate::read_at::ReadAt;
use crate::sansio::{BlobTape, BlobTapeParser, BlobVerifier, Progress};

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
        ReaderOptions {
            prefetch_size: DEFAULT_PREFETCH_SIZE,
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
    tape: BlobTape,
}

impl<R: Read + Seek> Reader<R> {
    /// Opens a `.bt` file starting at the source's current position, with default options.
    pub fn open(src: R) -> Result<Self> {
        Self::open_with(src, ReaderOptions::default())
    }

    /// Opens a `.bt` file starting at the source's current position.
    pub fn open_with(mut src: R, opts: ReaderOptions) -> Result<Self> {
        let base = src.stream_position()?;

        // Speculative read: header plus as much of the index as fits. Parsing after
        // each read stops as soon as the whole index is held, without an extra EOF probe.
        let mut buf = vec![0u8; opts.prefetch_size.max(HEADER_LEN)];
        let mut filled = 0usize; // bytes read into `buf`
        let mut fed = 0usize; // bytes already handed to the parser
        let mut parser = BlobTapeParser::new();
        let tape = loop {
            match parser.feed(&buf[fed..filled])? {
                Progress::Complete(tape) => break tape,
                Progress::Incomplete { needed } => {
                    fed = filled;
                    // Make sure the source can actually hold the bytes the parser
                    // needs before allocating (guards against corrupt huge record counts).
                    let needed = usize::try_from(needed).map_err(|_| Error::Truncated)?;
                    let required = filled.checked_add(needed).ok_or(Error::Truncated)?;
                    if required > buf.len() {
                        let here = src.stream_position()?;
                        let end = src.seek(SeekFrom::End(0))?;
                        if end.saturating_sub(base) < required as u64 {
                            return Err(Error::Truncated);
                        }
                        src.seek(SeekFrom::Start(here))?;
                        buf.resize(required, 0);
                    }
                    match src.read(&mut buf[filled..]) {
                        // The source hit EOF before the index ended.
                        Ok(0) => return Err(Error::Truncated),
                        Ok(n) => filled += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => return Err(e.into()),
                    }
                }
            }
        };

        // Offsets are relative to `base`; make sure the absolute ones don't overflow.
        for (i, rec) in tape.records().iter().enumerate() {
            if base
                .checked_add(rec.offset + u64::from(rec.length))
                .is_none()
            {
                return Err(Error::InvalidRecord { index: i });
            }
        }

        Ok(Reader {
            inner: src,
            base,
            tape,
        })
    }

    /// Opens a stream over blob `index`, verifying its checksum.
    ///
    /// The checksum is checked when the last byte is read; a mismatch makes that
    /// read fail with [`io::ErrorKind::InvalidData`] wrapping
    /// [`Error::PayloadChecksumMismatch`].
    ///
    /// Only one such stream can be open at a time; see [`Reader::open_blob_at`] for
    /// concurrent access.
    pub fn open_blob(&mut self, index: usize) -> Result<BlobReader<'_, R>> {
        self.open_blob_with(index, true)
    }

    /// Opens a stream over blob `index` without verifying its checksum.
    pub fn open_blob_unchecked(&mut self, index: usize) -> Result<BlobReader<'_, R>> {
        self.open_blob_with(index, false)
    }

    /// Opens a stream over blob `index`, verifying its checksum only if `verify` is true.
    pub fn open_blob_with(&mut self, index: usize, verify: bool) -> Result<BlobReader<'_, R>> {
        let (offset, state) = locate(&self.tape, self.base, index, verify)?;
        self.inner.seek(SeekFrom::Start(offset))?;
        Ok(BlobReader {
            inner: &mut self.inner,
            state,
        })
    }

    /// Reads blob `index` fully into memory, verifying its checksum.
    pub fn read_blob(&mut self, index: usize) -> Result<Vec<u8>> {
        read_all(self.open_blob(index)?)
    }
}

impl<R> Reader<R> {
    /// Format version of the file.
    pub fn version(&self) -> u16 {
        self.tape.version()
    }

    /// All blob records in file order.
    pub fn records(&self) -> &[RecordInfo] {
        self.tape.records()
    }

    /// Number of blobs in the file.
    pub fn len(&self) -> usize {
        self.tape.len()
    }

    /// Whether the file contains no blobs.
    pub fn is_empty(&self) -> bool {
        self.tape.is_empty()
    }

    /// The parsed and verified header and index.
    pub fn tape(&self) -> &BlobTape {
        &self.tape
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
/// threads. They never touch the source's cursor.
impl<R: ReadAt> Reader<R> {
    /// Opens a positional stream over blob `index`, verifying its checksum
    /// (checked as in [`Reader::open_blob`]).
    pub fn open_blob_at(&self, index: usize) -> Result<BlobReaderAt<'_, R>> {
        self.open_blob_at_with(index, true)
    }

    /// Opens a positional stream over blob `index` without verifying its checksum.
    pub fn open_blob_at_unchecked(&self, index: usize) -> Result<BlobReaderAt<'_, R>> {
        self.open_blob_at_with(index, false)
    }

    /// Opens a positional stream over blob `index`, verifying its checksum only if
    /// `verify` is true.
    pub fn open_blob_at_with(&self, index: usize, verify: bool) -> Result<BlobReaderAt<'_, R>> {
        let (pos, state) = locate(&self.tape, self.base, index, verify)?;
        Ok(BlobReaderAt {
            inner: &self.inner,
            pos,
            state,
        })
    }

    /// Reads blob `index` fully into memory with positional reads, verifying its checksum.
    pub fn read_blob_at(&self, index: usize) -> Result<Vec<u8>> {
        read_all(self.open_blob_at(index)?)
    }
}

/// Looks up a record, returning its absolute offset and a fresh stream state.
fn locate(tape: &BlobTape, base: u64, index: usize, verify: bool) -> Result<(u64, BlobState)> {
    let rec = tape.record(index)?;
    Ok((base + rec.offset, BlobState::new(index, rec, verify)))
}

fn read_all<B: Read + BlobStream>(mut blob: B) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(blob.state().length as usize);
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
    /// `None` when verification is disabled or already passed.
    verifier: Option<BlobVerifier>,
}

impl BlobState {
    fn new(index: usize, rec: &RecordInfo, verify: bool) -> Self {
        BlobState {
            index,
            length: rec.length,
            remaining: rec.length,
            verifier: verify.then(|| BlobVerifier::new(index, rec)),
        }
    }

    /// Called at end of blob: verifies the checksum if still pending. A failure
    /// keeps the verifier, so every later read reports it too.
    fn verify(&mut self) -> io::Result<()> {
        if let Some(verifier) = &self.verifier {
            verifier.finish()?;
            self.verifier = None;
        }
        Ok(())
    }

    /// Accounts for `data` just read from the source.
    fn consume(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Err(Error::Truncated.into());
        }
        if let Some(verifier) = self.verifier.as_mut() {
            // Reads are capped to `remaining`, so this cannot overrun.
            verifier.update(data)?;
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
