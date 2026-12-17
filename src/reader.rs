use std::io::{self, Read, Seek, SeekFrom};

use crate::error::{Error, Result};
use crate::format::{HEADER_LEN, RecordInfo};
use crate::read_at::ReadAt;
use crate::sansio::{BlobTape, BlobTapeParser, PayloadParser, Progress};

/// Default size of the rolling buffer used while opening a file.
pub const DEFAULT_BUFFER_SIZE: usize = 8 * 1024;

/// Options controlling how a [`Reader`] opens a file.
#[derive(Debug, Clone, Copy)]
pub struct ReaderOptions {
    /// Size of the rolling buffer used to parse the header and index. Bytes the
    /// parser has already consumed are discarded, so opening never buffers more
    /// than this many bytes even for very large indexes.
    pub buffer_size: usize,
}

impl Default for ReaderOptions {
    fn default() -> Self {
        ReaderOptions {
            buffer_size: DEFAULT_BUFFER_SIZE,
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

        // Rolling buffer: bytes before the parser's current window have already
        // been consumed and are overwritten, so opening never buffers more than
        // `buffer_size` bytes no matter how large the index is.
        let mut buf = vec![0u8; opts.buffer_size.max(HEADER_LEN)];
        let mut filled = 0usize; // valid bytes in `buf`
        let mut buf_start = 0u64; // file-relative offset of `buf[0]`
        let mut parser = BlobTapeParser::new();
        let mut window = 0..HEADER_LEN as u64;

        let tape = loop {
            // Drop bytes the parser has already consumed.
            let discard = (window.start - buf_start) as usize;
            if discard > 0 {
                buf.copy_within(discard..filled, 0);
                filled -= discard;
                buf_start = window.start;
            }

            let before = window.start;
            if filled > 0 {
                match parser.feed(&buf[..filled])? {
                    Progress::Complete(tape) => break tape,
                    Progress::Need { range } => {
                        window = range;
                        if window.start != before {
                            continue;
                        }
                        // No progress: a partial record waits for more bytes.
                    }
                }
            }

            match src.read(&mut buf[filled..]) {
                // The source hit EOF before the index ended.
                Ok(0) => return Err(Error::Truncated),
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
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
        let (offset, reader) = locate(&self.tape, self.base, index, verify)?;
        self.inner.seek(SeekFrom::Start(offset))?;
        Ok(BlobReader {
            inner: &mut self.inner,
            parser: reader,
        })
    }

    /// Reads blob `index` fully into memory, verifying its checksum.
    pub fn read_blob(&mut self, index: usize) -> Result<Vec<u8>> {
        let blob = self.open_blob(index)?;
        let len = blob.len();
        read_all(blob, len)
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
        let (pos, reader) = locate(&self.tape, self.base, index, verify)?;
        Ok(BlobReaderAt {
            inner: &self.inner,
            pos,
            parser: reader,
        })
    }

    /// Reads blob `index` fully into memory with positional reads, verifying its checksum.
    pub fn read_blob_at(&self, index: usize) -> Result<Vec<u8>> {
        let blob = self.open_blob_at(index)?;
        let len = blob.len();
        read_all(blob, len)
    }
}

/// Looks up a record, returning its absolute offset and a fresh payload reader.
fn locate(tape: &BlobTape, base: u64, index: usize, verify: bool) -> Result<(u64, PayloadParser)> {
    let rec = tape.record(index)?;
    Ok((base + rec.offset, PayloadParser::new(index, rec, verify)))
}

fn read_all<B: Read>(mut blob: B, len: u64) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(len as usize);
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

macro_rules! payload_accessors {
    ($ty:ident) => {
        impl<R> $ty<'_, R> {
            /// Total payload length.
            pub fn len(&self) -> u64 {
                self.parser.len()
            }

            /// Whether the payload is empty.
            pub fn is_empty(&self) -> bool {
                self.parser.is_empty()
            }

            /// Bytes not yet read.
            pub fn remaining(&self) -> u64 {
                self.parser.remaining()
            }

            /// Index of the blob in the file.
            pub fn index(&self) -> usize {
                self.parser.index()
            }
        }
    };
}

/// A stream over a single blob's payload, using the source's cursor.
/// Created by [`Reader::open_blob`] and friends.
#[derive(Debug)]
pub struct BlobReader<'a, R> {
    inner: &'a mut R,
    parser: PayloadParser,
}

payload_accessors!(BlobReader);

impl<R: Read> Read for BlobReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.parser.remaining() == 0 {
            self.parser.finish()?;
            return Ok(0);
        }
        if buf.is_empty() {
            return Ok(0);
        }

        let want = buf.len().min(self.parser.remaining() as usize);
        let got = self.inner.read(&mut buf[..want])?;
        if got == 0 {
            self.parser.finish()?;
        }
        self.parser.feed(&buf[..got])?;
        Ok(got)
    }
}

/// A stream over a single blob's payload using positional reads; many can be open at once.
/// Created by [`Reader::open_blob_at`] and friends.
#[derive(Debug)]
pub struct BlobReaderAt<'a, R> {
    inner: &'a R,
    /// Absolute position of the next byte to read.
    pos: u64,
    parser: PayloadParser,
}

payload_accessors!(BlobReaderAt);

impl<R: ReadAt> Read for BlobReaderAt<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.parser.remaining() == 0 {
            self.parser.finish()?;
            return Ok(0);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len().min(self.parser.remaining() as usize);
        let got = self.inner.read_at(&mut buf[..want], self.pos)?;
        if got == 0 {
            self.parser.finish()?;
        }
        self.parser.feed(&buf[..got])?;
        self.pos += got as u64;
        Ok(got)
    }
}
