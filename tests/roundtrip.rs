use std::io::{self, Cursor, Read, Seek, SeekFrom};

use blob_tape::{Error, HEADER_LEN, INDEX_RECORD_LEN, Reader, ReaderOptions, Writer};

fn sample_blobs() -> Vec<Vec<u8>> {
    vec![
        b"hello".to_vec(),
        Vec::new(),
        (0..200_000u32).map(|i| (i % 251) as u8).collect(),
        b"last".to_vec(),
    ]
}

fn build(blobs: &[Vec<u8>]) -> Vec<u8> {
    let mut w = Writer::new(Cursor::new(Vec::new()), blobs.len() as u32).unwrap();
    for (i, b) in blobs.iter().enumerate() {
        if i % 2 == 0 {
            w.add_blob(b).unwrap();
        } else {
            assert_eq!(w.add_blob_from(&b[..]).unwrap(), b.len() as u64);
        }
    }
    w.finish().unwrap().into_inner()
}

/// Wraps a source and counts `read` calls.
struct CountingReader<R> {
    inner: R,
    reads: usize,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        self.inner.read(buf)
    }
}

impl<R: Seek> Seek for CountingReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

#[test]
fn roundtrip() {
    let blobs = sample_blobs();
    let file = build(&blobs);
    let mut r = Reader::open(Cursor::new(file)).unwrap();
    assert_eq!(r.version(), 1);
    assert_eq!(r.len(), blobs.len());
    let mut expected_offset = (HEADER_LEN + blobs.len() * INDEX_RECORD_LEN) as u64;
    for (i, b) in blobs.iter().enumerate() {
        let rec = r.records()[i];
        assert_eq!(rec.offset, expected_offset);
        assert_eq!(rec.length as usize, b.len());
        assert_eq!(rec.checksum, crc32c::crc32c(b));
        expected_offset += b.len() as u64;
        assert_eq!(&r.read_blob(i).unwrap(), b);
    }
    // Random access, out of order, and the unchecked path.
    let mut buf = Vec::new();
    r.open_blob_unchecked(3)
        .unwrap()
        .read_to_end(&mut buf)
        .unwrap();
    assert_eq!(buf, b"last");
    assert_eq!(r.read_blob(0).unwrap(), b"hello");
    assert!(matches!(
        r.open_blob(4),
        Err(Error::NoSuchRecord { index: 4, count: 4 })
    ));
}

#[test]
fn read_exact_detects_corruption() {
    let mut file = build(&[b"abcdef".to_vec()]);
    let last = file.len() - 1;
    file[last] ^= 0xFF;
    let mut r = Reader::open(Cursor::new(file)).unwrap();
    let mut buf = [0u8; 6];
    let err = r.open_blob(0).unwrap().read_exact(&mut buf).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    // Unchecked read returns the corrupted bytes.
    r.open_blob_unchecked(0)
        .unwrap()
        .read_exact(&mut buf)
        .unwrap();
    assert_eq!(&buf[..5], b"abcde");
    assert_ne!(buf[5], b'f');
    assert!(matches!(
        r.read_blob(0),
        Err(Error::PayloadChecksumMismatch { index: 0, .. })
    ));
}

#[test]
fn header_and_index_corruption() {
    let file = build(&sample_blobs());
    for pos in [8, HEADER_LEN + 3, HEADER_LEN + 2 * INDEX_RECORD_LEN + 9, 12] {
        let mut bad = file.clone();
        bad[pos] ^= 0x01;
        assert!(
            matches!(
                Reader::open(Cursor::new(bad)),
                Err(Error::HeaderChecksumMismatch { .. }) | Err(Error::Truncated)
            ),
            "corruption at {pos} not detected"
        );
    }
}

#[test]
fn header_validation() {
    let file = build(&[b"x".to_vec()]);
    let mut bad = file.clone();
    bad[0] = b'X';
    assert!(matches!(
        Reader::open(Cursor::new(bad)),
        Err(Error::BadMagic)
    ));
    let mut bad = file.clone();
    bad[4] = 2;
    assert!(matches!(
        Reader::open(Cursor::new(bad)),
        Err(Error::UnsupportedVersion(2))
    ));
    let mut bad = file.clone();
    bad[6] = 1;
    assert!(matches!(
        Reader::open(Cursor::new(bad)),
        Err(Error::BadReserved)
    ));
    assert!(matches!(
        Reader::open(Cursor::new(&file[..10])),
        Err(Error::Truncated)
    ));
    assert!(matches!(
        Reader::open(Cursor::new(&file[..20])),
        Err(Error::Truncated)
    ));
}

#[test]
fn single_read_when_index_fits() {
    let file = build(&sample_blobs());
    let mut src = CountingReader {
        inner: Cursor::new(file.clone()),
        reads: 0,
    };
    let r = Reader::open(&mut src).unwrap();
    assert_eq!(r.len(), 4);
    drop(r);
    assert_eq!(src.reads, 1);

    // Index bigger than the buffer: streamed in rolling chunks, so more reads
    // are needed but the result is identical.
    let mut src = CountingReader {
        inner: Cursor::new(file),
        reads: 0,
    };
    let r = Reader::open_with(&mut src, ReaderOptions { buffer_size: 20 }).unwrap();
    assert_eq!(r.len(), 4);
    drop(r);
    assert!(src.reads > 1);
}

#[test]
fn huge_record_count_is_rejected_without_allocating() {
    let mut file = build(&[]);
    file[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    let opts = ReaderOptions { buffer_size: 16 };
    assert!(matches!(
        Reader::open_with(Cursor::new(file), opts),
        Err(Error::Truncated)
    ));
}

#[test]
fn empty_file() {
    let file = build(&[]);
    assert_eq!(file.len(), HEADER_LEN);
    let r = Reader::open(Cursor::new(file)).unwrap();
    assert!(r.is_empty());
}

#[test]
fn writer_count_mismatch() {
    let w = Writer::new(Cursor::new(Vec::new()), 2).unwrap();
    assert!(matches!(
        w.finish(),
        Err(Error::RecordCountMismatch {
            expected: 2,
            written: 0
        })
    ));

    let mut w = Writer::new(Cursor::new(Vec::new()), 1).unwrap();
    w.add_blob(b"a").unwrap();
    assert!(matches!(
        w.add_blob(b"b"),
        Err(Error::RecordCountMismatch { .. })
    ));
}

#[test]
fn embedded_at_nonzero_offset() {
    let mut cur = Cursor::new(b"PREFIX".to_vec());
    cur.seek(SeekFrom::End(0)).unwrap();
    let mut w = Writer::new(cur, 2).unwrap();
    w.add_blob(b"one").unwrap();
    w.add_blob(b"two").unwrap();
    let mut cur = w.finish().unwrap();
    cur.seek(SeekFrom::Start(6)).unwrap();
    let mut r = Reader::open(cur).unwrap();
    assert_eq!(r.read_blob(1).unwrap(), b"two");
    assert_eq!(
        r.records()[0].offset,
        (HEADER_LEN + 2 * INDEX_RECORD_LEN) as u64
    );
}
