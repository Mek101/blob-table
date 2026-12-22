use std::io::{self, Cursor, Read, Seek, SeekFrom};

use blob_table::{Error, HEADER_LEN, INDEX_RECORD_LEN, MAGIC, Reader, ReaderOptions, Writer};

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
        assert_eq!(&r.read_blob(i, true).unwrap(), b);
    }
    // Random access, out of order, and the unchecked path.
    let mut buf = Vec::new();
    r.open_blob(3, false)
        .unwrap()
        .read_to_end(&mut buf)
        .unwrap();
    assert_eq!(buf, b"last");
    assert_eq!(r.read_blob(0, true).unwrap(), b"hello");
    assert!(matches!(
        r.open_blob(4, true),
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
    let err = r
        .open_blob(0, true)
        .unwrap()
        .read_exact(&mut buf)
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    // Unchecked read returns the corrupted bytes.
    r.open_blob(0, false).unwrap().read_exact(&mut buf).unwrap();
    assert_eq!(&buf[..5], b"abcde");
    assert_ne!(buf[5], b'f');
    assert!(matches!(
        r.read_blob(0, true),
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

    // Index bigger than the prefetch: exactly one more read.
    let mut src = CountingReader {
        inner: Cursor::new(file),
        reads: 0,
    };
    let r = Reader::open_with(
        &mut src,
        ReaderOptions {
            prefetch_size: 20,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(r.len(), 4);
    drop(r);
    assert_eq!(src.reads, 2);
}

#[test]
fn huge_record_count_is_rejected_without_allocating() {
    let mut file = build(&[]);
    file[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    let opts = ReaderOptions {
        prefetch_size: 16,
        ..Default::default()
    };
    assert!(matches!(
        Reader::open_with(Cursor::new(file.clone()), opts),
        Err(Error::Truncated)
    ));
    assert!(matches!(
        Reader::open(Cursor::new(file)),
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
    assert!(matches!(
        w.add_blob_from(&b"c"[..]),
        Err(Error::RecordCountMismatch { .. })
    ));
    // Rejected calls wrote nothing, so the writer is still usable.
    let file = w.finish().unwrap().into_inner();
    let mut r = Reader::open(Cursor::new(file)).unwrap();
    assert_eq!(r.len(), 1);
    assert_eq!(r.read_blob(0, true).unwrap(), b"a");
}

#[test]
fn index_over_limit_is_rejected() {
    let file = build(&sample_blobs());
    let index_len = HEADER_LEN + 4 * INDEX_RECORD_LEN;
    let opts = |max_index_len| ReaderOptions {
        max_index_len,
        ..Default::default()
    };
    assert!(matches!(
        Reader::open_with(Cursor::new(file.clone()), opts(index_len - 1)),
        Err(Error::IndexTooLarge { len, max }) if len == index_len as u64 && max == index_len - 1
    ));
    let r = Reader::open_with(Cursor::new(file), opts(index_len)).unwrap();
    assert_eq!(r.len(), 4);
}

/// A source that looks huge (like a sparse file) but holds only `data`, then zeros.
struct Sparse {
    data: Vec<u8>,
    len: u64,
    pos: u64,
}

impl Read for Sparse {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = (buf.len() as u64).min(self.len - self.pos) as usize;
        for (i, b) in buf[..n].iter_mut().enumerate() {
            *b = self.data.get(self.pos as usize + i).copied().unwrap_or(0);
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Sparse {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.pos = match pos {
            SeekFrom::Start(p) => p,
            SeekFrom::End(d) => self.len.checked_add_signed(d).unwrap(),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d).unwrap(),
        };
        Ok(self.pos)
    }
}

#[test]
fn huge_prefetch_size_is_clamped() {
    let blobs = sample_blobs();
    let opts = ReaderOptions {
        prefetch_size: usize::MAX,
        ..Default::default()
    };
    let mut r = Reader::open_with(Cursor::new(build(&blobs)), opts).unwrap();
    assert_eq!(r.read_blob(3, true).unwrap(), blobs[3]);

    let opts = ReaderOptions {
        prefetch_size: usize::MAX,
        max_index_len: usize::MAX,
    };
    let r = Reader::open_with(Cursor::new(build(&[])), opts).unwrap();
    assert!(r.is_empty());
}

#[test]
fn huge_index_in_sparse_file_is_rejected_by_default() {
    let mut data = build(&[]);
    data[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    let src = Sparse {
        data,
        len: 1 << 40,
        pos: 0,
    };
    assert!(matches!(
        Reader::open(src),
        Err(Error::IndexTooLarge { .. })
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
    assert_eq!(r.read_blob(1, true).unwrap(), b"two");
    assert_eq!(
        r.records()[0].offset,
        (HEADER_LEN + 2 * INDEX_RECORD_LEN) as u64
    );
}

/// Builds a raw `.bt` file from explicit `(offset, payload)` records and a body.
/// Offsets are absolute; `body` starts right after the index.
fn raw_file(records: &[(u64, &[u8])], body: &[u8]) -> Vec<u8> {
    let mut file = Vec::new();
    file.extend_from_slice(&MAGIC);
    file.extend_from_slice(&1u16.to_le_bytes());
    file.extend_from_slice(&0u16.to_le_bytes());
    file.extend_from_slice(&(records.len() as u32).to_le_bytes());
    file.extend_from_slice(&[0; 4]);
    for (offset, payload) in records {
        file.extend_from_slice(&offset.to_le_bytes());
        file.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        file.extend_from_slice(&crc32c::crc32c(payload).to_le_bytes());
    }
    reseal(&mut file, records.len());
    file.extend_from_slice(body);
    file
}

/// Recomputes the header/index checksum after the index was patched.
fn reseal(file: &mut [u8], count: usize) {
    let index_end = HEADER_LEN + count * INDEX_RECORD_LEN;
    let crc = crc32c::crc32c_append(crc32c::crc32c(&file[..12]), &file[HEADER_LEN..index_end]);
    file[12..16].copy_from_slice(&crc.to_le_bytes());
}

#[test]
fn magic_is_blta() {
    let file = build(&[b"x".to_vec()]);
    assert_eq!(&file[..4], b"BlTa");
    let mut old = file.clone();
    old[..4].copy_from_slice(b"BiTa");
    assert!(matches!(
        Reader::open(Cursor::new(old)),
        Err(Error::BadMagic)
    ));
}

#[test]
fn records_outside_body_are_rejected() {
    let file = build(&[b"abc".to_vec(), b"de".to_vec()]);
    let index_end = (HEADER_LEN + 2 * INDEX_RECORD_LEN) as u64;
    let rec1 = HEADER_LEN + INDEX_RECORD_LEN;
    let cases: [(u64, u32); 4] = [
        (index_end + 3, 3),         // ends one byte past EOF
        (file.len() as u64 + 1, 0), // empty payload starting past EOF
        (index_end - 1, 1),         // starts inside the index
        (u64::MAX, 1),              // offset + length overflows
    ];
    for (offset, length) in cases {
        let mut bad = file.clone();
        bad[rec1..rec1 + 8].copy_from_slice(&offset.to_le_bytes());
        bad[rec1 + 8..rec1 + 12].copy_from_slice(&length.to_le_bytes());
        reseal(&mut bad, 2);
        assert!(
            matches!(
                Reader::open(Cursor::new(bad)),
                Err(Error::InvalidRecord { index: 1 })
            ),
            "record ({offset}, {length}) accepted"
        );
    }
}

#[test]
fn permitted_layouts() {
    // Index of 4 records ends at 80. Body: gap, "hello world", trailing junk.
    let base = (HEADER_LEN + 4 * INDEX_RECORD_LEN) as u64;
    let body = b"..hello world~~";
    let len = base + body.len() as u64;
    let records: [(u64, &[u8]); 4] = [
        (base + 8, b"world"),   // out of order
        (base + 2, b"hello w"), // overlaps the previous one
        (len, b""),             // empty payload at exactly EOF
        (base + 2, b"hello"),   // shares bytes with record 1
    ];
    let file = raw_file(&records, body);
    assert_eq!(file.len() as u64, len);
    let mut r = Reader::open(Cursor::new(file)).unwrap();
    for (i, (_, payload)) in records.iter().enumerate() {
        assert_eq!(&r.read_blob(i, true).unwrap(), payload);
    }
}

fn open(file: Vec<u8>) -> Reader<Cursor<Vec<u8>>> {
    Reader::open(Cursor::new(file)).unwrap()
}

#[test]
fn out_of_order_slots() {
    let blobs = sample_blobs();
    let mut w = Writer::new(Cursor::new(Vec::new()), 4).unwrap();
    w.add_blob_at(2, &blobs[2]).unwrap();
    assert_eq!(
        w.add_blob_from_at(0, &blobs[0][..]).unwrap(),
        blobs[0].len() as u64
    );
    w.add_blob_at(3, &blobs[3]).unwrap();
    w.add_blob_at(1, &blobs[1]).unwrap();
    assert_eq!(w.written(), 4);
    let mut r = open(w.finish().unwrap().into_inner());

    let base = (HEADER_LEN + 4 * INDEX_RECORD_LEN) as u64;
    let recs = r.records().to_vec();
    assert_eq!(recs[2].offset, base);
    assert_eq!(recs[0].offset, base + blobs[2].len() as u64);
    assert_eq!(recs[3].offset, recs[0].offset + blobs[0].len() as u64);
    assert_eq!(recs[1].offset, recs[3].offset + blobs[3].len() as u64);
    for (i, b) in blobs.iter().enumerate() {
        assert_eq!(&r.read_blob(i, true).unwrap(), b);
    }
}

#[test]
fn mixed_sequential_and_slot() {
    let mut w = Writer::new(Cursor::new(Vec::new()), 4).unwrap();
    w.add_blob_at(1, b"one").unwrap();
    w.add_blob(b"zero").unwrap();
    w.add_blob_from(&b"two"[..]).unwrap();
    w.add_blob_from_at(3, &b"three"[..]).unwrap();
    let mut r = open(w.finish().unwrap().into_inner());
    for (i, b) in [&b"zero"[..], b"one", b"two", b"three"].iter().enumerate() {
        assert_eq!(&r.read_blob(i, true).unwrap()[..], *b);
    }
}

/// A source that must never be read.
struct Untouchable;

impl Read for Untouchable {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        panic!("source was read");
    }
}

#[test]
fn slot_errors_leave_writer_usable() {
    let mut w = Writer::new(Cursor::new(Vec::new()), 2).unwrap();
    w.add_blob_at(1, b"b").unwrap();
    assert!(matches!(
        w.add_blob_at(2, b"x"),
        Err(Error::NoSuchRecord { index: 2, count: 2 })
    ));
    assert!(matches!(
        w.add_blob_from_at(5, Untouchable),
        Err(Error::NoSuchRecord { index: 5, count: 2 })
    ));
    assert!(matches!(
        w.add_blob_at(1, b"x"),
        Err(Error::SlotAlreadyFilled { index: 1 })
    ));
    assert!(matches!(
        w.add_blob_from_at(1, Untouchable),
        Err(Error::SlotAlreadyFilled { index: 1 })
    ));
    w.add_blob(b"a").unwrap();
    assert!(matches!(
        w.add_blob_from(Untouchable),
        Err(Error::RecordCountMismatch { .. })
    ));
    let mut r = open(w.finish().unwrap().into_inner());
    assert_eq!(r.read_blob(0, true).unwrap(), b"a");
    assert_eq!(r.read_blob(1, true).unwrap(), b"b");
}

#[test]
fn finish_with_empty_slot_fails() {
    let mut w = Writer::new(Cursor::new(Vec::new()), 3).unwrap();
    w.add_blob_at(0, b"a").unwrap();
    w.add_blob_at(2, b"c").unwrap();
    assert!(matches!(
        w.finish(),
        Err(Error::RecordCountMismatch {
            expected: 3,
            written: 2
        })
    ));
}
