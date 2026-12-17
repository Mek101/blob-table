use std::io::Cursor;

use blob_tape::sansio::{BlobVerifier, Checksum, Index, IndexEncoder, Parse, verify_blob};
use blob_tape::{Error, HEADER_LEN, INDEX_RECORD_LEN, Reader, Writer};

fn blobs() -> Vec<Vec<u8>> {
    vec![
        b"hello".to_vec(),
        Vec::new(),
        (0..50_000u32).map(|i| (i % 251) as u8).collect(),
        b"last".to_vec(),
    ]
}

fn build_with_writer(blobs: &[Vec<u8>]) -> Vec<u8> {
    let mut w = Writer::new(Cursor::new(Vec::new()), blobs.len() as u32).unwrap();
    for b in blobs {
        w.add_blob(b).unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// Header + index, then payloads, written front to back with no seeking.
fn build_sequential(blobs: &[Vec<u8>]) -> Vec<u8> {
    let mut enc = IndexEncoder::new(blobs.len() as u32);
    assert_eq!(enc.next_offset(), enc.data_start());
    for b in blobs {
        let expected_offset = enc.next_offset();
        let rec = enc.push_blob(b).unwrap();
        assert_eq!(rec.offset, expected_offset);
    }
    let mut out = enc.finish().unwrap();
    assert_eq!(out.len() as u64, enc.data_start());
    for b in blobs {
        out.extend_from_slice(b);
    }
    assert_eq!(out.len() as u64, enc.next_offset());
    out
}

fn complete(buf: &[u8]) -> Index {
    match Index::parse(buf).unwrap() {
        Parse::Complete(index) => index,
        other => panic!("expected a complete index, got {other:?}"),
    }
}

#[test]
fn parse_asks_for_exactly_what_it_needs() {
    let blobs = blobs();
    let file = build_with_writer(&blobs);
    let index_end = (HEADER_LEN + blobs.len() * INDEX_RECORD_LEN) as u64;

    for len in [0, 3, 15] {
        assert_eq!(
            Index::parse(&file[..len]).unwrap(),
            Parse::Incomplete { needed: 16 },
            "prefix of {len} bytes"
        );
    }
    for len in [16, 17, index_end as usize - 1] {
        assert_eq!(
            Index::parse(&file[..len]).unwrap(),
            Parse::Incomplete { needed: index_end },
            "prefix of {len} bytes"
        );
    }
    let index = complete(&file[..index_end as usize]);
    assert_eq!(index, complete(&file)); // trailing bytes are ignored
    assert_eq!(index.encoded_len(), index_end);
    assert_eq!(index.version(), 1);

    let reader = Reader::open(Cursor::new(file)).unwrap();
    assert_eq!(index.records(), reader.records());
    assert_eq!(reader.index(), &index);
}

#[test]
fn parse_rejects_bad_data() {
    assert!(matches!(Index::parse(b"Bix"), Err(Error::BadMagic)));
    assert!(matches!(Index::parse(b"hello"), Err(Error::BadMagic)));

    let file = build_with_writer(&blobs());
    let mut bad = file.clone();
    bad[4] = 2;
    assert!(matches!(
        Index::parse(&bad),
        Err(Error::UnsupportedVersion(2))
    ));
    let mut bad = file.clone();
    bad[6] = 1;
    assert!(matches!(Index::parse(&bad), Err(Error::BadReserved)));
    for pos in [12, HEADER_LEN + 3, HEADER_LEN + 2 * INDEX_RECORD_LEN + 9] {
        let mut bad = file.clone();
        bad[pos] ^= 0x01;
        assert!(
            matches!(
                Index::parse(&bad),
                Err(Error::HeaderChecksumMismatch { .. })
            ),
            "corruption at {pos} not detected"
        );
    }
}

#[test]
fn index_record_lookup() {
    let index = complete(&build_with_writer(&blobs()));
    assert_eq!(index.len(), 4);
    assert!(!index.is_empty());
    assert_eq!(index.record(3).unwrap().length, 4);
    assert!(matches!(
        index.record(4),
        Err(Error::NoSuchRecord { index: 4, count: 4 })
    ));
}

#[test]
fn verifier_in_chunks() {
    let blobs = blobs();
    let file = build_with_writer(&blobs);
    let index = complete(&file);
    for (i, rec) in index.records().iter().enumerate() {
        let start = rec.offset as usize;
        let payload = &file[start..start + rec.length as usize];
        assert_eq!(payload, &blobs[i][..]);
        verify_blob(i, rec, payload).unwrap();

        let mut v = BlobVerifier::new(i, rec);
        for chunk in payload.chunks(777) {
            v.update(chunk).unwrap();
        }
        assert_eq!(v.remaining(), 0);
        v.finish().unwrap();
    }
}

#[test]
fn verifier_errors() {
    let file = build_with_writer(&[b"abcdef".to_vec()]);
    let index = complete(&file);
    let rec = index.record(0).unwrap();

    // Short payload.
    let mut v = BlobVerifier::new(0, rec);
    v.update(b"abc").unwrap();
    assert_eq!(v.remaining(), 3);
    assert!(matches!(v.finish(), Err(Error::Truncated)));

    // Too much data: rejected, and the chunk is not counted.
    assert!(matches!(
        v.update(b"defg"),
        Err(Error::PayloadOverrun { index: 0 })
    ));
    v.update(b"def").unwrap();
    v.finish().unwrap();

    // Corrupted payload.
    assert!(matches!(
        verify_blob(0, rec, b"abcdeX"),
        Err(Error::PayloadChecksumMismatch { index: 0, .. })
    ));
}

#[test]
fn sequential_write_matches_writer() {
    let blobs = blobs();
    let sequential = build_sequential(&blobs);
    assert_eq!(sequential, build_with_writer(&blobs));

    let mut reader = Reader::open(Cursor::new(sequential)).unwrap();
    for (i, b) in blobs.iter().enumerate() {
        assert_eq!(&reader.read_blob(i).unwrap(), b);
    }
}

#[test]
fn encoder_push_with_precomputed_checksum() {
    let mut crc = Checksum::new();
    crc.update(b"hel");
    crc.update(b"lo");
    let mut enc = IndexEncoder::new(1);
    let rec = enc.push(5, crc.value()).unwrap();
    assert_eq!(rec.checksum, crc32c::crc32c(b"hello"));

    let mut file = enc.finish().unwrap();
    file.extend_from_slice(b"hello");
    let mut reader = Reader::open(Cursor::new(file)).unwrap();
    assert_eq!(reader.read_blob(0).unwrap(), b"hello");
}

#[test]
fn encoder_count_mismatch() {
    let mut enc = IndexEncoder::new(1);
    assert!(matches!(
        enc.finish(),
        Err(Error::RecordCountMismatch {
            expected: 1,
            written: 0
        })
    ));
    enc.push_blob(b"a").unwrap();
    assert!(matches!(
        enc.push_blob(b"b"),
        Err(Error::RecordCountMismatch {
            expected: 1,
            written: 2
        })
    ));
    assert_eq!(enc.written(), 1);
    enc.finish().unwrap();

    let empty = IndexEncoder::new(0).finish().unwrap();
    assert!(complete(&empty).is_empty());
}
