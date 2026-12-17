use std::io::Cursor;
use std::ops::Range;

use blob_tape::sansio::{
    BlobTape, BlobTapeParser, BlobVerifier, Checksum, IndexEncoder, PayloadParser, Progress,
    verify_blob,
};
use blob_tape::{Error, HEADER_LEN, INDEX_RECORD_LEN, Reader, Result, Writer};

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

/// Feeds one window to a fresh parser.
fn feed_window(file: &[u8], window: Range<u64>) -> Result<Progress> {
    BlobTapeParser::new().feed(&file[window.start as usize..window.end as usize])
}

/// Parses a complete file, following the windows the parser asks for.
fn parse_tape(buf: &[u8]) -> Result<BlobTape> {
    let mut parser = BlobTapeParser::new();
    let mut window = 0..HEADER_LEN as u64;
    loop {
        let bytes = &buf[window.start as usize..window.end as usize];
        match parser.feed(bytes)? {
            Progress::Complete(tape) => return Ok(tape),
            Progress::Need { range } => window = range,
        }
    }
}

fn complete(buf: &[u8]) -> BlobTape {
    parse_tape(buf).unwrap()
}

#[test]
fn parser_requests_header_window_first() {
    let file = build_with_writer(&blobs());
    for len in [0, 3, 15] {
        assert_eq!(
            feed_window(&file, 0..len as u64).unwrap(),
            Progress::Need {
                range: 0..HEADER_LEN as u64
            },
            "prefix of {len} bytes"
        );
    }
}

#[test]
fn parser_advances_and_shrinks_index_window() {
    let file = build_with_writer(&blobs());
    let index_end = (HEADER_LEN + blobs().len() * INDEX_RECORD_LEN) as u64;

    // The header window asks for the whole index next.
    assert_eq!(
        feed_window(&file, 0..HEADER_LEN as u64).unwrap(),
        Progress::Need {
            range: HEADER_LEN as u64..index_end
        }
    );

    // A header feed may also carry the first index bytes in the same call.
    let mut parser = BlobTapeParser::new();
    assert_eq!(
        parser
            .feed(&file[0..HEADER_LEN + INDEX_RECORD_LEN])
            .unwrap(),
        Progress::Need {
            range: (HEADER_LEN + INDEX_RECORD_LEN) as u64..index_end
        }
    );

    // Feeding the index in chunks advances the window and shrinks it.
    let mut parser = BlobTapeParser::new();
    assert_eq!(
        parser.feed(&file[..HEADER_LEN]).unwrap(),
        Progress::Need {
            range: HEADER_LEN as u64..index_end
        }
    );
    assert_eq!(
        parser
            .feed(&file[HEADER_LEN..HEADER_LEN + 2 * INDEX_RECORD_LEN])
            .unwrap(),
        Progress::Need {
            range: (HEADER_LEN + 2 * INDEX_RECORD_LEN) as u64..index_end
        }
    );
    let tape = match parser
        .feed(&file[HEADER_LEN + 2 * INDEX_RECORD_LEN..index_end as usize])
        .unwrap()
    {
        Progress::Complete(tape) => tape,
        other => panic!("expected a complete tape, got {other:?}"),
    };

    assert_eq!(tape, complete(&file));
    assert_eq!(tape.encoded_len(), index_end);
    assert_eq!(tape.version(), 1);

    let reader = Reader::open(Cursor::new(file)).unwrap();
    assert_eq!(tape.records(), reader.records());
    assert_eq!(reader.tape(), &tape);
}

#[test]
fn feed_rejects_bad_data() {
    assert!(matches!(
        BlobTapeParser::new().feed(b"Bix"),
        Err(Error::BadMagic)
    ));
    assert!(matches!(
        BlobTapeParser::new().feed(b"hello"),
        Err(Error::BadMagic)
    ));

    let file = build_with_writer(&blobs());
    let mut bad = file.clone();
    bad[4] = 2;
    assert!(matches!(
        parse_tape(&bad),
        Err(Error::UnsupportedVersion(2))
    ));
    let mut bad = file.clone();
    bad[6] = 1;
    assert!(matches!(parse_tape(&bad), Err(Error::BadReserved)));
    for pos in [12, HEADER_LEN + 3, HEADER_LEN + 2 * INDEX_RECORD_LEN + 9] {
        let mut bad = file.clone();
        bad[pos] ^= 0x01;
        assert!(
            matches!(parse_tape(&bad), Err(Error::HeaderChecksumMismatch { .. })),
            "corruption at {pos} not detected"
        );
    }
}

#[test]
fn tape_record_lookup() {
    let tape = complete(&build_with_writer(&blobs()));
    assert_eq!(tape.len(), 4);
    assert!(!tape.is_empty());
    assert_eq!(tape.record(3).unwrap().length, 4);
    assert!(matches!(
        tape.record(4),
        Err(Error::NoSuchRecord { index: 4, count: 4 })
    ));
}

#[test]
fn verifier_in_chunks() {
    let blobs = blobs();
    let file = build_with_writer(&blobs);
    let tape = complete(&file);
    for (i, rec) in tape.records().iter().enumerate() {
        let start = rec.offset as usize;
        let payload = &file[start..start + rec.length as usize];
        assert_eq!(payload, &blobs[i][..]);
        verify_blob(i, rec, payload).unwrap();
        tape.verify_blob(i, payload).unwrap();
        assert_eq!(
            tape.payload_range(i).unwrap(),
            rec.offset..rec.offset + rec.length as u64
        );

        let mut v = tape.verifier(i).unwrap();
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
    let tape = complete(&file);
    let rec = tape.record(0).unwrap();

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
    assert!(matches!(
        tape.verify_blob(0, b"abcdeX"),
        Err(Error::PayloadChecksumMismatch { index: 0, .. })
    ));
    assert!(matches!(tape.verify_blob(0, b"abc"), Err(Error::Truncated)));

    // Out of range.
    assert!(matches!(
        tape.payload_range(1),
        Err(Error::NoSuchRecord { index: 1, count: 1 })
    ));
    assert!(matches!(
        tape.verifier(1),
        Err(Error::NoSuchRecord { index: 1, count: 1 })
    ));
    assert!(matches!(
        tape.verify_blob(1, b"x"),
        Err(Error::NoSuchRecord { index: 1, count: 1 })
    ));
}

#[test]
fn payload_reader_feeds_and_verifies() {
    let file = build_with_writer(&[b"abcdef".to_vec()]);
    let tape = complete(&file);
    let rec = tape.record(0).unwrap();

    // Chunked feed, checksum verified on the final byte.
    let mut r = PayloadParser::new(0, rec, true);
    assert_eq!(r.index(), 0);
    assert_eq!(r.len(), 6);
    assert_eq!(r.remaining(), 6);
    assert!(!r.is_empty());
    r.feed(b"ab").unwrap();
    r.feed(b"cd").unwrap();
    assert_eq!(r.remaining(), 2);
    r.feed(b"ef").unwrap();
    assert_eq!(r.remaining(), 0);
    r.finish().unwrap(); // no-op after success

    // Corrupted payload is caught on the final byte.
    let mut r = PayloadParser::new(0, rec, true);
    assert!(matches!(
        r.feed(b"abcdeX"),
        Err(Error::PayloadChecksumMismatch { index: 0, .. })
    ));

    // Overrun is rejected.
    let mut r = PayloadParser::new(0, rec, true);
    r.feed(b"abc").unwrap();
    assert!(matches!(
        r.feed(b"defg"),
        Err(Error::PayloadOverrun { index: 0 })
    ));

    // Truncation is caught by finish.
    let mut r = PayloadParser::new(0, rec, true);
    r.feed(b"abc").unwrap();
    assert!(matches!(r.finish(), Err(Error::Truncated)));

    // Unchecked mode still tracks length and never verifies.
    let mut r = PayloadParser::new(0, rec, false);
    r.feed(b"abcdeX").unwrap();
    assert_eq!(r.remaining(), 0);
    r.finish().unwrap();
}

#[test]
fn feed_after_complete_errors() {
    let file = build_with_writer(&[b"abc".to_vec()]);
    let mut parser = BlobTapeParser::new();
    let mut window = 0..HEADER_LEN as u64;
    loop {
        let bytes = &file[window.start as usize..window.end as usize];
        match parser.feed(bytes).unwrap() {
            Progress::Complete(_) => break,
            Progress::Need { range } => window = range,
        }
    }
    assert!(matches!(parser.feed(b""), Err(Error::AlreadyComplete)));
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
