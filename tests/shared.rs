use std::io::{Cursor, Read, Seek, SeekFrom};

use blob_table::{Error, Reader, Writer};

fn blobs() -> Vec<Vec<u8>> {
    (0..8u32)
        .map(|i| {
            (0..(i * 10_000 + 3))
                .map(|j| (j.wrapping_mul(31) ^ i) as u8)
                .collect()
        })
        .collect()
}

fn build(blobs: &[Vec<u8>]) -> Vec<u8> {
    let mut w = Writer::new(Cursor::new(Vec::new()), blobs.len() as u32).unwrap();
    for b in blobs {
        w.add_blob(b).unwrap();
    }
    w.finish().unwrap().into_inner()
}

#[test]
fn interleaved_streams() {
    let blobs = blobs();
    let reader = Reader::open(Cursor::new(build(&blobs))).unwrap();
    let shared = &reader;

    let mut a = shared.open_blob_at(3, true).unwrap();
    let mut b = shared.open_blob_at(5, true).unwrap();
    let (mut out_a, mut out_b) = (Vec::new(), Vec::new());
    let mut chunk = [0u8; 777];
    loop {
        let na = a.read(&mut chunk).unwrap();
        out_a.extend_from_slice(&chunk[..na]);
        let nb = b.read(&mut chunk).unwrap();
        out_b.extend_from_slice(&chunk[..nb]);
        if na == 0 && nb == 0 {
            break;
        }
    }
    assert_eq!(out_a, blobs[3]);
    assert_eq!(out_b, blobs[5]);
}

#[test]
fn shared_checksum_handling() {
    let mut file = build(&[b"abcdef".to_vec(), b"ok".to_vec()]);
    let pos = file.len() - 3; // last byte of first blob
    file[pos] ^= 0xFF;
    let reader = Reader::open(Cursor::new(file)).unwrap();
    let shared = &reader;
    assert!(matches!(
        shared.read_blob_at(0, true),
        Err(Error::PayloadChecksumMismatch { index: 0, .. })
    ));
    let mut buf = [0u8; 6];
    let err = shared
        .open_blob_at(0, true)
        .unwrap()
        .read_exact(&mut buf)
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    let mut raw = Vec::new();
    shared
        .open_blob_at(0, false)
        .unwrap()
        .read_to_end(&mut raw)
        .unwrap();
    assert_eq!(&raw[..5], b"abcde");
    assert_eq!(shared.read_blob_at(1, true).unwrap(), b"ok");
}

// `ReadAt for File` only exists on Unix and Windows.
#[cfg(any(unix, windows))]
#[test]
fn threads_over_real_file() {
    use std::fs::{self, File};

    let blobs = blobs();
    let path = std::env::temp_dir().join(format!("blob-table-test-{}.bt", std::process::id()));
    fs::write(&path, build(&blobs)).unwrap();

    let result = std::panic::catch_unwind(|| {
        let mut reader = Reader::open(File::open(&path).unwrap()).unwrap();
        let shared = &reader;
        std::thread::scope(|s| {
            for round in 0..4 {
                for i in 0..shared.len() {
                    let expected = &blobs[(i + round) % blobs.len()];
                    s.spawn(move || {
                        assert_eq!(
                            &shared
                                .read_blob_at((i + round) % shared.len(), true)
                                .unwrap(),
                            expected
                        );
                    });
                }
            }
        });
        // The cursor-based API still works afterwards (it seeks before reading).
        assert_eq!(reader.read_blob(2, true).unwrap(), blobs[2]);
    });
    fs::remove_file(&path).unwrap();
    result.unwrap();
}

#[test]
fn shared_respects_base_offset() {
    let mut cur = Cursor::new(b"PREFIX".to_vec());
    cur.seek(SeekFrom::End(0)).unwrap();
    let mut w = Writer::new(cur, 2).unwrap();
    w.add_blob(b"one").unwrap();
    w.add_blob(b"two").unwrap();
    let mut cur = w.finish().unwrap();
    cur.seek(SeekFrom::Start(6)).unwrap();
    let reader = Reader::open(cur).unwrap();
    let shared = &reader;
    assert_eq!(shared.read_blob_at(0, true).unwrap(), b"one");
    assert_eq!(shared.read_blob_at(1, true).unwrap(), b"two");
}

#[test]
fn shared_out_of_range() {
    let reader = Reader::open(Cursor::new(build(&[]))).unwrap();
    assert!(reader.is_empty());
    assert!(matches!(
        reader.open_blob_at(0, true),
        Err(Error::NoSuchRecord { index: 0, count: 0 })
    ));
}
