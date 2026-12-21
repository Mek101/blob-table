//! On-disk layout of the `.bt` header and index records (all little-endian).

use crate::error::{Error, Result};

/// Magic number at the start of every `.bt` file.
pub const MAGIC: [u8; 4] = *b"BlTa";
/// Format version written by this library (and the only one it reads).
pub const VERSION: u16 = 1;
/// Size of the header in bytes.
pub const HEADER_LEN: usize = 16;
/// Size of one index record in bytes.
pub const INDEX_RECORD_LEN: usize = 16;
/// Header bytes covered by the header/index checksum (everything but the checksum field).
pub(crate) const HEADER_CHECKED_LEN: usize = 12;

/// Fixed-size file header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Header {
    pub version: u16,
    pub record_count: u32,
    pub checksum: u32,
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..4].copy_from_slice(&MAGIC);
        b[4..6].copy_from_slice(&self.version.to_le_bytes());
        // b[6..8] reserved = 0
        b[8..12].copy_from_slice(&self.record_count.to_le_bytes());
        b[12..16].copy_from_slice(&self.checksum.to_le_bytes());
        b
    }

    /// Decodes and validates magic, version and reserved field (not the checksum).
    pub fn decode(b: &[u8; HEADER_LEN]) -> Result<Self> {
        if b[0..4] != MAGIC {
            return Err(Error::BadMagic);
        }
        let version = u16::from_le_bytes([b[4], b[5]]);
        if version != VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        if b[6..8] != [0, 0] {
            return Err(Error::BadReserved);
        }
        Ok(Header {
            version,
            record_count: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            checksum: u32::from_le_bytes(b[12..16].try_into().unwrap()),
        })
    }
}

/// Index entry describing one blob in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordInfo {
    /// Offset of the payload from the start of the `.bt` data.
    pub offset: u64,
    /// Payload length in bytes.
    pub length: u32,
    /// CRC32C of the payload.
    pub checksum: u32,
}

impl RecordInfo {
    pub(crate) fn encode(&self) -> [u8; INDEX_RECORD_LEN] {
        let mut b = [0u8; INDEX_RECORD_LEN];
        b[0..8].copy_from_slice(&self.offset.to_le_bytes());
        b[8..12].copy_from_slice(&self.length.to_le_bytes());
        b[12..16].copy_from_slice(&self.checksum.to_le_bytes());
        b
    }

    pub(crate) fn decode(b: &[u8; INDEX_RECORD_LEN]) -> Self {
        RecordInfo {
            offset: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            length: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            checksum: u32::from_le_bytes(b[12..16].try_into().unwrap()),
        }
    }
}

/// CRC32C over header bytes `[0..12)` followed by the raw index bytes.
pub(crate) fn header_index_checksum(header: &[u8; HEADER_LEN], index: &[u8]) -> u32 {
    let crc = crc32c::crc32c(&header[..HEADER_CHECKED_LEN]);
    crc32c::crc32c_append(crc, index)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let h = Header {
            version: VERSION,
            record_count: 42,
            checksum: 0xDEADBEEF,
        };
        assert_eq!(Header::decode(&h.encode()).unwrap(), h);
    }

    #[test]
    fn crc32c_test_vector() {
        assert_eq!(crc32c::crc32c(b"123456789"), 0xE3069283);
    }

    #[test]
    fn record_roundtrip() {
        let r = RecordInfo {
            offset: u64::MAX - 1,
            length: 7,
            checksum: 9,
        };
        assert_eq!(RecordInfo::decode(&r.encode()), r);
    }
}
