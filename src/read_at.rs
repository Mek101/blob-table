//! Positional reads, used for concurrent access to blobs.

#[cfg(any(unix, windows))]
use std::fs::File;
use std::io::{self, Cursor};
use std::sync::Arc;

/// A source that can be read at an absolute offset without a shared cursor.
///
/// Implementing this on a source in addition to `Read + Seek` enables
/// [`Reader::open_blob_at`](crate::Reader::open_blob_at) and the other `_at` methods,
/// which allow many blob streams to be open at once, from any number of threads.
pub trait ReadAt {
    /// Reads into `buf` starting at absolute `offset`, returning the number of bytes read
    /// (`0` at end of file). Must be safe to call concurrently through `&self`.
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize>;
}

/// Uses `pread` on Unix and `ReadFile` with an explicit offset on Windows.
/// Only available on those platforms; elsewhere (e.g. `wasm32-wasip1`) use
/// [`Reader`](crate::Reader)'s cursor-based methods or an in-memory source.
///
/// On Windows each read also moves the handle's cursor, which is shared by every
/// clone of the handle (`File::try_clone`). This library's cursor-based methods
/// always seek before reading, but other code reading sequentially through a
/// clone must seek to its own position first.
#[cfg(any(unix, windows))]
impl ReadAt for File {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        #[cfg(unix)]
        {
            std::os::unix::fs::FileExt::read_at(self, buf, offset)
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::FileExt::seek_read(self, buf, offset)
        }
    }
}

fn slice_read_at(data: &[u8], buf: &mut [u8], offset: u64) -> io::Result<usize> {
    let Ok(start) = usize::try_from(offset) else {
        return Ok(0);
    };
    let Some(src) = data.get(start..) else {
        return Ok(0);
    };
    let n = src.len().min(buf.len());
    buf[..n].copy_from_slice(&src[..n]);
    Ok(n)
}

impl ReadAt for [u8] {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        slice_read_at(self, buf, offset)
    }
}

impl ReadAt for Vec<u8> {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        slice_read_at(self, buf, offset)
    }
}

/// Reads the underlying buffer at `offset`, ignoring (and not moving) the cursor.
impl<T: AsRef<[u8]>> ReadAt for Cursor<T> {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        slice_read_at(self.get_ref().as_ref(), buf, offset)
    }
}

impl<T: ReadAt + ?Sized> ReadAt for &T {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        (**self).read_at(buf, offset)
    }
}

impl<T: ReadAt + ?Sized> ReadAt for &mut T {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        (**self).read_at(buf, offset)
    }
}

impl<T: ReadAt + ?Sized> ReadAt for Box<T> {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        (**self).read_at(buf, offset)
    }
}

impl<T: ReadAt + ?Sized> ReadAt for Arc<T> {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        (**self).read_at(buf, offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slice_bounds() {
        let data = b"abcdef".to_vec();
        let mut buf = [0u8; 4];
        assert_eq!(data.read_at(&mut buf, 4).unwrap(), 2);
        assert_eq!(&buf[..2], b"ef");
        assert_eq!(data.read_at(&mut buf, 6).unwrap(), 0);
        assert_eq!(data.read_at(&mut buf, u64::MAX).unwrap(), 0);
        let cur = Cursor::new(&data[..]);
        assert_eq!(cur.read_at(&mut buf, 1).unwrap(), 4);
        assert_eq!(&buf, b"bcde");
        assert_eq!(cur.position(), 0);
    }
}
