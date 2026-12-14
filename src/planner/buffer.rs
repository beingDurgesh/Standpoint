use std::io::{self, Write};

/// Buffer for bytes produced by serializers which do not know the egress cap.
#[derive(Debug)]
pub struct CappedBuffer<const MAX: usize>(Vec<u8>);

impl<const MAX: usize> Default for CappedBuffer<MAX> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<const MAX: usize> CappedBuffer<MAX> {
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl<const MAX: usize> Write for CappedBuffer<MAX> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let len = self.0.len();
        if data.len() > MAX - len {
            return Err(io::Error::other("buffer_limit"));
        }
        let capacity = self.0.capacity();
        if capacity < len + data.len() {
            let next = (capacity * 2).max(len + data.len()).min(MAX);
            self.0.reserve_exact(next - len);
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
