/// A compact byte queue for streaming encryption/decryption. Consumed bytes are
/// reclaimed in amortized O(1) without shifting the entire buffer on every block.
#[derive(Default)]
pub(crate) struct ByteBuffer {
    data: Vec<u8>,
    start: usize,
}

impl ByteBuffer {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn len(&self) -> usize {
        self.data.len() - self.start
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.start == self.data.len()
    }

    fn maybe_compact(&mut self) {
        if self.start == self.data.len() {
            self.data.clear();
            self.start = 0;
        } else if self.start >= 64 * 1024 && self.start * 2 >= self.data.len() {
            self.data.drain(..self.start);
            self.start = 0;
        }
    }

    pub(crate) fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.maybe_compact();
        self.data.extend_from_slice(bytes);
    }

    pub(crate) fn drain_front(&mut self, n: usize) -> Vec<u8> {
        let out = self.data[self.start..self.start + n].to_vec();
        self.start += n;
        self.maybe_compact();
        out
    }

    pub(crate) fn take(&mut self) -> Vec<u8> {
        if self.start == 0 {
            std::mem::take(&mut self.data)
        } else {
            let out = self.data[self.start..].to_vec();
            self.data.clear();
            self.start = 0;
            out
        }
    }
}
