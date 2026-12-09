use std::collections::VecDeque;
use std::io::IoSlice;

use bytes::{Buf, Bytes};

#[derive(Debug)]
pub(crate) struct BufList<T> {
    bufs: VecDeque<T>,
    // The bytes remaining in `bufs`, kept by every method that changes them,
    // so that `remaining()` is O(1) instead of a walk of the list (vendored
    // patch).
    len: usize,
}

impl<T: Buf> BufList<T> {
    pub(crate) fn new() -> BufList<T> {
        BufList {
            bufs: VecDeque::new(),
            len: 0,
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn push(&mut self, buf: T) {
        debug_assert!(buf.has_remaining());
        self.len = self.len.saturating_add(buf.remaining());
        self.bufs.push_back(buf);
    }

    pub fn cursor(&self) -> Cursor<'_, T> {
        Cursor {
            buf: self,
            pos_total: 0,
            index: 0,
            pos_front: 0,
        }
    }
}

impl BufList<Bytes> {
    pub fn take_first_chunk(&mut self) -> Option<Bytes> {
        let chunk = self.bufs.pop_front();
        if let Some(chunk) = &chunk {
            self.len = self.len.saturating_sub(chunk.len());
        }
        chunk
    }

    pub fn take_chunk(&mut self, max_len: usize) -> Option<Bytes> {
        let chunk = self
            .bufs
            .front_mut()
            .map(|chunk| chunk.split_to(usize::min(max_len, chunk.remaining())));
        if let Some(chunk) = &chunk {
            self.len = self.len.saturating_sub(chunk.len());
        }

        if let Some(front) = self.bufs.front() {
            if front.remaining() == 0 {
                let _ = self.bufs.pop_front();
            }
        }
        chunk
    }

    pub fn push_bytes<T>(&mut self, buf: &mut T)
    where
        T: Buf,
    {
        debug_assert!(buf.has_remaining());
        let bytes = buf.copy_to_bytes(buf.remaining());
        self.len = self.len.saturating_add(bytes.len());
        self.bufs.push_back(bytes)
    }
}

#[cfg(test)]
impl<T: Buf> From<T> for BufList<T> {
    fn from(b: T) -> Self {
        let mut buf = Self::new();
        buf.push(b);
        buf
    }
}

impl<T: Buf> Buf for BufList<T> {
    #[inline]
    fn remaining(&self) -> usize {
        self.len
    }

    #[inline]
    fn chunk(&self) -> &[u8] {
        self.bufs.front().map(Buf::chunk).unwrap_or_default()
    }

    #[inline]
    fn advance(&mut self, mut cnt: usize) {
        while cnt > 0 {
            {
                let front = &mut self.bufs[0];
                let rem = front.remaining();
                if rem > cnt {
                    front.advance(cnt);
                    self.len = self.len.saturating_sub(cnt);
                    return;
                } else {
                    front.advance(rem);
                    self.len = self.len.saturating_sub(rem);
                    cnt -= rem;
                }
            }
            self.bufs.pop_front();
        }
    }

    #[inline]
    fn chunks_vectored<'t>(&'t self, dst: &mut [IoSlice<'t>]) -> usize {
        if dst.is_empty() {
            return 0;
        }
        let mut vecs = 0;
        for buf in &self.bufs {
            vecs += buf.chunks_vectored(&mut dst[vecs..]);
            if vecs == dst.len() {
                break;
            }
        }
        vecs
    }
}

pub struct Cursor<'a, B> {
    buf: &'a BufList<B>,
    pos_total: usize, // position amongst all bytes
    pos_front: usize, // position in the current front buffer
    index: usize,     // current front buffer index
}

impl<'a, B: Buf> Cursor<'a, B> {
    pub fn position(&self) -> usize {
        self.pos_total
    }
}

impl<'a, B: Buf> Buf for Cursor<'a, B> {
    #[inline]
    fn remaining(&self) -> usize {
        self.buf.remaining() - self.pos_total
    }

    #[inline]
    fn chunk(&self) -> &[u8] {
        &self.buf.bufs[self.index].chunk()[self.pos_front..]
    }

    #[inline]
    fn advance(&mut self, mut cnt: usize) {
        assert!(cnt <= self.buf.remaining() - self.pos_total);
        while cnt > 0 {
            {
                let front = &self.buf.bufs[self.index];
                let rem = front.remaining() - self.pos_front;
                if rem > cnt {
                    self.pos_total += cnt;
                    self.pos_front += cnt;
                    return;
                } else {
                    self.pos_total += rem;
                    self.pos_front = 0;
                    cnt -= rem;
                }
            }
            self.index += 1;
        }
    }

    #[inline]
    fn chunks_vectored<'t>(&'t self, dst: &mut [IoSlice<'t>]) -> usize {
        self.buf.chunks_vectored(dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn cursor_advance() {
        let buf = BufList::from(Bytes::from_static(&[1u8, 2, 3, 4]));
        let mut cur = buf.cursor();
        cur.advance(2);
        assert_eq!(cur.remaining(), 2);
        cur.advance(2);
        assert_eq!(cur.remaining(), 0);
    }

    // Vendored patch: the kept count is checked against a walk of the list,
    // here only, never on the receive path.
    use proptest::prelude::*;

    impl<T: Buf> BufList<T> {
        fn walked(&self) -> usize {
            self.bufs.iter().map(|buf| buf.remaining()).sum()
        }
    }

    #[derive(Debug, Clone)]
    enum Op {
        Push(usize),
        PushBytes(usize),
        TakeChunk(usize),
        TakeFirstChunk,
        Advance(usize),
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            (1usize..4096).prop_map(Op::Push),
            (1usize..4096).prop_map(Op::PushBytes),
            (0usize..6000).prop_map(Op::TakeChunk),
            Just(Op::TakeFirstChunk),
            (0usize..9000).prop_map(Op::Advance),
        ]
    }

    proptest! {
        #[test]
        fn the_kept_count_equals_the_bytes_held(ops in proptest::collection::vec(op(), 0..200)) {
            let mut list = BufList::<Bytes>::new();
            for op in ops {
                match op {
                    Op::Push(n) => list.push(Bytes::from(vec![7u8; n])),
                    Op::PushBytes(n) => list.push_bytes(&mut Bytes::from(vec![9u8; n])),
                    Op::TakeChunk(n) => {
                        let before = list.walked();
                        let taken = list.take_chunk(n).map_or(0, |c| c.len());
                        prop_assert_eq!(list.walked(), before - taken);
                    }
                    Op::TakeFirstChunk => {
                        let _ = list.take_first_chunk();
                    }
                    Op::Advance(n) => {
                        let n = n.min(list.walked());
                        list.advance(n);
                    }
                }
                prop_assert_eq!(list.remaining(), list.walked());
                prop_assert_eq!(list.has_remaining(), list.walked() > 0);
                let mut cur = list.cursor();
                prop_assert_eq!(cur.remaining(), list.walked());
                let step = list.walked() / 2;
                cur.advance(step);
                prop_assert_eq!(cur.remaining(), list.walked() - step);
                prop_assert_eq!(cur.position(), step);
            }
        }
    }
}
