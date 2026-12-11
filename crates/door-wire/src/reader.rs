/// A cursor over untrusted bytes. Every read returns `None` instead of running past the end.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Reader { buf }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub(crate) fn rest(&self) -> &'a [u8] {
        self.buf
    }

    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.buf.split_at_checked(n)?;
        self.buf = tail;
        Some(head)
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        let (&b, tail) = self.buf.split_first()?;
        self.buf = tail;
        Some(b)
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        let (head, tail) = self.buf.split_first_chunk::<2>()?;
        self.buf = tail;
        Some(u16::from_be_bytes(*head))
    }

    pub(crate) fn u24(&mut self) -> Option<u32> {
        let (&[a, b, c], tail) = self.buf.split_first_chunk::<3>()?;
        self.buf = tail;
        Some(u32::from_be_bytes([0, a, b, c]))
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        let (head, tail) = self.buf.split_first_chunk::<4>()?;
        self.buf = tail;
        Some(u32::from_be_bytes(*head))
    }

    /// A vector with a one-byte length prefix, as a reader over its contents.
    pub(crate) fn vec8(&mut self) -> Option<Reader<'a>> {
        let len = self.u8()?;
        self.take(usize::from(len)).map(Reader::new)
    }

    /// A vector with a two-byte length prefix, as a reader over its contents.
    pub(crate) fn vec16(&mut self) -> Option<Reader<'a>> {
        let len = self.u16()?;
        self.take(usize::from(len)).map(Reader::new)
    }

    /// The rest as big-endian u16 values; `None` when an odd byte is left over.
    pub(crate) fn u16s(mut self) -> Option<Vec<u16>> {
        let mut out = Vec::with_capacity(self.buf.len() / 2);
        while !self.is_empty() {
            out.push(self.u16()?);
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_stop_at_the_end() {
        let mut r = Reader::new(&[1, 2, 3]);
        assert_eq!(r.u16(), Some(0x0102));
        assert_eq!(r.u16(), None);
        assert_eq!(r.u8(), Some(3));
        assert_eq!(r.u8(), None);
        assert_eq!(Reader::new(&[5, 1]).vec8().map(|r| r.rest().len()), None);
        assert_eq!(Reader::new(&[1, 2, 3]).u16s(), None);
    }
}
