//! Builds ClientHellos from field lists for tests.

pub(crate) struct HelloSpec {
    pub record_version: u16,
    pub legacy_version: u16,
    pub session_id_len: u8,
    pub ciphers: Vec<u16>,
    pub compression: Vec<u8>,
    pub extensions: Vec<(u16, Vec<u8>)>,
    /// End the hello after the compression methods, with no extension block at all.
    pub no_extension_block: bool,
}

impl Default for HelloSpec {
    fn default() -> Self {
        HelloSpec {
            record_version: 0x0301,
            legacy_version: 0x0303,
            session_id_len: 32,
            ciphers: vec![0x1301],
            compression: vec![0],
            extensions: Vec::new(),
            no_extension_block: false,
        }
    }
}

fn push16(out: &mut Vec<u8>, v: usize) {
    out.extend_from_slice(&u16::try_from(v).unwrap().to_be_bytes());
}

impl HelloSpec {
    /// The handshake message, header included.
    pub fn message(&self) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&self.legacy_version.to_be_bytes());
        body.extend((0..32u8).map(|i| i.wrapping_mul(7)));
        body.push(self.session_id_len);
        body.extend((0..self.session_id_len).map(|i| i ^ 0x5a));
        push16(&mut body, self.ciphers.len() * 2);
        for c in &self.ciphers {
            body.extend_from_slice(&c.to_be_bytes());
        }
        body.push(u8::try_from(self.compression.len()).unwrap());
        body.extend_from_slice(&self.compression);
        if !self.no_extension_block {
            let mut exts = Vec::new();
            for (ty, data) in &self.extensions {
                exts.extend_from_slice(&ty.to_be_bytes());
                push16(&mut exts, data.len());
                exts.extend_from_slice(data);
            }
            push16(&mut body, exts.len());
            body.extend_from_slice(&exts);
        }
        let len = u32::try_from(body.len()).unwrap().to_be_bytes();
        let mut msg = vec![0x01, len[1], len[2], len[3]];
        msg.extend_from_slice(&body);
        msg
    }

    /// The message cut into handshake records of at most `chunk` bytes each.
    pub fn records(&self, chunk: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for piece in self.message().chunks(chunk) {
            out.push(0x16);
            out.extend_from_slice(&self.record_version.to_be_bytes());
            push16(&mut out, piece.len());
            out.extend_from_slice(piece);
        }
        out
    }
}

pub(crate) mod ext {
    use super::push16;

    pub fn empty(ty: u16) -> (u16, Vec<u8>) {
        (ty, Vec::new())
    }

    pub fn sni(name: &str) -> (u16, Vec<u8>) {
        let mut entry = vec![0];
        push16(&mut entry, name.len());
        entry.extend_from_slice(name.as_bytes());
        let mut data = Vec::new();
        push16(&mut data, entry.len());
        data.extend_from_slice(&entry);
        (0x0000, data)
    }

    pub fn alpn(protocols: &[&[u8]]) -> (u16, Vec<u8>) {
        let mut list = Vec::new();
        for p in protocols {
            list.push(u8::try_from(p.len()).unwrap());
            list.extend_from_slice(p);
        }
        let mut data = Vec::new();
        push16(&mut data, list.len());
        data.extend_from_slice(&list);
        (0x0010, data)
    }

    /// A list of u16 with a two-byte length prefix (groups, signature algorithms).
    pub fn u16_list(ty: u16, values: &[u16]) -> (u16, Vec<u8>) {
        let mut data = Vec::new();
        push16(&mut data, values.len() * 2);
        for v in values {
            data.extend_from_slice(&v.to_be_bytes());
        }
        (ty, data)
    }

    /// A list of u16 with a one-byte length prefix (certificate compression).
    pub fn u8_u16_list(ty: u16, values: &[u16]) -> (u16, Vec<u8>) {
        let mut data = vec![u8::try_from(values.len() * 2).unwrap()];
        for v in values {
            data.extend_from_slice(&v.to_be_bytes());
        }
        (ty, data)
    }

    pub fn versions(values: &[u16]) -> (u16, Vec<u8>) {
        u8_u16_list(0x002b, values)
    }

    /// A list of u8 with a one-byte length prefix (point formats, PSK modes).
    pub fn u8_list(ty: u16, values: &[u8]) -> (u16, Vec<u8>) {
        let mut data = vec![u8::try_from(values.len()).unwrap()];
        data.extend_from_slice(values);
        (ty, data)
    }

    pub fn key_share(shares: &[(u16, usize)]) -> (u16, Vec<u8>) {
        let mut list = Vec::new();
        for (group, len) in shares {
            list.extend_from_slice(&group.to_be_bytes());
            push16(&mut list, *len);
            list.extend(std::iter::repeat_n(0x42, *len));
        }
        let mut data = Vec::new();
        push16(&mut data, list.len());
        data.extend_from_slice(&list);
        (0x0033, data)
    }
}
