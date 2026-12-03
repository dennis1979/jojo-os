//! Zero-dependency, zero-allocation `no_std` RFC 8439 ChaCha20-Poly1305 AEAD.
//!
//! Used by JoJo's EL1 Personal Data Vault to encrypt and authenticate every
//! immutable snapshot written to the VirtIO-Block disk.

#![allow(clippy::needless_range_loop)]

#[inline(always)]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut initial = [0u32; 16];
    initial[0] = 0x6170_7865;
    initial[1] = 0x3320_646e;
    initial[2] = 0x7962_2d32;
    initial[3] = 0x6b20_6574;

    for i in 0..8 {
        initial[4 + i] = u32::from_le_bytes([
            key[4 * i],
            key[4 * i + 1],
            key[4 * i + 2],
            key[4 * i + 3],
        ]);
    }
    initial[12] = counter;
    for i in 0..3 {
        initial[13 + i] = u32::from_le_bytes([
            nonce[4 * i],
            nonce[4 * i + 1],
            nonce[4 * i + 2],
            nonce[4 * i + 3],
        ]);
    }

    let mut working = initial;
    for _ in 0..10 {
        // Column rounds
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]).to_le_bytes();
        out[4 * i..4 * i + 4].copy_from_slice(&word);
    }
    out
}

fn chacha20_xor(key: &[u8; 32], mut counter: u32, nonce: &[u8; 12], buf: &mut [u8]) {
    let mut offset = 0;
    while offset < buf.len() {
        let block = chacha20_block(key, counter, nonce);
        let take = core::cmp::min(64, buf.len() - offset);
        for i in 0..take {
            buf[offset + i] ^= block[i];
        }
        offset += take;
        counter = counter.wrapping_add(1);
    }
}

// --- Poly1305 (RFC 8439, 5-limb 26-bit radix) ---

struct Poly1305 {
    r: [u32; 5],
    s: [u32; 4],
    h: [u32; 5],
    buf: [u8; 16],
    buf_len: usize,
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let t0 = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
        let t1 = u32::from_le_bytes([key[3], key[4], key[5], key[6]]);
        let t2 = u32::from_le_bytes([key[6], key[7], key[8], key[9]]);
        let t3 = u32::from_le_bytes([key[9], key[10], key[11], key[12]]);
        let t4 = u32::from_le_bytes([key[12], key[13], key[14], key[15]]);

        let r = [
            t0 & 0x03ff_ffff,
            (t1 >> 2) & 0x03ff_ff03,
            (t2 >> 4) & 0x03ff_c0ff,
            (t3 >> 6) & 0x03f0_3fff,
            (t4 >> 8) & 0x000f_ffff,
        ];
        let s = [
            u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
            u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
            u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
            u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
        ];
        Self {
            r,
            s,
            h: [0; 5],
            buf: [0; 16],
            buf_len: 0,
        }
    }

    fn compress_block(&mut self, block: &[u8; 16], is_final_partial: bool) {
        let hibit: u32 = if is_final_partial { 0 } else { 1 << 24 };

        let t0 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
        let t1 = u32::from_le_bytes([block[3], block[4], block[5], block[6]]);
        let t2 = u32::from_le_bytes([block[6], block[7], block[8], block[9]]);
        let t3 = u32::from_le_bytes([block[9], block[10], block[11], block[12]]);
        let t4 = u32::from_le_bytes([block[12], block[13], block[14], block[15]]);

        let mut h0 = self.h[0] + (t0 & 0x03ff_ffff);
        let mut h1 = self.h[1] + ((t1 >> 2) & 0x03ff_ffff);
        let mut h2 = self.h[2] + ((t2 >> 4) & 0x03ff_ffff);
        let mut h3 = self.h[3] + ((t3 >> 6) & 0x03ff_ffff);
        let mut h4 = self.h[4] + ((t4 >> 8) | hibit);

        let r0 = self.r[0] as u64;
        let r1 = self.r[1] as u64;
        let r2 = self.r[2] as u64;
        let r3 = self.r[3] as u64;
        let r4 = self.r[4] as u64;

        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;

        let h0_64 = h0 as u64;
        let h1_64 = h1 as u64;
        let h2_64 = h2 as u64;
        let h3_64 = h3 as u64;
        let h4_64 = h4 as u64;

        let d0 = h0_64 * r0 + h1_64 * s4 + h2_64 * s3 + h3_64 * s2 + h4_64 * s1;
        let mut d1 = h0_64 * r1 + h1_64 * r0 + h2_64 * s4 + h3_64 * s3 + h4_64 * s2;
        let mut d2 = h0_64 * r2 + h1_64 * r1 + h2_64 * r0 + h3_64 * s4 + h4_64 * s3;
        let mut d3 = h0_64 * r3 + h1_64 * r2 + h2_64 * r1 + h3_64 * r0 + h4_64 * s4;
        let mut d4 = h0_64 * r4 + h1_64 * r3 + h2_64 * r2 + h3_64 * r1 + h4_64 * r0;

        let mut c = d0 >> 26;
        h0 = (d0 & 0x03ff_ffff) as u32;
        d1 += c;
        c = d1 >> 26;
        h1 = (d1 & 0x03ff_ffff) as u32;
        d2 += c;
        c = d2 >> 26;
        h2 = (d2 & 0x03ff_ffff) as u32;
        d3 += c;
        c = d3 >> 26;
        h3 = (d3 & 0x03ff_ffff) as u32;
        d4 += c;
        c = d4 >> 26;
        h4 = (d4 & 0x03ff_ffff) as u32;

        h0 += (c * 5) as u32;
        let c2 = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c2;

        self.h = [h0, h1, h2, h3, h4];
    }

    fn update(&mut self, data: &[u8]) {
        let mut idx = 0;
        if self.buf_len > 0 {
            let take = core::cmp::min(16 - self.buf_len, data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            idx += take;
            if self.buf_len == 16 {
                let block = self.buf;
                self.compress_block(&block, false);
                self.buf_len = 0;
            }
        }

        while idx + 16 <= data.len() {
            let mut block = [0u8; 16];
            block.copy_from_slice(&data[idx..idx + 16]);
            self.compress_block(&block, false);
            idx += 16;
        }

        if idx < data.len() {
            let rem = data.len() - idx;
            self.buf[..rem].copy_from_slice(&data[idx..]);
            self.buf_len = rem;
        }
    }

    fn pad16(&mut self, len: usize) {
        let rem = len % 16;
        if rem != 0 {
            let zeros = [0u8; 16];
            self.update(&zeros[..16 - rem]);
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let mut block = [0u8; 16];
            block[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            block[self.buf_len] = 1;
            self.compress_block(&block, true);
        }

        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];
        let mut h3 = self.h[3];
        let mut h4 = self.h[4];

        let mut c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        // Compute g = h + 5 - 2^130
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        // Select h if h < p, else g (constant-time)
        let mut mask = (g4 >> 31).wrapping_sub(1);
        g0 &= mask;
        g1 &= mask;
        g2 &= mask;
        g3 &= mask;
        mask = !mask;
        h0 = (h0 & mask) | g0;
        h1 = (h1 & mask) | g1;
        h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3;

        // Pack 4 x 32-bit words
        let mut f0 = ((h0) | (h1 << 26)) as u64;
        let mut f1 = ((h1 >> 6) | (h2 << 20)) as u64;
        let mut f2 = ((h2 >> 12) | (h3 << 14)) as u64;
        let mut f3 = ((h3 >> 18) | (h4 << 8)) as u64;

        // Add s mod 2^128
        f0 += self.s[0] as u64;
        f1 += (self.s[1] as u64) + (f0 >> 32);
        f2 += (self.s[2] as u64) + (f1 >> 32);
        f3 += (self.s[3] as u64) + (f2 >> 32);

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
        tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
        tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
        tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
        tag
    }
}

fn compute_aead_tag(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; 16] {
    let poly_block = chacha20_block(key, 0, nonce);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&poly_block[..32]);

    let mut poly = Poly1305::new(&poly_key);
    poly.update(aad);
    poly.pad16(aad.len());
    poly.update(ciphertext);
    poly.pad16(ciphertext.len());
    poly.update(&(aad.len() as u64).to_le_bytes());
    poly.update(&(ciphertext.len() as u64).to_le_bytes());
    poly.finalize()
}

/// Encrypt `buf` in-place using RFC 8439 ChaCha20-Poly1305 and return the 16-byte tag.
pub fn seal_in_place(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> [u8; 16] {
    chacha20_xor(key, 1, nonce, buf);
    compute_aead_tag(key, nonce, aad, buf)
}

/// Verify the 16-byte Poly1305 tag in constant time; decrypt `buf` in-place iff authentic.
pub fn open_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    expected_tag: &[u8; 16],
) -> bool {
    let computed = compute_aead_tag(key, nonce, aad, buf);
    let mut diff: u8 = 0;
    for i in 0..16 {
        diff |= computed[i] ^ expected_tag[i];
    }
    if diff != 0 {
        return false;
    }
    chacha20_xor(key, 1, nonce, buf);
    true
}
