//! Pure-Rust portable fallback and cross-checking reference implementation for
//! SHA-256, fixed-32-byte HMAC-SHA256, constant-time equality, memory
//! zeroization, and canonical 58-byte mona/Rupin header encoding/decoding.

pub const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const K256: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

pub fn sha256_compress_blocks(state: &mut [u32; 8], blocks: &[u8]) {
    debug_assert_eq!(blocks.len() % 64, 0);
    let mut w = [0u32; 64];
    for chunk in blocks.as_chunks::<64>().0 {
        for (i, &word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(word);
        }
        for t in 16..64 {
            let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
            let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
            w[t] = w[t - 16]
                .wrapping_add(s0)
                .wrapping_add(w[t - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for t in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = g ^ (e & (f ^ g));
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[t])
                .wrapping_add(w[t]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & (b | c)) | (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
    zeroize_u32(&mut w);
}

pub fn hmac32_from_midstates(
    inner: &[u32; 8],
    outer: &[u32; 8],
    transcript: &[u8; 32],
) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(transcript);
    block[32] = 0x80;
    // 64B ipad + 32B transcript = 96 bytes = 768 bits = 0x0300.
    block[62] = 0x03;
    let mut inner_state = *inner;
    sha256_compress_blocks(&mut inner_state, &block);

    for (i, word) in inner_state.iter().enumerate() {
        block[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    let mut outer_state = *outer;
    sha256_compress_blocks(&mut outer_state, &block);

    let mut out = [0u8; 32];
    for (i, word) in outer_state.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    zeroize_bytes(&mut block);
    zeroize_u32(&mut inner_state);
    zeroize_u32(&mut outer_state);
    out
}

#[inline(never)]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> u8 {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    // Branchless conversion: 0 -> 1, nonzero -> 0.
    ((diff as u16).wrapping_sub(1) >> 8) as u8 & 1
}

pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a u8 in `buf`.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

pub fn zeroize_u32(buf: &mut [u32]) {
    for w in buf.iter_mut() {
        // SAFETY: `w` is a valid, aligned mutable reference to a u32 in `buf`.
        unsafe { core::ptr::write_volatile(w, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

pub fn format_header(bits: u8, mac: &[u8; 32]) -> [u8; 58] {
    let mut out = [0u8; 58];
    out[..11].copy_from_slice(b"moon-naive ");
    out[11] = HEX_LOWER[usize::from(bits >> 4)];
    out[12] = HEX_LOWER[usize::from(bits & 0x0f)];
    out[13] = b'.';
    let mut i = 0usize;
    let mut o = 14usize;
    while i < 30 {
        let v = (u32::from(mac[i]) << 16) | (u32::from(mac[i + 1]) << 8) | u32::from(mac[i + 2]);
        out[o] = B64_TABLE[((v >> 18) & 0x3f) as usize];
        out[o + 1] = B64_TABLE[((v >> 12) & 0x3f) as usize];
        out[o + 2] = B64_TABLE[((v >> 6) & 0x3f) as usize];
        out[o + 3] = B64_TABLE[(v & 0x3f) as usize];
        i += 3;
        o += 4;
    }
    // Last 2 bytes (30, 31) -> 3 Base64 chars + '='.
    let v = (u32::from(mac[30]) << 16) | (u32::from(mac[31]) << 8);
    out[54] = B64_TABLE[((v >> 18) & 0x3f) as usize];
    out[55] = B64_TABLE[((v >> 12) & 0x3f) as usize];
    out[56] = B64_TABLE[((v >> 6) & 0x3f) as usize];
    out[57] = b'=';
    out
}

fn decode_b64_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_hex_lower(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

pub fn parse_header(header: &[u8]) -> Option<(u8, [u8; 32])> {
    if header.len() != 58 {
        return None;
    }
    if !header[..10].eq_ignore_ascii_case(b"moon-naive")
        || header[10] != b' '
        || header[13] != b'.'
        || header[57] != b'='
    {
        return None;
    }
    let hi = decode_hex_lower(header[11])?;
    let lo = decode_hex_lower(header[12])?;
    let bits = (hi << 4) | lo;

    let mut mac = [0u8; 32];
    let b64 = &header[14..58];
    let mut i = 0usize;
    let mut o = 0usize;
    while i < 40 {
        let s0 = decode_b64_char(b64[i])?;
        let s1 = decode_b64_char(b64[i + 1])?;
        let s2 = decode_b64_char(b64[i + 2])?;
        let s3 = decode_b64_char(b64[i + 3])?;
        mac[o] = (s0 << 2) | (s1 >> 4);
        mac[o + 1] = (s1 << 4) | (s2 >> 2);
        mac[o + 2] = (s2 << 6) | s3;
        i += 4;
        o += 3;
    }
    let s0 = decode_b64_char(b64[40])?;
    let s1 = decode_b64_char(b64[41])?;
    let s2 = decode_b64_char(b64[42])?;
    // Canonical RFC 4648: lowest 2 bits of the 43rd char must be 0.
    if (s2 & 0x03) != 0 {
        return None;
    }
    mac[30] = (s0 << 2) | (s1 >> 4);
    mac[31] = (s1 << 4) | (s2 >> 2);
    Some((bits, mac))
}
