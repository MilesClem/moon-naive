//! Safe Rust interface to the x86_64 assembly mona/Rupin record codec.
//!
//! Layout guarantees are verified at compile time and in unit tests to match
//! `core/asm/src/asm/codec_x86_64.S` byte-for-byte.

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
use crate::x86_64;

pub const HEADER: usize = 3;
pub const MAX_PADDING: usize = 63;
pub const MAX_WIRE: usize = 16 * 1024 - 9;
pub const MAX_PAYLOAD: usize = MAX_WIRE - HEADER - MAX_PADDING;
pub const CREDIT_CAP: usize = 128;
pub const RATIO: usize = 128;

/// Shared encoder/decoder budget state. Exact ABI layout for `codec_x86_64.S`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodecState {
    pub credit: u64,
    pub mode_bits: u8,
    pub records: u8,
    pub _pad: [u8; 6],
}

impl Default for CodecState {
    fn default() -> Self {
        Self::new(2)
    }
}

impl CodecState {
    #[inline]
    pub const fn new(mode_bits: u8) -> Self {
        Self {
            credit: 0,
            mode_bits,
            records: 0,
            _pad: [0; 6],
        }
    }

    #[inline]
    pub const fn initial(self) -> u8 {
        if self.mode_bits & 1 != 0 { 8 } else { 16 }
    }

    #[inline]
    pub const fn sparse(self) -> bool {
        self.mode_bits & 4 != 0
    }

    #[inline]
    pub const fn is_raw(self) -> bool {
        self.records == self.initial() && !self.sparse()
    }

    #[inline]
    pub const fn is_initial(self) -> bool {
        self.records < self.initial()
    }
}

/// Streaming zero-copy decoder state. Exact ABI layout for `codec_x86_64.S`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecoderState {
    pub state: CodecState,
    pub payload_left: u64,
    pub padding_left: u64,
    pub used: u64,
    pub header: [u8; HEADER],
    pub failed: u8,
    pub _pad: [u8; 4],
}

impl Default for DecoderState {
    fn default() -> Self {
        Self::new(2)
    }
}

impl DecoderState {
    #[inline]
    pub const fn new(mode_bits: u8) -> Self {
        Self {
            state: CodecState::new(mode_bits),
            payload_left: 0,
            padding_left: 0,
            used: 0,
            header: [0; HEADER],
            failed: 0,
            _pad: [0; 4],
        }
    }

    #[inline]
    pub const fn is_raw(&self) -> bool {
        self.state.is_raw()
    }

    #[inline]
    pub const fn records(&self) -> u8 {
        self.state.records
    }

    #[inline]
    pub const fn finish(&self) -> Result<(), &'static str> {
        if self.failed != 0 || self.used != 0 {
            Err("truncated or invalid moon-naive record")
        } else {
            Ok(())
        }
    }
}

/// Output descriptor populated by `decode_slice`. Exact ABI layout for `codec_x86_64.S`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeStep {
    pub consumed: usize,
    pub payload_off: usize,
    pub payload_len: usize,
}

// Compile-time ABI layout assertions against codec_x86_64.S offsets.
const _: () = {
    assert!(core::mem::size_of::<CodecState>() == 16);
    assert!(core::mem::offset_of!(CodecState, credit) == 0);
    assert!(core::mem::offset_of!(CodecState, mode_bits) == 8);
    assert!(core::mem::offset_of!(CodecState, records) == 9);

    assert!(core::mem::size_of::<DecoderState>() == 48);
    assert!(core::mem::offset_of!(DecoderState, state) == 0);
    assert!(core::mem::offset_of!(DecoderState, payload_left) == 16);
    assert!(core::mem::offset_of!(DecoderState, padding_left) == 24);
    assert!(core::mem::offset_of!(DecoderState, used) == 32);
    assert!(core::mem::offset_of!(DecoderState, header) == 40);
    assert!(core::mem::offset_of!(DecoderState, failed) == 43);

    assert!(core::mem::size_of::<DecodeStep>() == 24);
    assert!(core::mem::offset_of!(DecodeStep, consumed) == 0);
    assert!(core::mem::offset_of!(DecodeStep, payload_off) == 8);
    assert!(core::mem::offset_of!(DecodeStep, payload_len) == 16);
};

/// Computes the maximum permitted padding length for a record under `(mode_bits, records, credit, payload)`.
#[inline]
pub fn padding_limit(mode_bits: u8, records: u8, credit: u64, payload: usize) -> u8 {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        // SAFETY: pure register computation on baseline x86_64; no memory access.
        unsafe { x86_64::moon_codec_padding_limit(mode_bits, records, credit, payload as u64) }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        padding_limit_fallback(mode_bits, records, credit, payload)
    }
}

/// Validates and advances encoder state, returning `Ok(Some([hi, lo, pad]))` in
/// framed mode or `Ok(None)` in raw mode.
#[inline]
pub fn encode_header(
    state: &mut CodecState,
    payload: usize,
    padding: u8,
) -> Result<Option<[u8; HEADER]>, &'static str> {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        let mut hdr = [0u8; HEADER];
        // SAFETY: `state` is a valid mutable `CodecState` and `hdr` has 3 writable bytes.
        let rc = unsafe {
            x86_64::moon_codec_encode_header(
                state as *mut CodecState,
                payload as u64,
                padding,
                hdr.as_mut_ptr(),
            )
        };
        match rc {
            0 => Ok(Some(hdr)),
            1 => Ok(None),
            -1 => Err("padding after finite records"),
            _ => Err("invalid moon-naive record length/budget"),
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        encode_header_fallback(state, payload, padding)
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
type EncodeFrameFn = unsafe extern "C" fn(*mut CodecState, *const u8, u64, u8, *mut u8, u64) -> i64;

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
#[inline]
fn encode_frame_fn() -> EncodeFrameFn {
    use std::sync::OnceLock;
    static FN: OnceLock<EncodeFrameFn> = OnceLock::new();
    *FN.get_or_init(|| {
        if std::arch::is_x86_feature_detected!("avx2") {
            x86_64::moon_codec_encode_frame_avx2
        } else {
            x86_64::moon_codec_encode_frame
        }
    })
}

/// Encodes one complete record (header + payload + zero padding) into a
/// caller-owned buffer in a single assembly pass.
pub fn encode_frame_into(
    state: &mut CodecState,
    payload: &[u8],
    padding: u8,
    out: &mut [u8],
) -> Result<usize, &'static str> {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        // SAFETY: `state` is valid mutable, `payload` has `payload.len()` readable bytes,
        // and `out` has `out.len()` writable bytes. Assembly checks capacity before writing.
        let rc = unsafe {
            encode_frame_fn()(
                state as *mut CodecState,
                payload.as_ptr(),
                payload.len() as u64,
                padding,
                out.as_mut_ptr(),
                out.len() as u64,
            )
        };
        if rc >= 0 {
            Ok(rc as usize)
        } else if rc == -1 {
            Err("padding after finite records")
        } else if rc == -2 {
            Err("invalid moon-naive record length/budget")
        } else {
            Err("output buffer too small")
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        encode_frame_into_fallback(state, payload, padding, out)
    }
}

/// Allocates an exact-sized `Vec<u8>` and writes header + payload + zero
/// padding in a single pass without pre-zeroing the buffer.
pub fn encode_frame_vec(
    state: &mut CodecState,
    payload: &[u8],
    padding: u8,
) -> Result<Vec<u8>, &'static str> {
    let header_len = if state.is_raw() {
        if padding != 0 {
            return Err("padding after finite records");
        }
        0
    } else {
        if payload.is_empty()
            || payload.len() > MAX_PAYLOAD
            || padding > padding_limit(state.mode_bits, state.records, state.credit, payload.len())
        {
            return Err("invalid moon-naive record length/budget");
        }
        HEADER
    };
    let needed = header_len
        .checked_add(payload.len())
        .and_then(|n| n.checked_add(usize::from(padding)))
        .ok_or("invalid moon-naive record length/budget")?;
    let mut out = Vec::with_capacity(needed);
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        // SAFETY: `out.as_mut_ptr()` has `needed` writable uninit bytes; on
        // success (`rc == needed as i64`), the assembly encoder initializes
        // every byte in `[0..needed)` before we call `set_len(needed)`.
        let rc = unsafe {
            encode_frame_fn()(
                state as *mut CodecState,
                payload.as_ptr(),
                payload.len() as u64,
                padding,
                out.as_mut_ptr(),
                needed as u64,
            )
        };
        if rc >= 0 {
            let written = rc as usize;
            debug_assert_eq!(written, needed);
            // SAFETY: assembly encoder initialized all `written` bytes.
            unsafe { out.set_len(written) };
            Ok(out)
        } else if rc == -1 {
            Err("padding after finite records")
        } else {
            Err("invalid moon-naive record length/budget")
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        out.resize(needed, 0);
        encode_frame_into_fallback(state, payload, padding, &mut out)?;
        Ok(out)
    }
}

/// Zero-copy streaming decoder step returning `(consumed_bytes, borrowed_payload)`.
#[inline]
pub fn decode_slice<'a>(
    dec: &mut DecoderState,
    input: &'a [u8],
) -> Result<(usize, &'a [u8]), &'static str> {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        let mut step = DecodeStep::default();
        // SAFETY: `dec` and `step` are valid mutable references; `input` is valid for
        // `input.len()` readable bytes (never dereferenced when `input.is_empty()`).
        let rc = unsafe {
            x86_64::moon_codec_decode_slice(
                dec as *mut DecoderState,
                input.as_ptr(),
                input.len() as u64,
                &mut step as *mut DecodeStep,
            )
        };
        match rc {
            0 => {
                debug_assert!(step.consumed <= input.len());
                debug_assert!(step.payload_off <= step.consumed);
                debug_assert!(step.payload_off + step.payload_len <= step.consumed);
                let end = step.payload_off + step.payload_len;
                Ok((step.consumed, &input[step.payload_off..end]))
            }
            -1 => Err("failed moon-naive decoder"),
            _ => Err("invalid moon-naive record length/budget"),
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    {
        decode_slice_fallback(dec, input)
    }
}

// ---------------------------------------------------------------------------
// Portable Rust reference implementations (also cross-checked in tests).

#[allow(dead_code)]
pub(crate) fn padding_limit_fallback(
    mode_bits: u8,
    records: u8,
    credit: u64,
    payload: usize,
) -> u8 {
    let initial = if mode_bits & 1 != 0 { 8u8 } else { 16u8 };
    let sparse = mode_bits & 4 != 0;
    if records < initial {
        ((63 - usize::from(records) * (64 / usize::from(initial))).min(payload / 8)) as u8
    } else if sparse && payload < 8192 {
        let max = 31usize.min(payload / 32);
        let avail = (credit as usize)
            .saturating_add(payload)
            .min(CREDIT_CAP * RATIO);
        max.min(avail / RATIO) as u8
    } else {
        0
    }
}

#[allow(dead_code)]
pub(crate) fn encode_header_fallback(
    state: &mut CodecState,
    payload: usize,
    padding: u8,
) -> Result<Option<[u8; HEADER]>, &'static str> {
    if state.is_raw() {
        if padding != 0 {
            return Err("padding after finite records");
        }
        return Ok(None);
    }
    let lim = padding_limit_fallback(state.mode_bits, state.records, state.credit, payload);
    if payload == 0 || payload > MAX_PAYLOAD || padding > lim {
        return Err("invalid moon-naive record length/budget");
    }
    state.credit = state
        .credit
        .saturating_add(payload as u64)
        .min((CREDIT_CAP * RATIO) as u64);
    if state.records >= state.initial() {
        state.credit -= u64::from(padding) * (RATIO as u64);
    }
    let [a, b] = (payload as u16).to_be_bytes();
    state.records = (state.records + 1).min(state.initial());
    Ok(Some([a, b, padding]))
}

#[allow(dead_code)]
pub(crate) fn encode_frame_into_fallback(
    state: &mut CodecState,
    payload: &[u8],
    padding: u8,
    out: &mut [u8],
) -> Result<usize, &'static str> {
    let header_len = if state.is_raw() { 0 } else { HEADER };
    let needed = header_len
        .checked_add(payload.len())
        .and_then(|n| n.checked_add(usize::from(padding)))
        .ok_or("output buffer too small")?;
    if state.is_raw() && padding != 0 {
        return Err("padding after finite records");
    }
    if needed > out.len() {
        return Err("output buffer too small");
    }
    if let Some(hdr) = encode_header_fallback(state, payload.len(), padding)? {
        out[..HEADER].copy_from_slice(&hdr);
    }
    out[header_len..header_len + payload.len()].copy_from_slice(payload);
    out[header_len + payload.len()..needed].fill(0);
    Ok(needed)
}

#[allow(dead_code)]
pub(crate) fn decode_slice_fallback<'a>(
    dec: &mut DecoderState,
    input: &'a [u8],
) -> Result<(usize, &'a [u8]), &'static str> {
    if dec.failed != 0 {
        return Err("failed moon-naive decoder");
    }
    let mut at = 0usize;
    while at < input.len() {
        if dec.is_raw() {
            return Ok((input.len(), &input[at..]));
        }
        if (dec.used as usize) < HEADER {
            let used = dec.used as usize;
            let n = (HEADER - used).min(input.len() - at);
            dec.header[used..used + n].copy_from_slice(&input[at..at + n]);
            dec.used += n as u64;
            at += n;
            if (dec.used as usize) < HEADER {
                break;
            }
            let length = usize::from(u16::from_be_bytes([dec.header[0], dec.header[1]]));
            let pad = dec.header[2];
            dec.payload_left = length as u64;
            dec.padding_left = u64::from(pad);
            let lim = padding_limit_fallback(
                dec.state.mode_bits,
                dec.state.records,
                dec.state.credit,
                length,
            );
            if length == 0 || length > MAX_PAYLOAD || pad > lim {
                dec.failed = 1;
                return Err("invalid moon-naive record length/budget");
            }
            dec.state.credit = dec
                .state
                .credit
                .saturating_add(length as u64)
                .min((CREDIT_CAP * RATIO) as u64);
            if dec.state.records >= dec.state.initial() {
                dec.state.credit -= u64::from(pad) * (RATIO as u64);
            }
        }
        if dec.payload_left != 0 {
            let n = (dec.payload_left as usize).min(input.len() - at);
            if n == 0 {
                break;
            }
            dec.payload_left -= n as u64;
            if dec.payload_left == 0 && dec.padding_left == 0 {
                dec.used = 0;
                dec.state.records = (dec.state.records + 1).min(dec.state.initial());
            }
            return Ok((at + n, &input[at..at + n]));
        }
        let n = (dec.padding_left as usize).min(input.len() - at);
        dec.padding_left -= n as u64;
        at += n;
        if dec.padding_left != 0 {
            break;
        }
        dec.used = 0;
        dec.state.records = (dec.state.records + 1).min(dec.state.initial());
    }
    Ok((at, &input[at..at]))
}
