//! Minimal, allocation-free RFC 6455 WebSocket frame parser, encoder, and
//! AVX2-accelerated in-place unmasker.
#![allow(unsafe_code)]

use std::sync::atomic::{AtomicU8, Ordering};

use wisp_wisp::packet_type;

pub const OP_CONT: u8 = 0x0;
pub const OP_TEXT: u8 = 0x1;
pub const OP_BIN: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xA;

#[derive(Clone, Copy, Debug)]
pub struct FrameHdr {
    pub fin: bool,
    pub opcode: u8,
    pub mask: [u8; 4],
    pub hdr_len: usize,
    pub payload_len: usize,
}

#[derive(Clone, Copy, Debug)]
pub enum FrameErr {
    TooLarge,
    Protocol,
}

/// Parse an RFC 6455 client-to-server frame header (client frames MUST be
/// masked per RFC 6455 §5.1). Returns `Ok(None)` when more bytes are needed.
#[inline(always)]
pub fn parse_frame_hdr(buf: &[u8], max_payload: usize) -> Result<Option<FrameHdr>, FrameErr> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let b0 = buf[0];
    let b1 = buf[1];
    if b0 & 0x70 != 0 {
        return Err(FrameErr::Protocol);
    }
    let fin = (b0 & 0x80) != 0;
    let opcode = b0 & 0x0F;
    let masked = (b1 & 0x80) != 0;
    if !masked {
        return Err(FrameErr::Protocol);
    }
    if opcode >= 0x8 {
        if !fin || !matches!(opcode, OP_CLOSE | OP_PING | OP_PONG) {
            return Err(FrameErr::Protocol);
        }
    } else if !matches!(opcode, OP_CONT | OP_TEXT | OP_BIN) {
        return Err(FrameErr::Protocol);
    }

    let len_code = (b1 & 0x7F) as usize;
    let (payload_len, mask_off) = if len_code < 126 {
        (len_code, 2usize)
    } else if len_code == 126 {
        if buf.len() < 4 {
            return Ok(None);
        }
        (u16::from_be_bytes([buf[2], buf[3]]) as usize, 4usize)
    } else {
        if buf.len() < 10 {
            return Ok(None);
        }
        let l = u64::from_be_bytes([
            buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
        ]);
        if l & (1u64 << 63) != 0 {
            return Err(FrameErr::Protocol);
        }
        if l > max_payload as u64 {
            return Err(FrameErr::TooLarge);
        }
        (l as usize, 10usize)
    };

    if opcode >= 0x8 && payload_len > 125 {
        return Err(FrameErr::Protocol);
    }
    if payload_len > max_payload {
        return Err(FrameErr::TooLarge);
    }
    let hdr_len = mask_off + 4;
    if buf.len() < hdr_len {
        return Ok(None);
    }
    let mask = [
        buf[mask_off],
        buf[mask_off + 1],
        buf[mask_off + 2],
        buf[mask_off + 3],
    ];
    Ok(Some(FrameHdr {
        fin,
        opcode,
        mask,
        hdr_len,
        payload_len,
    }))
}

/// Write an unmasked server-to-client FIN frame header into `dst`.
#[inline(always)]
pub fn write_ws_hdr(dst: &mut [u8; 10], opcode: u8, payload_len: usize) -> usize {
    dst[0] = 0x80 | opcode;
    if payload_len <= 125 {
        dst[1] = payload_len as u8;
        2
    } else if payload_len <= 0xFFFF {
        dst[1] = 126;
        let b = (payload_len as u16).to_be_bytes();
        dst[2] = b[0];
        dst[3] = b[1];
        4
    } else {
        dst[1] = 127;
        dst[2..10].copy_from_slice(&(payload_len as u64).to_be_bytes());
        10
    }
}

#[inline(always)]
pub fn push_ws_frame(out: &mut Vec<u8>, opcode: u8, payload: &[u8]) {
    let mut hdr = [0u8; 10];
    let hlen = write_ws_hdr(&mut hdr, opcode, payload.len());
    out.extend_from_slice(&hdr[..hlen]);
    out.extend_from_slice(payload);
}

#[inline(always)]
pub fn push_wisp_continue(out: &mut Vec<u8>, stream_id: u32, buffer_remaining: u32) {
    let s = stream_id.to_le_bytes();
    let b = buffer_remaining.to_le_bytes();
    out.extend_from_slice(&[
        0x80 | OP_BIN,
        9,
        packet_type::CONTINUE,
        s[0],
        s[1],
        s[2],
        s[3],
        b[0],
        b[1],
        b[2],
        b[3],
    ]);
}

#[inline(always)]
pub fn push_wisp_close(out: &mut Vec<u8>, stream_id: u32, reason: u8) {
    let s = stream_id.to_le_bytes();
    out.extend_from_slice(&[
        0x80 | OP_BIN,
        6,
        packet_type::CLOSE,
        s[0],
        s[1],
        s[2],
        s[3],
        reason,
    ]);
}

#[inline(always)]
pub fn push_wisp_fin(out: &mut Vec<u8>, stream_id: u32) {
    let s = stream_id.to_le_bytes();
    out.extend_from_slice(&[0x80 | OP_BIN, 5, packet_type::FIN, s[0], s[1], s[2], s[3]]);
}

/// Push WS binary header + 5-byte Wisp DATA header for a payload of `data_len`
/// bytes that will immediately follow (e.g. via `splice(2)`).
#[inline(always)]
pub fn push_wisp_data_header(out: &mut Vec<u8>, stream_id: u32, data_len: usize) {
    let mut hdr = [0u8; 15];
    let ws_dst: &mut [u8; 10] = (&mut hdr[..10]).try_into().unwrap();
    let ws_len = write_ws_hdr(ws_dst, OP_BIN, data_len + 5);
    let s = stream_id.to_le_bytes();
    hdr[ws_len] = packet_type::DATA;
    hdr[ws_len + 1] = s[0];
    hdr[ws_len + 2] = s[1];
    hdr[ws_len + 3] = s[2];
    hdr[ws_len + 4] = s[3];
    out.extend_from_slice(&hdr[..ws_len + 5]);
}

#[inline(always)]
fn unmask_scalar(buf: &mut [u8], mask: [u8; 4]) {
    let m32 = u32::from_ne_bytes(mask) as u64;
    let m64 = m32 | (m32 << 32);
    let mut ptr = buf.as_mut_ptr();
    let mut len = buf.len();
    while len >= 32 {
        unsafe {
            let p0 = ptr.cast::<u64>();
            let v0 = p0.read_unaligned() ^ m64;
            let v1 = p0.add(1).read_unaligned() ^ m64;
            let v2 = p0.add(2).read_unaligned() ^ m64;
            let v3 = p0.add(3).read_unaligned() ^ m64;
            p0.write_unaligned(v0);
            p0.add(1).write_unaligned(v1);
            p0.add(2).write_unaligned(v2);
            p0.add(3).write_unaligned(v3);
            ptr = ptr.add(32);
        }
        len -= 32;
    }
    while len >= 8 {
        unsafe {
            let p = ptr.cast::<u64>();
            p.write_unaligned(p.read_unaligned() ^ m64);
            ptr = ptr.add(8);
        }
        len -= 8;
    }
    let tail_start = buf.len() - len;
    for (i, b) in buf[tail_start..].iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn unmask_avx2(buf: &mut [u8], mask: [u8; 4]) {
    use std::arch::x86_64::{
        __m256i, _mm256_load_si256, _mm256_set1_epi32, _mm256_store_si256, _mm256_xor_si256,
    };
    let mut ptr = buf.as_mut_ptr();
    let mut len = buf.len();
    let mut off = 0usize;

    // Align to 32 bytes so every AVX2 load/store stays within a single 64-byte
    // cache line (eliminates cache-line split stalls on odd WS frame offsets).
    let misalign = (ptr as usize) & 31;
    if misalign != 0 {
        let head = (32 - misalign).min(len);
        for i in 0..head {
            *ptr.add(i) ^= mask[i & 3];
        }
        ptr = ptr.add(head);
        len -= head;
        off = head;
    }

    let r = off & 3;
    let rot_mask = [
        mask[r],
        mask[(r + 1) & 3],
        mask[(r + 2) & 3],
        mask[(r + 3) & 3],
    ];
    let vm = _mm256_set1_epi32(i32::from_ne_bytes(rot_mask));

    while len >= 128 {
        let p0 = ptr.cast::<__m256i>();
        let v0 = _mm256_xor_si256(_mm256_load_si256(p0), vm);
        let v1 = _mm256_xor_si256(_mm256_load_si256(p0.add(1)), vm);
        let v2 = _mm256_xor_si256(_mm256_load_si256(p0.add(2)), vm);
        let v3 = _mm256_xor_si256(_mm256_load_si256(p0.add(3)), vm);
        _mm256_store_si256(p0, v0);
        _mm256_store_si256(p0.add(1), v1);
        _mm256_store_si256(p0.add(2), v2);
        _mm256_store_si256(p0.add(3), v3);
        ptr = ptr.add(128);
        len -= 128;
    }
    while len >= 32 {
        let p = ptr.cast::<__m256i>();
        _mm256_store_si256(p, _mm256_xor_si256(_mm256_load_si256(p), vm));
        ptr = ptr.add(32);
        len -= 32;
    }
    if len > 0 {
        let tail_start = buf.len() - len;
        unmask_scalar(&mut buf[tail_start..], rot_mask);
    }
}

#[cfg(target_arch = "x86_64")]
static AVX2_CACHED: AtomicU8 = AtomicU8::new(0);

/// Fast in-place WebSocket payload unmasking (zero-branch cached AVX2 on x86_64).
#[inline(always)]
pub fn unmask_in_place(buf: &mut [u8], mask: [u8; 4]) {
    if mask == [0, 0, 0, 0] || buf.is_empty() {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if buf.len() >= 128 {
            let mut flag = AVX2_CACHED.load(Ordering::Relaxed);
            if flag == 0 {
                flag = if std::is_x86_feature_detected!("avx2") {
                    2
                } else {
                    1
                };
                AVX2_CACHED.store(flag, Ordering::Relaxed);
            }
            if flag == 2 {
                unsafe {
                    unmask_avx2(buf, mask);
                }
                return;
            }
        }
    }
    unmask_scalar(buf, mask);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_frame_hdr_lengths_and_errors() {
        let mask = [0x11, 0x22, 0x33, 0x44];

        // Short (< 126)
        let short = [0x82, 0x80 | 5, mask[0], mask[1], mask[2], mask[3]];
        let hdr = parse_frame_hdr(&short, 1024).unwrap().unwrap();
        assert!(hdr.fin);
        assert_eq!(hdr.opcode, OP_BIN);
        assert_eq!(hdr.mask, mask);
        assert_eq!(hdr.hdr_len, 6);
        assert_eq!(hdr.payload_len, 5);
        for cut in 0..short.len() {
            assert!(parse_frame_hdr(&short[..cut], 1024).unwrap().is_none());
        }

        // 16-bit extended (126..=65535)
        let ext16 = [
            0x82,
            0x80 | 126,
            0x40,
            0x05,
            mask[0],
            mask[1],
            mask[2],
            mask[3],
        ];
        let hdr = parse_frame_hdr(&ext16, 65_535).unwrap().unwrap();
        assert_eq!(hdr.hdr_len, 8);
        assert_eq!(hdr.payload_len, 0x4005);

        // 64-bit extended (> 65535)
        let ext64 = [
            0x82,
            0x80 | 127,
            0,
            0,
            0,
            0,
            0,
            1,
            0,
            0,
            mask[0],
            mask[1],
            mask[2],
            mask[3],
        ];
        let hdr = parse_frame_hdr(&ext64, 1 << 20).unwrap().unwrap();
        assert_eq!(hdr.hdr_len, 14);
        assert_eq!(hdr.payload_len, 65_536);

        // Unmasked client frame rejected
        assert!(matches!(
            parse_frame_hdr(&[0x82, 0x05], 1024),
            Err(FrameErr::Protocol)
        ));
        // RSV bits rejected
        assert!(matches!(
            parse_frame_hdr(&[0xC2, 0x80, 0, 0, 0, 0], 1024),
            Err(FrameErr::Protocol)
        ));
        // Control frame > 125 rejected
        assert!(matches!(
            parse_frame_hdr(&[0x89, 0x80 | 126, 0, 126, 0, 0, 0, 0], 1024),
            Err(FrameErr::Protocol)
        ));
        // Fragmented control frame rejected
        assert!(matches!(
            parse_frame_hdr(&[0x09, 0x80, 0, 0, 0, 0], 1024),
            Err(FrameErr::Protocol)
        ));
        // Too large rejected
        assert!(matches!(
            parse_frame_hdr(&ext16, 1024),
            Err(FrameErr::TooLarge)
        ));
    }

    #[test]
    fn push_wisp_data_header_all_length_tiers() {
        for (data_len, expected_ws_hdr) in [
            (0usize, 2usize),
            (1, 2),
            (120, 2),
            (121, 4),
            (16_384, 4),
            (65_530, 4),
            (65_531, 10),
            (262_144, 10),
        ] {
            let mut out = Vec::new();
            let sid = 0x0403_0201u32;
            push_wisp_data_header(&mut out, sid, data_len);
            assert_eq!(out.len(), expected_ws_hdr + 5, "data_len={data_len}");
            assert_eq!(out[0], 0x80 | OP_BIN);
            let wisp_len = data_len + 5;
            match expected_ws_hdr {
                2 => assert_eq!(out[1], wisp_len as u8),
                4 => {
                    assert_eq!(out[1], 126);
                    assert_eq!(u16::from_be_bytes([out[2], out[3]]) as usize, wisp_len);
                }
                10 => {
                    assert_eq!(out[1], 127);
                    assert_eq!(
                        u64::from_be_bytes(out[2..10].try_into().unwrap()) as usize,
                        wisp_len
                    );
                }
                _ => unreachable!(),
            }
            assert_eq!(out[expected_ws_hdr], packet_type::DATA);
            assert_eq!(
                u32::from_le_bytes(
                    out[expected_ws_hdr + 1..expected_ws_hdr + 5]
                        .try_into()
                        .unwrap()
                ),
                sid
            );
        }
    }

    #[test]
    fn unmask_in_place_all_alignments_and_deferred_rotation() {
        let mask = [0xA5, 0x3C, 0x7E, 0x91];
        // Test every leading misalignment 0..32 and every length boundary.
        let mut backing = vec![0u8; 16_500];
        for align in [0usize, 1, 2, 3, 5, 7, 13, 15, 16, 29, 31] {
            for len in [
                0usize, 1, 3, 4, 5, 7, 8, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257,
                16_384, 16_389,
            ] {
                let slice = &mut backing[align..align + len];
                for (i, b) in slice.iter_mut().enumerate() {
                    let plain = ((i.wrapping_mul(37)) ^ 0x5A) as u8;
                    *b = plain ^ mask[i & 3];
                }
                unmask_in_place(slice, mask);
                for (i, &b) in slice.iter().enumerate() {
                    let expected = ((i.wrapping_mul(37)) ^ 0x5A) as u8;
                    assert_eq!(b, expected, "align={align} len={len} i={i}");
                }
            }
        }

        // Verify deferred payload unmasking after 5-byte Wisp DATA header
        // matches full-frame unmasking identically.
        let plain: Vec<u8> = (0usize..16_389)
            .map(|i| (i.wrapping_mul(17)) as u8)
            .collect();
        let mut masked_full: Vec<u8> = plain
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ mask[i & 3])
            .collect();
        let mut masked_deferred = masked_full.clone();

        unmask_in_place(&mut masked_full, mask);
        let rot = [mask[1], mask[2], mask[3], mask[0]];
        unmask_in_place(&mut masked_deferred[5..], rot);
        assert_eq!(&masked_deferred[5..], &masked_full[5..]);
    }
}
