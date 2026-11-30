#[cfg(target_arch = "x86")]
use core::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;

#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::*;

use crate::encode::{PREFIX_PAIRS_LOWER, PREFIX_PAIRS_UPPER, TABLE_LOWER, TABLE_UPPER};
use crate::CheckCase;

#[inline]
pub(crate) fn eq_nibble(nibble: u8, hex_byte: u8, case: CheckCase) -> bool {
    debug_assert!(nibble < 16);
    match case {
        CheckCase::Lower => hex_byte == TABLE_LOWER[usize::from(nibble)],
        CheckCase::Upper => hex_byte == TABLE_UPPER[usize::from(nibble)],
        CheckCase::None => {
            let lower = TABLE_LOWER[usize::from(nibble)];
            // Lowercase 'a'..='f' have bit 6 set (0x61..=0x66) while '0'..='9' have
            // bit 6 clear (0x30..=0x39), so `(lower >> 1) & 0x20` is 0x20 iff `lower`
            // is a letter and 0x00 for digits. Masking out bit 5 on letters accepts
            // exact uppercase counterparts with zero false positives across all 256 bytes.
            let diff = hex_byte ^ lower;
            (diff & !((lower >> 1) & 0x20)) == 0
        }
    }
}

#[inline]
pub(crate) fn eq_pairs_scalar(src: &[u8], hex: &[u8], case: CheckCase) -> bool {
    debug_assert_eq!(src.len().checked_mul(2), Some(hex.len()));
    let (chunks, _) = hex.as_chunks::<2>();
    let table = match case {
        CheckCase::Lower => &PREFIX_PAIRS_LOWER.0,
        CheckCase::Upper => &PREFIX_PAIRS_UPPER.0,
        CheckCase::None => {
            let mut acc = 0u16;
            for (&byte, &pair) in src.iter().zip(chunks) {
                let expected = u16::from_ne_bytes(PREFIX_PAIRS_LOWER.0[usize::from(byte)]);
                let diff = u16::from_ne_bytes(pair) ^ expected;
                acc |= diff & !((expected >> 1) & 0x2020);
            }
            return acc == 0;
        }
    };
    let mut acc = 0u16;
    for (&byte, &pair) in src.iter().zip(chunks) {
        let expected = u16::from_ne_bytes(table[usize::from(byte)]);
        acc |= u16::from_ne_bytes(pair) ^ expected;
    }
    acc == 0
}

#[inline(never)]
pub(crate) fn eq_leading_bytes(
    src: &[u8],
    omit_low_nibble: bool,
    hex: &[u8],
    case: CheckCase,
) -> bool {
    let (pairs, head_hex) = if omit_low_nibble {
        let (Some((&last, pairs)), Some((&last_hex, head_hex))) =
            (src.split_last(), hex.split_last())
        else {
            return false;
        };
        if !eq_nibble(last >> 4, last_hex, case) {
            return false;
        }
        (pairs, head_hex)
    } else {
        (src, hex)
    };
    eq_hex_bytes(pairs, head_hex, case)
}

#[inline]
pub(crate) fn eq_hex_bytes(src: &[u8], hex: &[u8], case: CheckCase) -> bool {
    debug_assert_eq!(src.len().checked_mul(2), Some(hex.len()));
    if src.is_empty() {
        return true;
    }
    #[cfg(target_arch = "aarch64")]
    {
        if src.len() < 8 {
            return eq_pairs_scalar(src, hex, case);
        }
        if crate::vectorization_support() == crate::Vectorization::Neon {
            // SAFETY: Dispatch verified NEON, `src.len() >= 8`, and `hex.len() == src.len() * 2`.
            return unsafe { eq_neon(src, hex, case) };
        }
        eq_pairs_scalar(src, hex, case)
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if src.len() < 16 {
            return eq_pairs_scalar(src, hex, case);
        }
        eq_x86_simd(src, hex, case)
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        eq_pairs_scalar(src, hex, case)
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
const fn case_table(case: CheckCase) -> &'static [u8; 16] {
    match case {
        CheckCase::Upper => TABLE_UPPER,
        CheckCase::Lower | CheckCase::None => TABLE_LOWER,
    }
}

// --- AArch64 NEON register-only hex comparison ---

#[cfg(target_arch = "aarch64")]
#[inline]
#[target_feature(enable = "neon")]
unsafe fn eq_neon_16_err(
    src: &[u8; 16],
    hex: &[u8; 32],
    table: uint8x16_t,
    ignore_case: bool,
) -> uint8x16_t {
    // SAFETY: `src` is 16 bytes, `hex` is 32 bytes, and NEON is enabled.
    // `vld2q_u8` de-interleaves the 32 hex bytes into high and low nibble
    // lanes directly in registers with zero stack traffic.
    unsafe {
        let bytes = vld1q_u8(src.as_ptr());
        let exp_hi = vqtbl1q_u8(table, vshrq_n_u8::<4>(bytes));
        let exp_lo = vqtbl1q_u8(table, vandq_u8(bytes, vdupq_n_u8(15)));
        let actual = vld2q_u8(hex.as_ptr());
        let mut diff_hi = veorq_u8(exp_hi, actual.0);
        let mut diff_lo = veorq_u8(exp_lo, actual.1);
        if ignore_case {
            let bit5 = vdupq_n_u8(0x20);
            diff_hi = vbicq_u8(diff_hi, vandq_u8(vshrq_n_u8::<1>(exp_hi), bit5));
            diff_lo = vbicq_u8(diff_lo, vandq_u8(vshrq_n_u8::<1>(exp_lo), bit5));
        }
        vorrq_u8(diff_hi, diff_lo)
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
#[target_feature(enable = "neon")]
unsafe fn eq_neon_8_err(
    src: &[u8; 8],
    hex: &[u8; 16],
    table: uint8x16_t,
    ignore_case: bool,
) -> uint8x8_t {
    // SAFETY: `src` is 8 bytes, `hex` is 16 bytes, and NEON is enabled.
    unsafe {
        let bytes = vcombine_u8(vld1_u8(src.as_ptr()), vdup_n_u8(0));
        let exp_hi = vget_low_u8(vqtbl1q_u8(table, vshrq_n_u8::<4>(bytes)));
        let exp_lo = vget_low_u8(vqtbl1q_u8(table, vandq_u8(bytes, vdupq_n_u8(15))));
        let actual = vld2_u8(hex.as_ptr());
        let mut diff_hi = veor_u8(exp_hi, actual.0);
        let mut diff_lo = veor_u8(exp_lo, actual.1);
        if ignore_case {
            let bit5 = vdup_n_u8(0x20);
            diff_hi = vbic_u8(diff_hi, vand_u8(vshr_n_u8::<1>(exp_hi), bit5));
            diff_lo = vbic_u8(diff_lo, vand_u8(vshr_n_u8::<1>(exp_lo), bit5));
        }
        vorr_u8(diff_hi, diff_lo)
    }
}

// SAFETY: Callers must ensure NEON is enabled, `src.len() >= 8`, and `hex.len() == src.len() * 2`.
#[cfg(target_arch = "aarch64")]
#[inline]
#[target_feature(enable = "neon")]
pub(crate) unsafe fn eq_neon(src: &[u8], hex: &[u8], case: CheckCase) -> bool {
    debug_assert!(src.len() >= 8 && hex.len() == src.len() * 2);
    let ignore_case = case == CheckCase::None;
    // SAFETY: `case_table` returns a 16-byte static array and NEON is enabled by contract.
    let table = unsafe { vld1q_u8(case_table(case).as_ptr()) };
    if src.len() < 16 {
        if let (Some(head_src), Some(head_hex)) = (src.first_chunk::<8>(), hex.first_chunk::<16>())
        {
            // SAFETY: Fixed 8:16 chunks and NEON is active.
            let mut err = unsafe { eq_neon_8_err(head_src, head_hex, table, ignore_case) };
            if src.len() > 8 {
                if let (Some(tail_src), Some(tail_hex)) =
                    (src.last_chunk::<8>(), hex.last_chunk::<16>())
                {
                    // SAFETY: Fixed 8:16 trailing chunks and NEON is active.
                    // Overlapping reads are read-only and incur no store-forwarding hazard.
                    let tail = unsafe { eq_neon_8_err(tail_src, tail_hex, table, ignore_case) };
                    err = vorr_u8(err, tail);
                }
            }
            return vget_lane_u64::<0>(vreinterpret_u64_u8(err)) == 0;
        }
    }
    if src.len() <= 32 {
        // Covers 16..=32 bytes (including 20B SHA-1 and 32B SHA-256) in at most two
        // register-only NEON passes and a single horizontal reduction.
        if let (Some(head_src), Some(head_hex)) = (src.first_chunk::<16>(), hex.first_chunk::<32>())
        {
            // SAFETY: Fixed 16:32 chunks and NEON is active.
            let mut err = unsafe { eq_neon_16_err(head_src, head_hex, table, ignore_case) };
            if src.len() > 16 {
                if let (Some(tail_src), Some(tail_hex)) =
                    (src.last_chunk::<16>(), hex.last_chunk::<32>())
                {
                    // SAFETY: Fixed 16:32 trailing chunks and NEON is active.
                    let tail = unsafe { eq_neon_16_err(tail_src, tail_hex, table, ignore_case) };
                    err = vorrq_u8(err, tail);
                }
            }
            return vmaxvq_u8(err) == 0;
        }
    }
    // Keep the streaming loop out of short hash comparisons so `eq_neon` stays small
    // enough to inline into callers using multiple `CheckCase` policies.
    // SAFETY: NEON is enabled by contract, `src.len() > 32`, and `hex.len() == src.len() * 2`.
    unsafe { eq_neon_long(src, hex, table, ignore_case) }
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
#[target_feature(enable = "neon")]
unsafe fn eq_neon_long(src: &[u8], hex: &[u8], table: uint8x16_t, ignore_case: bool) -> bool {
    let (blocks, tail) = src.as_chunks::<16>();
    for (block_src, block_hex) in blocks.iter().zip(hex.as_chunks::<32>().0) {
        // SAFETY: Fixed 16:32 chunks and NEON is active.
        let err = unsafe { eq_neon_16_err(block_src, block_hex, table, ignore_case) };
        if vmaxvq_u8(err) != 0 {
            return false;
        }
    }
    if !tail.is_empty() {
        if let (Some(tail_src), Some(tail_hex)) = (src.last_chunk::<16>(), hex.last_chunk::<32>()) {
            // SAFETY: Fixed 16:32 trailing chunks and NEON is active.
            let err = unsafe { eq_neon_16_err(tail_src, tail_hex, table, ignore_case) };
            if vmaxvq_u8(err) != 0 {
                return false;
            }
        }
    }
    true
}

// --- x86 / x86-64 SSE4.1 & AVX2 register-only hex comparison ---

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(never)]
fn eq_x86_simd(src: &[u8], hex: &[u8], case: CheckCase) -> bool {
    match crate::vectorization_support() {
        crate::Vectorization::AVX2 | crate::Vectorization::AVX512 if src.len() >= 32 => {
            // SAFETY: Dispatch verified AVX2 and OS YMM state; `src.len() >= 32`,
            // `hex.len() == src.len() * 2`.
            unsafe { eq_avx2(src, hex, case) }
        }
        crate::Vectorization::AVX2 | crate::Vectorization::AVX512 | crate::Vectorization::SSE41 => {
            // SAFETY: Dispatch verified SSE2+SSSE3+SSE4.1; `src.len() >= 16`,
            // `hex.len() == src.len() * 2`.
            unsafe { eq_sse41(src, hex, case) }
        }
        crate::Vectorization::None => eq_pairs_scalar(src, hex, case),
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline]
#[target_feature(enable = "sse4.1")]
unsafe fn eq_sse41_16_err(
    src: &[u8; 16],
    hex: &[u8; 32],
    table: __m128i,
    ignore_case: bool,
) -> __m128i {
    // SAFETY: `src` is 16 bytes, `hex` is 32 bytes, and SSE2+SSSE3+SSE4.1 are enabled.
    unsafe {
        let bytes = _mm_loadu_si128(src.as_ptr().cast());
        let mask = _mm_set1_epi8(15);
        let high = _mm_shuffle_epi8(table, _mm_and_si128(_mm_srli_epi16::<4>(bytes), mask));
        let low = _mm_shuffle_epi8(table, _mm_and_si128(bytes, mask));
        let exp0 = _mm_unpacklo_epi8(high, low);
        let exp1 = _mm_unpackhi_epi8(high, low);
        let act0 = _mm_loadu_si128(hex.as_ptr().cast());
        let act1 = _mm_loadu_si128(hex.as_ptr().add(16).cast());
        let mut diff0 = _mm_xor_si128(exp0, act0);
        let mut diff1 = _mm_xor_si128(exp1, act1);
        if ignore_case {
            let bit5 = _mm_set1_epi8(0x20);
            let m0 = _mm_and_si128(_mm_srli_epi16::<1>(exp0), bit5);
            let m1 = _mm_and_si128(_mm_srli_epi16::<1>(exp1), bit5);
            diff0 = _mm_andnot_si128(m0, diff0);
            diff1 = _mm_andnot_si128(m1, diff1);
        }
        _mm_or_si128(diff0, diff1)
    }
}

// SAFETY: Callers must ensure SSE2+SSSE3+SSE4.1 are enabled, `src.len() >= 16`,
// and `hex.len() == src.len() * 2`.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.1")]
pub(crate) unsafe fn eq_sse41(src: &[u8], hex: &[u8], case: CheckCase) -> bool {
    debug_assert!(src.len() >= 16 && hex.len() == src.len() * 2);
    let ignore_case = case == CheckCase::None;
    // SAFETY: `case_table` returns a 16-byte static array and SSE4.1 is enabled.
    let table = unsafe { _mm_loadu_si128(case_table(case).as_ptr().cast()) };
    let (blocks, tail) = src.as_chunks::<16>();
    for (block_src, block_hex) in blocks.iter().zip(hex.as_chunks::<32>().0) {
        // SAFETY: Fixed 16:32 chunks and SSE4.1 is active.
        let err = unsafe { eq_sse41_16_err(block_src, block_hex, table, ignore_case) };
        if _mm_testz_si128(err, err) == 0 {
            return false;
        }
    }
    if !tail.is_empty() {
        if let (Some(tail_src), Some(tail_hex)) = (src.last_chunk::<16>(), hex.last_chunk::<32>()) {
            // SAFETY: Fixed 16:32 trailing chunks and SSE4.1 is active.
            let err = unsafe { eq_sse41_16_err(tail_src, tail_hex, table, ignore_case) };
            if _mm_testz_si128(err, err) == 0 {
                return false;
            }
        }
    }
    true
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn eq_avx2_32_err(
    src: &[u8; 32],
    hex: &[u8; 64],
    table: __m256i,
    ignore_case: bool,
) -> __m256i {
    // SAFETY: `src` is 32 bytes, `hex` is 64 bytes, and AVX2 is enabled.
    unsafe {
        let bytes = _mm256_loadu_si256(src.as_ptr().cast());
        let mask = _mm256_set1_epi8(15);
        let high = _mm256_and_si256(_mm256_srli_epi16::<4>(bytes), mask);
        let low = _mm256_and_si256(bytes, mask);
        let a = _mm256_unpacklo_epi8(high, low);
        let b = _mm256_unpackhi_epi8(high, low);
        let exp0 = _mm256_shuffle_epi8(table, _mm256_permute2x128_si256::<0x20>(a, b));
        let exp1 = _mm256_shuffle_epi8(table, _mm256_permute2x128_si256::<0x31>(a, b));
        let act0 = _mm256_loadu_si256(hex.as_ptr().cast());
        let act1 = _mm256_loadu_si256(hex.as_ptr().add(32).cast());
        let mut diff0 = _mm256_xor_si256(exp0, act0);
        let mut diff1 = _mm256_xor_si256(exp1, act1);
        if ignore_case {
            let bit5 = _mm256_set1_epi8(0x20);
            let m0 = _mm256_and_si256(_mm256_srli_epi16::<1>(exp0), bit5);
            let m1 = _mm256_and_si256(_mm256_srli_epi16::<1>(exp1), bit5);
            diff0 = _mm256_andnot_si256(m0, diff0);
            diff1 = _mm256_andnot_si256(m1, diff1);
        }
        _mm256_or_si256(diff0, diff1)
    }
}

// SAFETY: Callers must ensure AVX2 is enabled, `src.len() >= 32`, and `hex.len() == src.len() * 2`.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn eq_avx2(src: &[u8], hex: &[u8], case: CheckCase) -> bool {
    debug_assert!(src.len() >= 32 && hex.len() == src.len() * 2);
    let ignore_case = case == CheckCase::None;
    // SAFETY: `case_table` returns a 16-byte static array and AVX2 is enabled.
    let table =
        unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(case_table(case).as_ptr().cast())) };
    let (blocks, tail) = src.as_chunks::<32>();
    for (block_src, block_hex) in blocks.iter().zip(hex.as_chunks::<64>().0) {
        // SAFETY: Fixed 32:64 chunks and AVX2 is active.
        let err = unsafe { eq_avx2_32_err(block_src, block_hex, table, ignore_case) };
        if _mm256_testz_si256(err, err) == 0 {
            return false;
        }
    }
    if !tail.is_empty() {
        if let (Some(tail_src), Some(tail_hex)) = (src.last_chunk::<32>(), hex.last_chunk::<64>()) {
            // SAFETY: Fixed 32:64 trailing chunks and AVX2 is active.
            let err = unsafe { eq_avx2_32_err(tail_src, tail_hex, table, ignore_case) };
            if _mm256_testz_si256(err, err) == 0 {
                return false;
            }
        }
    }
    true
}
