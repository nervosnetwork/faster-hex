use core::fmt::{self, Write};
use core::mem::MaybeUninit;
use faster_hex::{CheckCase, Hex};

// Use the standard formatter's integer padding as an independent flag oracle.
struct Digits<'a>(&'a str);

impl fmt::Display for Digits<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad_integral(true, "0x", self.0)
    }
}

impl fmt::LowerHex for Digits<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad_integral(true, "0x", self.0)
    }
}

impl fmt::UpperHex for Digits<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad_integral(true, "0x", self.0)
    }
}

#[test]
fn bytes_keep_their_order_and_leading_zeroes() {
    for len in [
        0, 1, 7, 8, 16, 32, 63, 64, 127, 128, 129, 255, 256, 257, 511, 512, 513, 1024, 4097,
    ] {
        let bytes: Vec<_> = (0..len).map(|i| i as u8).collect();
        let view = Hex::new(&bytes);
        assert_eq!(format!("{view}"), hex::encode(&bytes));
        assert_eq!(format!("{view:x}"), hex::encode(&bytes));
        assert_eq!(format!("{view:X}"), hex::encode_upper(&bytes));
    }
    assert_eq!(format!("{}", Hex::new(&[0, 0, 0xab, 0])), "0000ab00");
}

#[test]
fn flags_match_standard_integer_padding() {
    for bytes in [b"".as_slice(), &[0], &[0, 0xab, 0xcd], &[255; 33]] {
        let view = Hex::new(bytes);
        let lower = hex::encode(bytes);
        let upper = hex::encode_upper(bytes);
        let lower = Digits(&lower);
        let upper = Digits(&upper);
        macro_rules! compare {
            ($expected:expr; $($format:literal),+ $(,)?) => {
                $(assert_eq!(format!($format, view), format!($format, $expected), "format {}", $format);)+
            };
        }
        compare!(lower;
            "{}", "{:#}", "{:+}", "{:+#}", "{:20}", "{:020}", "{:#020}",
            "{:+#020}", "{:<20}", "{:>20}", "{:^21}", "{:*>20}", "{:💠^21}",
            "{:0>20}", "{:0>#20}", "{:*<+#020}", "{:.0}", "{:.1}", "{:-#20.1}",
            "{:x}", "{:#x}", "{:+#020x}", "{:💠^#21x}", "{:.1x}", "{:*<+#020.1x}",
        );
        compare!(upper;
            "{:X}", "{:#X}", "{:+#020X}", "{:💠^#21X}", "{:.1X}", "{:*<+#020.1X}",
        );
        for width in [0, 1, 2, 3, 7, 10, 19, 22, 67, 72] {
            for precision in [0, 1, 2, 7, 100] {
                assert_eq!(
                    format!("{view:💠^+#width$.precision$X}"),
                    format!("{upper:💠^+#width$.precision$X}"),
                );
            }
        }
    }
}

#[test]
fn empty_sign_prefix_and_zero_padding_are_explicit() {
    let empty = Hex::new(&[]);
    assert_eq!(format!("{empty}"), "");
    assert_eq!(format!("{empty:#X}"), "0x");
    assert_eq!(format!("{empty:+#}"), "+0x");
    let hex = Hex::new(&[0xab]);
    assert_eq!(format!("{hex:+#08X}"), "+0x000AB");
    assert_eq!(format!("{hex:0>#8X}"), "00000xAB");
    assert_eq!(format!("{hex:💠^#7X}"), "💠0xAB💠💠");
    assert_eq!(format!("{hex:.0}"), "ab");
}

#[test]
fn leading_digits_clamp_and_preserve_flags_across_chunk_boundaries() {
    let bytes: Vec<_> = (0..520).map(|i| i as u8).collect();
    let encoded = hex::encode(&bytes);
    for count in [
        0,
        1,
        2,
        4,
        7,
        8,
        12,
        15,
        16,
        17,
        31,
        32,
        33,
        40,
        63,
        64,
        65,
        255,
        256,
        257,
        1023,
        1024,
        1025,
        1039,
        1040,
        usize::MAX,
    ] {
        let view = Hex::new(&bytes).leading_digits(count);
        let expected = &encoded[..count.min(encoded.len())];
        assert_eq!(format!("{view:x}"), expected);
        assert_eq!(format!("{view}"), expected);
        let upper = expected.to_ascii_uppercase();
        assert_eq!(
            format!("{view:💠^+#12.1X}"),
            format!("{:💠^+#12.1X}", Digits(&upper))
        );
    }
}

#[test]
fn selected_digits_encode_into_exact_storage_and_preserve_spare_bytes() {
    for len in [
        0, 1, 2, 7, 8, 15, 16, 17, 19, 20, 21, 24, 31, 32, 33, 64, 65, 129, 513,
    ] {
        let bytes: Vec<_> = (0..len).map(|i| (i * 31 + 3) as u8).collect();
        let full = hex::encode(&bytes);
        let full_upper = hex::encode_upper(&bytes);
        for digits in [
            0,
            1,
            7,
            8,
            full.len().saturating_sub(1),
            full.len(),
            usize::MAX,
        ] {
            let view = Hex::new(&bytes).leading_digits(digits);
            let expected = &full[..digits.min(full.len())];
            let expected_upper = &full_upper[..digits.min(full_upper.len())];
            assert_eq!(view.len(), expected.len());
            assert_eq!(view.is_empty(), expected.is_empty());
            for extra in [0, 5] {
                let mut buf = vec![0xff; 1 + expected.len() + extra];
                assert_eq!(view.encode_to(&mut buf[1..]).unwrap(), expected);
                assert_eq!(buf[0], 0xff);
                assert!(buf[1 + expected.len()..].iter().all(|&b| b == 0xff));

                let mut buf_upper = vec![0xff; 1 + expected_upper.len() + extra];
                assert_eq!(
                    view.encode_upper_to(&mut buf_upper[1..]).unwrap(),
                    expected_upper
                );
                assert_eq!(buf_upper[0], 0xff);
                assert!(buf_upper[1 + expected_upper.len()..]
                    .iter()
                    .all(|&b| b == 0xff));

                // Truly uninitialized storage exercises Miri uninit-read detection.
                let mut uninit = vec![MaybeUninit::uninit(); expected.len() + extra];
                assert_eq!(view.encode_to_uninit(&mut uninit).unwrap(), expected);
                let mut uninit_upper = vec![MaybeUninit::uninit(); expected_upper.len() + extra];
                assert_eq!(
                    view.encode_upper_to_uninit(&mut uninit_upper).unwrap(),
                    expected_upper
                );
            }
            if !expected.is_empty() {
                let mut short = vec![0xa5; expected.len() - 1];
                assert!(matches!(view.encode_to(&mut short),
                    Err(faster_hex::Error::OutputTooSmall { required, .. }) if required == expected.len()));
                assert!(short.iter().all(|&b| b == 0xa5));
                assert!(matches!(view.encode_upper_to(&mut short),
                    Err(faster_hex::Error::OutputTooSmall { required, .. }) if required == expected.len()));
                assert!(short.iter().all(|&b| b == 0xa5));

                let mut short_uninit = vec![MaybeUninit::new(0xa5); expected.len() - 1];
                assert!(matches!(view.encode_to_uninit(&mut short_uninit),
                    Err(faster_hex::Error::OutputTooSmall { required, .. }) if required == expected.len()));
                assert!(matches!(view.encode_upper_to_uninit(&mut short_uninit),
                    Err(faster_hex::Error::OutputTooSmall { required, .. }) if required == expected.len()));
                assert!(short_uninit.iter().all(|b| {
                    // SAFETY: All entries stayed initialized with `0xa5`.
                    let byte = unsafe { b.assume_init() };
                    byte == 0xa5
                }));
            }
        }
    }
}

#[test]
fn eq_with_case_matches_exact_bytes_and_rejects_every_non_matching_byte() {
    // Exhaustively check all 16 nibbles x all 256 candidate ASCII/non-ASCII bytes
    // in both scalar (1B) and SIMD (8B, 16B, 20B, 32B, 33B) paths.
    let lower_digits = b"0123456789abcdef";
    let upper_digits = b"0123456789ABCDEF";
    let candidates: Vec<u8> = if cfg!(miri) {
        vec![
            0x00, 0x10, 0x11, 0x19, 0x20, b'/', b'0', b'1', b'9', b':', b'@', b'A', b'F', b'G',
            b'`', b'a', b'f', b'g', 0x7f, 0x80, 0xff,
        ]
    } else {
        (0u8..=255).collect()
    };
    let lengths: &[usize] = if cfg!(miri) {
        &[1, 20]
    } else {
        &[1, 8, 20, 32]
    };
    for nibble in 0u8..16 {
        let byte = (nibble << 4) | (15 - nibble);
        let lo_hi = lower_digits[usize::from(nibble)];
        let lo_lo = lower_digits[usize::from(15 - nibble)];
        let up_hi = upper_digits[usize::from(nibble)];
        let up_lo = upper_digits[usize::from(15 - nibble)];
        for &candidate in &candidates {
            for case in [CheckCase::Lower, CheckCase::Upper, CheckCase::None] {
                let expect_hi = match case {
                    CheckCase::Lower => candidate == lo_hi,
                    CheckCase::Upper => candidate == up_hi,
                    CheckCase::None => candidate == lo_hi || candidate == up_hi,
                };
                let expect_lo = match case {
                    CheckCase::Lower => candidate == lo_lo,
                    CheckCase::Upper => candidate == up_lo,
                    CheckCase::None => candidate == lo_lo || candidate == up_lo,
                };
                let valid_lo = if case == CheckCase::Upper {
                    up_lo
                } else {
                    lo_lo
                };
                let valid_hi = if case == CheckCase::Upper {
                    up_hi
                } else {
                    lo_hi
                };
                // Odd 1-digit prefix checks high nibble directly.
                assert_eq!(
                    Hex::new(&[byte])
                        .leading_digits(1)
                        .eq_with_case(&[candidate], case),
                    expect_hi,
                    "odd nibble {nibble:#x} candidate {candidate:#x} case {case:?}"
                );
                // Scalar 1-byte and SIMD 8B / 20B / 32B checks.
                for &len in lengths {
                    let src = vec![byte; len];
                    let mut hex = Vec::with_capacity(len * 2);
                    for _ in 0..len {
                        hex.push(valid_hi);
                        hex.push(valid_lo);
                    }
                    let pos = (len - 1) * 2;
                    hex[pos] = candidate;
                    assert_eq!(
                        Hex::new(&src).eq_with_case(&hex, case),
                        expect_hi,
                        "len {len} hi nibble {nibble:#x} candidate {candidate:#x} case {case:?}"
                    );
                    hex[pos] = valid_hi;
                    hex[pos + 1] = candidate;
                    assert_eq!(
                        Hex::new(&src).eq_with_case(&hex, case),
                        expect_lo,
                        "len {len} lo nibble {nibble:#x} candidate {candidate:#x} case {case:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn eq_with_case_covers_lengths_mixed_case_and_single_byte_corruptions() {
    const EMPTY_VIEW: faster_hex::LeadingDigits<'static> = Hex::new(&[]).leading_digits(7);
    const ODD_VIEW: faster_hex::LeadingDigits<'static> =
        Hex::new(&[0xde, 0xad, 0xbe, 0xef]).leading_digits(7);
    const CLAMPED_VIEW: faster_hex::LeadingDigits<'static> =
        Hex::new(&[0xde, 0xad]).leading_digits(99);
    assert_eq!(EMPTY_VIEW.len(), 0);
    assert!(EMPTY_VIEW.is_empty());
    assert_eq!(ODD_VIEW.len(), 7);
    assert!(!ODD_VIEW.is_empty());
    assert_eq!(CLAMPED_VIEW.len(), 4);
    assert!(!CLAMPED_VIEW.is_empty());

    assert!(Hex::new(&[]).eq_with_case(b"", CheckCase::Lower));
    assert!(Hex::new(&[]).eq_with_case(b"", CheckCase::Upper));
    assert!(Hex::new(&[]).eq_with_case(b"", CheckCase::None));
    assert!(!Hex::new(&[]).eq_with_case(b"0", CheckCase::None));
    assert!(EMPTY_VIEW.eq_with_case(b"", CheckCase::Lower));
    assert!(EMPTY_VIEW.eq_with_case(b"", CheckCase::Upper));
    assert!(EMPTY_VIEW.eq_with_case(b"", CheckCase::None));
    assert!(!EMPTY_VIEW.eq_with_case(b"0", CheckCase::None));
    assert!(Hex::new(&[0xab])
        .leading_digits(0)
        .eq_with_case(b"", CheckCase::Lower));
    assert!(!Hex::new(&[0xab])
        .leading_digits(0)
        .eq_with_case(b"a", CheckCase::None));
    // Odd prefix ignores the omitted low nibble of the last selected byte.
    assert!(Hex::new(&[0xde, 0xa0])
        .leading_digits(3)
        .eq_with_case(b"dea", CheckCase::Lower));
    assert!(Hex::new(&[0xde, 0xaf])
        .leading_digits(3)
        .eq_with_case(b"dea", CheckCase::Lower));

    for len in [
        1, 2, 4, 7, 8, 12, 15, 16, 17, 19, 20, 21, 24, 31, 32, 33, 48, 64, 65, 129,
    ] {
        let src: Vec<u8> = (0..len).map(|i| (i * 53 + 0x0a) as u8).collect();
        let lower = hex::encode(&src).into_bytes();
        let upper = hex::encode_upper(&src).into_bytes();
        let mut mixed = lower.clone();
        for (i, b) in mixed.iter_mut().enumerate() {
            if i % 2 == 0 {
                *b = b.to_ascii_uppercase();
            }
        }
        let view = Hex::new(&src);
        assert!(view.eq_with_case(&lower, CheckCase::Lower));
        assert!(view.eq_with_case(&lower, CheckCase::None));
        assert!(view.eq_with_case(&upper, CheckCase::Upper));
        assert!(view.eq_with_case(&upper, CheckCase::None));
        assert!(view.eq_with_case(&mixed, CheckCase::None));
        if lower.iter().any(|b| b.is_ascii_alphabetic()) {
            assert!(!view.eq_with_case(&upper, CheckCase::Lower));
            assert!(!view.eq_with_case(&lower, CheckCase::Upper));
        }
        if mixed != lower {
            assert!(!view.eq_with_case(&mixed, CheckCase::Lower));
        }
        if mixed != upper {
            assert!(!view.eq_with_case(&mixed, CheckCase::Upper));
        }
        // Length mismatches.
        assert!(!view.eq_with_case(&lower[..lower.len() - 1], CheckCase::None));
        let mut longer = lower.clone();
        longer.push(b'0');
        assert!(!view.eq_with_case(&longer, CheckCase::None));

        // Corrupt each position and verify detection (skip dense positions under Miri).
        let positions: Vec<usize> = if cfg!(miri) && lower.len() > 16 {
            vec![0, 1, lower.len() / 2, lower.len() - 2, lower.len() - 1]
        } else {
            (0..lower.len()).collect()
        };
        for pos in positions {
            let mut damaged = lower.clone();
            damaged[pos] ^= 1;
            for case in [CheckCase::Lower, CheckCase::Upper, CheckCase::None] {
                assert!(!view.eq_with_case(&damaged, case));
            }
        }

        // Prefix comparisons for odd, even, and clamped counts.
        for digits in [1, 7, 12, lower.len() - 1, lower.len(), usize::MAX] {
            let clamped = digits.min(lower.len());
            let prefix = view.leading_digits(digits);
            assert!(prefix.eq_with_case(&lower[..clamped], CheckCase::Lower));
            assert!(prefix.eq_with_case(&upper[..clamped], CheckCase::Upper));
            assert!(prefix.eq_with_case(&mixed[..clamped], CheckCase::None));
            if lower[..clamped].iter().any(|b| b.is_ascii_alphabetic()) {
                assert!(!prefix.eq_with_case(&upper[..clamped], CheckCase::Lower));
                assert!(!prefix.eq_with_case(&lower[..clamped], CheckCase::Upper));
            }
            let mut damaged = lower[..clamped].to_vec();
            damaged[0] ^= 1;
            assert!(!prefix.eq_with_case(&damaged, CheckCase::None));
            damaged[0] ^= 1;
            damaged[clamped - 1] ^= 1;
            assert!(!prefix.eq_with_case(&damaged, CheckCase::None));
            assert!(!prefix.eq_with_case(&lower[..clamped - 1], CheckCase::None));
            let mut too_long = lower[..clamped].to_vec();
            too_long.push(b'0');
            assert!(!prefix.eq_with_case(&too_long, CheckCase::None));
        }
    }
}

struct FixedWriter {
    bytes: [u8; 1100],
    len: usize,
    limit: usize,
    failed: bool,
    called_after_error: bool,
    accept_partial: bool,
}

impl FixedWriter {
    fn new(limit: usize) -> Self {
        Self {
            bytes: [0; 1100],
            len: 0,
            limit,
            failed: false,
            called_after_error: false,
            accept_partial: false,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).unwrap()
    }
}

impl Write for FixedWriter {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.called_after_error |= self.failed;
        if text.len() > self.limit - self.len {
            if self.accept_partial {
                let mut accepted = self.limit - self.len;
                while !text.is_char_boundary(accepted) {
                    accepted -= 1;
                }
                self.bytes[self.len..self.len + accepted]
                    .copy_from_slice(&text.as_bytes()[..accepted]);
                self.len += accepted;
            }
            self.failed = true;
            return Err(fmt::Error);
        }
        self.bytes[self.len..self.len + text.len()].copy_from_slice(text.as_bytes());
        self.len += text.len();
        Ok(())
    }
}

#[test]
fn partial_writer_errors_preserve_the_exact_accepted_prefix() {
    let bytes = [0xab; 513];
    let view = Hex::new(&bytes);
    for style in 0..3 {
        let expected = match style {
            0 => format!("{view:💠^+#1040X}"),
            1 => format!("{view:💠>+#1040x}"),
            _ => format!("{view:+#01040X}"),
        };
        for limit in (0..12).chain([
            511,
            512,
            513,
            1023,
            1024,
            1025,
            expected.len() - 1,
            expected.len(),
        ]) {
            let mut writer = FixedWriter::new(limit);
            writer.accept_partial = true;
            let result = match style {
                0 => write!(writer, "{view:💠^+#1040X}"),
                1 => write!(writer, "{view:💠>+#1040x}"),
                _ => write!(writer, "{view:+#01040X}"),
            };
            assert_eq!(result.is_ok(), limit == expected.len());
            let mut accepted = limit;
            while !expected.is_char_boundary(accepted) {
                accepted -= 1;
            }
            assert_eq!(writer.as_str(), &expected[..accepted]);
            assert!(!writer.called_after_error);
        }
    }
}

#[test]
fn writes_into_fixed_storage_without_alloc() {
    const VIEW: Hex<'static> = Hex::new(&[0, 0xab, 0xcd]);
    let mut writer = FixedWriter::new(1100);
    write!(writer, "hash={VIEW:#X}, again={VIEW}").unwrap();
    assert_eq!(writer.as_str(), "hash=0x00ABCD, again=00abcd");
    assert!(!writer.failed);
}

#[test]
fn an_abbreviated_view_propagates_writer_errors_at_the_last_nibble() {
    let bytes = [0xab; 513];
    let view = Hex::new(&bytes).leading_digits(1025);
    for limit in [0, 1, 1023, 1024, 1025] {
        let mut writer = FixedWriter::new(limit);
        writer.accept_partial = true;
        assert_eq!(write!(writer, "{view}").is_ok(), limit == 1025);
        assert_eq!(writer.as_str(), &hex::encode(bytes)[..limit]);
        assert!(!writer.called_after_error);
    }
}

#[test]
fn writer_errors_stop_immediately_and_preserve_accepted_text() {
    let bytes = [0xab; 513];
    for len in [0, 1, 10, 32, 128, 129, 513] {
        let view = Hex::new(&bytes[..len]);
        let width = len * 2 + 14;
        for padded in [false, true] {
            let expected = if padded {
                format!("{view:💠^+#width$X}")
            } else {
                format!("{view:+#X}")
            };
            for limit in [0, 1, 4, 7, 8, 9, 10, 100, 511, 512, 513, 1024, 1040, 1100] {
                let mut writer = FixedWriter::new(limit);
                let result = if padded {
                    write!(writer, "{view:💠^+#width$X}")
                } else {
                    write!(writer, "{view:+#X}")
                };
                if limit >= expected.len() {
                    assert!(result.is_ok());
                    assert_eq!(writer.as_str(), expected);
                } else {
                    assert!(result.is_err());
                    assert!(writer.failed);
                    assert!(expected.starts_with(writer.as_str()));
                }
                assert!(!writer.called_after_error);
            }
        }
    }
}

struct AlwaysFailWriter {
    calls: usize,
}

impl Write for AlwaysFailWriter {
    fn write_str(&mut self, _s: &str) -> fmt::Result {
        self.calls += 1;
        Err(fmt::Error)
    }
}

#[test]
fn write_to_streams_raw_digits_and_ignores_formatter_flags() {
    struct CustomFmt<'a> {
        bytes: &'a [u8],
        digits: Option<usize>,
        upper: bool,
    }

    impl CustomFmt<'_> {
        fn emit(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("[")?;
            match (self.digits, self.upper) {
                (None, false) => Hex::new(self.bytes).write_to(f)?,
                (None, true) => Hex::new(self.bytes).write_upper_to(f)?,
                (Some(n), false) => Hex::new(self.bytes).leading_digits(n).write_to(f)?,
                (Some(n), true) => Hex::new(self.bytes).leading_digits(n).write_upper_to(f)?,
            }
            // Reborrowing `f` lets the caller continue writing to the formatter.
            f.write_str("]")
        }
    }

    impl fmt::Display for CustomFmt<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.emit(f)
        }
    }

    impl fmt::LowerHex for CustomFmt<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            if f.alternate() {
                f.write_str("0x")?;
            }
            self.emit(f)
        }
    }

    impl fmt::UpperHex for CustomFmt<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.emit(f)
        }
    }

    // Empty inputs succeed without invoking the writer.
    let mut failing = AlwaysFailWriter { calls: 0 };
    assert_eq!(Hex::new(&[]).write_to(&mut failing), Ok(()));
    assert_eq!(Hex::new(&[]).write_upper_to(&mut failing), Ok(()));
    assert_eq!(
        Hex::new(&[0xab]).leading_digits(0).write_to(&mut failing),
        Ok(())
    );
    assert_eq!(
        Hex::new(&[0xab])
            .leading_digits(0)
            .write_upper_to(&mut failing),
        Ok(())
    );
    assert_eq!(failing.calls, 0);

    for len in [0, 1, 7, 8, 16, 20, 32, 64, 128, 129, 256, 512, 513, 1025] {
        let bytes: Vec<u8> = (0..len).map(|i| (i * 37 + 5) as u8).collect();
        let expected_lower = hex::encode(&bytes);
        let expected_upper = hex::encode_upper(&bytes);

        let mut out_lower = String::new();
        Hex::new(&bytes).write_to(&mut out_lower).unwrap();
        assert_eq!(out_lower, expected_lower);

        let mut out_upper = String::new();
        Hex::new(&bytes).write_upper_to(&mut out_upper).unwrap();
        assert_eq!(out_upper, expected_upper);

        // Verify `&mut dyn fmt::Write` works for both short and streaming paths.
        let mut dyn_out = String::new();
        let dyn_writer: &mut dyn fmt::Write = &mut dyn_out;
        Hex::new(&bytes).write_to(dyn_writer).unwrap();
        assert_eq!(dyn_out, expected_lower);

        // Outer Formatter flags (`#`, `+`, width, fill, precision, case) are not propagated.
        let custom_lower = CustomFmt {
            bytes: &bytes,
            digits: None,
            upper: false,
        };
        let custom_upper = CustomFmt {
            bytes: &bytes,
            digits: None,
            upper: true,
        };
        assert_eq!(
            format!("{custom_lower:💠^+#400.2X}"),
            format!("[{expected_lower}]")
        );
        assert_eq!(
            format!("{custom_lower:#0400x}"),
            format!("0x[{expected_lower}]")
        );
        assert_eq!(
            format!("{custom_upper:💠^+#400.2x}"),
            format!("0x[{expected_upper}]")
        );

        for count in [
            0,
            1,
            7,
            8,
            expected_lower.len().saturating_sub(1),
            expected_lower.len(),
            usize::MAX,
        ] {
            let clamped = count.min(expected_lower.len());
            let view = Hex::new(&bytes).leading_digits(count);

            let mut out = String::new();
            view.write_to(&mut out).unwrap();
            assert_eq!(out, &expected_lower[..clamped]);

            let mut out = String::new();
            let dyn_writer: &mut dyn fmt::Write = &mut out;
            view.write_upper_to(dyn_writer).unwrap();
            assert_eq!(out, &expected_upper[..clamped]);

            let custom_prefix = CustomFmt {
                bytes: &bytes,
                digits: Some(count),
                upper: false,
            };
            assert_eq!(
                format!("{custom_prefix:💠^+#400.2X}"),
                format!("[{}]", &expected_lower[..clamped])
            );
            let custom_prefix_upper = CustomFmt {
                bytes: &bytes,
                digits: Some(count),
                upper: true,
            };
            assert_eq!(
                format!("{custom_prefix_upper:#0400}"),
                format!("[{}]", &expected_upper[..clamped])
            );
        }
    }
}

#[test]
fn write_to_propagates_writer_errors_and_stops_immediately() {
    let bytes = [0xab; 513];
    let full_lower = hex::encode(bytes);
    let full_upper = hex::encode_upper(bytes);

    for limit in [0, 1, 1023, 1024, 1025, 1026] {
        let mut writer = FixedWriter::new(limit);
        writer.accept_partial = true;
        assert_eq!(
            Hex::new(&bytes).write_to(&mut writer).is_ok(),
            limit == 1026
        );
        assert_eq!(writer.as_str(), &full_lower[..limit]);
        assert!(!writer.called_after_error);

        let mut writer = FixedWriter::new(limit);
        writer.accept_partial = true;
        assert_eq!(
            Hex::new(&bytes).write_upper_to(&mut writer).is_ok(),
            limit == 1026
        );
        assert_eq!(writer.as_str(), &full_upper[..limit]);
        assert!(!writer.called_after_error);
    }

    let prefix = Hex::new(&bytes).leading_digits(1025);
    for limit in [0, 1, 1023, 1024, 1025] {
        let mut writer = FixedWriter::new(limit);
        writer.accept_partial = true;
        assert_eq!(prefix.write_to(&mut writer).is_ok(), limit == 1025);
        assert_eq!(writer.as_str(), &full_lower[..limit]);
        assert!(!writer.called_after_error);

        let mut writer = FixedWriter::new(limit);
        writer.accept_partial = true;
        assert_eq!(prefix.write_upper_to(&mut writer).is_ok(), limit == 1025);
        assert_eq!(writer.as_str(), &full_upper[..limit]);
        assert!(!writer.called_after_error);
    }
}
