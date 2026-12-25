//! Compare identical formatted output using preallocated destination storage.
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use faster_hex::{hex_encode, hex_string, CheckCase, Hex};
use std::fmt::Write;
use std::hint::black_box;
use std::mem::MaybeUninit;

mod support;

fn formatting(c: &mut Criterion) {
    let mut group = c.benchmark_group("format");
    for &len in support::LENGTHS {
        if len > 4096 {
            continue;
        }
        let input = support::bytes(len);
        let expected = hex::encode(&input);
        let mut output = String::with_capacity(len * 2 + 32);
        assert_eq!(format!("{}", Hex::new(&input)), expected);
        group.throughput(Throughput::Bytes(len as u64));
        group.bench_function(BenchmarkId::new("borrowed", len), |b| {
            b.iter(|| {
                output.clear();
                write!(output, "{}", Hex::new(black_box(&input))).unwrap();
                black_box(output.as_bytes());
            });
            assert_eq!(output, expected);
        });
        group.bench_function(BenchmarkId::new("write_to", len), |b| {
            b.iter(|| {
                output.clear();
                Hex::new(black_box(&input)).write_to(&mut output).unwrap();
                black_box(output.as_bytes());
            });
            assert_eq!(output, expected);
        });
        let prefixed = format!("0x{expected}");
        group.bench_function(BenchmarkId::new("alternate", len), |b| {
            b.iter(|| {
                output.clear();
                write!(output, "{:#x}", Hex::new(black_box(&input))).unwrap();
                black_box(output.as_bytes());
            });
            assert_eq!(output, prefixed);
        });
        group.bench_function(BenchmarkId::new("allocated_string", len), |b| {
            b.iter(|| {
                output.clear();
                write!(output, "{}", hex_string(black_box(&input))).unwrap();
                black_box(output.as_bytes());
            });
            assert_eq!(output, expected);
        });
        group.bench_function(BenchmarkId::new("per_byte", len), |b| {
            b.iter(|| {
                output.clear();
                for byte in black_box(&input) {
                    write!(output, "{byte:02x}").unwrap();
                }
                black_box(output.as_bytes());
            });
            assert_eq!(output, expected);
        });
        let padded = format!("+0x00000000{}", expected.to_ascii_uppercase());
        let width = padded.len();
        group.bench_function(BenchmarkId::new("padded_upper", len), |b| {
            b.iter(|| {
                output.clear();
                write!(output, "{:+#0width$X}", Hex::new(black_box(&input))).unwrap();
                black_box(output.as_bytes());
            });
            assert_eq!(output, padded);
        });
    }
    // Exercise the 128 -> 129 byte short-to-streaming threshold explicitly.
    for len in [128, 129, 130] {
        let input = support::bytes(len);
        let expected = hex::encode(&input);
        let mut output = String::with_capacity(len * 2 + 32);
        group.throughput(Throughput::Bytes(len as u64));
        group.bench_function(BenchmarkId::new("borrowed", len), |b| {
            b.iter(|| {
                output.clear();
                write!(output, "{}", Hex::new(black_box(&input))).unwrap();
                black_box(output.as_bytes());
            });
            assert_eq!(output, expected);
        });
        group.bench_function(BenchmarkId::new("write_to", len), |b| {
            b.iter(|| {
                output.clear();
                Hex::new(black_box(&input)).write_to(&mut output).unwrap();
                black_box(output.as_bytes());
            });
            assert_eq!(output, expected);
        });
    }
    group.finish();
}

fn leading_digits(c: &mut Criterion) {
    let hash = support::bytes(32);
    let full = hex::encode(&hash);
    let mut group = c.benchmark_group("prefix");
    for digits in [7, 8, 12] {
        let mut dst = vec![0; digits];
        group.bench_function(BenchmarkId::new("buffer", digits), |b| {
            b.iter(|| {
                let view = Hex::new(black_box(&hash)).leading_digits(black_box(digits));
                black_box(view.encode_to(black_box(dst.as_mut_slice())).unwrap());
            });
            assert_eq!(dst, &full.as_bytes()[..digits]);
        });
        let mut uninit = vec![MaybeUninit::uninit(); digits];
        group.bench_function(BenchmarkId::new("buffer_uninit", digits), |b| {
            b.iter(|| {
                let view = Hex::new(black_box(&hash)).leading_digits(black_box(digits));
                black_box(
                    view.encode_to_uninit(black_box(uninit.as_mut_slice()))
                        .unwrap(),
                );
            });
            let written: Vec<u8> = uninit
                .iter()
                .map(|b| {
                    // SAFETY: The loop iteration initialized all `digits` elements.
                    unsafe { b.assume_init() }
                })
                .collect();
            assert_eq!(written, &full.as_bytes()[..digits]);
        });
        let target = &full.as_bytes()[..digits];
        group.bench_function(BenchmarkId::new("eq_lower", digits), |b| {
            b.iter(|| {
                let view = Hex::new(black_box(&hash)).leading_digits(black_box(digits));
                black_box(view.eq_with_case(black_box(target), CheckCase::Lower));
            });
            assert!(Hex::new(&hash)
                .leading_digits(digits)
                .eq_with_case(target, CheckCase::Lower));
        });
        let mut text = String::with_capacity(digits);
        group.bench_function(BenchmarkId::new("display", digits), |b| {
            b.iter(|| {
                text.clear();
                let view = Hex::new(black_box(&hash)).leading_digits(black_box(digits));
                write!(text, "{view}").unwrap();
                black_box(text.as_str());
            });
            assert_eq!(text, full[..digits]);
        });
        group.bench_function(BenchmarkId::new("write_to", digits), |b| {
            b.iter(|| {
                text.clear();
                let view = Hex::new(black_box(&hash)).leading_digits(black_box(digits));
                view.write_to(&mut text).unwrap();
                black_box(text.as_str());
            });
            assert_eq!(text, full[..digits]);
        });
    }
    group.finish();
}

fn eq_comparison(c: &mut Criterion) {
    let mut group = c.benchmark_group("eq_with_case");

    let sha1 = support::bytes(20);
    let sha1_hex = hex::encode(&sha1);
    let sha256 = support::bytes(32);
    let sha256_hex = hex::encode(&sha256);

    for (label, raw, expected) in [
        ("sha1_20b", sha1.as_slice(), sha1_hex.as_bytes()),
        ("sha256_32b", sha256.as_slice(), sha256_hex.as_bytes()),
    ] {
        group.throughput(Throughput::Bytes(raw.len() as u64));
        group.bench_function(BenchmarkId::new("direct_lower", label), |b| {
            b.iter(|| {
                black_box(
                    Hex::new(black_box(raw)).eq_with_case(black_box(expected), CheckCase::Lower),
                )
            });
            assert!(Hex::new(raw).eq_with_case(expected, CheckCase::Lower));
        });
        group.bench_function(BenchmarkId::new("encode_and_eq_lower", label), |b| {
            b.iter(|| {
                let raw = black_box(raw);
                let expected = black_box(expected);
                if raw.len() * 2 != expected.len() {
                    return black_box(false);
                }
                let mut buf = [0u8; 64];
                let encoded = hex_encode(raw, &mut buf[..raw.len() * 2]).unwrap();
                black_box(encoded.as_bytes() == expected)
            });
        });
    }

    let prefix_digits = 7;
    let prefix7 = &sha1_hex.as_bytes()[..prefix_digits];
    let prefix6 = &sha1_hex.as_bytes()[..prefix_digits - 1];
    group.throughput(Throughput::Bytes(4));
    group.bench_function(BenchmarkId::new("direct_lower", "prefix_7d_match"), |b| {
        b.iter(|| {
            black_box(
                Hex::new(black_box(sha1.as_slice()))
                    .leading_digits(black_box(prefix_digits))
                    .eq_with_case(black_box(prefix7), CheckCase::Lower),
            )
        });
        assert!(Hex::new(&sha1)
            .leading_digits(prefix_digits)
            .eq_with_case(prefix7, CheckCase::Lower));
    });
    group.bench_function(
        BenchmarkId::new("encode_and_eq_lower", "prefix_7d_match"),
        |b| {
            b.iter(|| {
                let raw = black_box(sha1.as_slice());
                let digits = black_box(prefix_digits);
                let expected = black_box(prefix7);
                let len = digits.min(raw.len() * 2);
                if expected.len() != len {
                    return black_box(false);
                }
                let mut buf = [0u8; 64];
                let encoded = Hex::new(raw)
                    .leading_digits(len)
                    .encode_to(&mut buf)
                    .unwrap();
                black_box(encoded.as_bytes() == expected)
            });
        },
    );
    group.bench_function(
        BenchmarkId::new("direct_lower", "prefix_7d_len_mismatch"),
        |b| {
            b.iter(|| {
                black_box(
                    Hex::new(black_box(sha1.as_slice()))
                        .leading_digits(black_box(prefix_digits))
                        .eq_with_case(black_box(prefix6), CheckCase::Lower),
                )
            });
            assert!(!Hex::new(&sha1)
                .leading_digits(prefix_digits)
                .eq_with_case(prefix6, CheckCase::Lower));
        },
    );
    group.bench_function(
        BenchmarkId::new("encode_and_eq_lower", "prefix_7d_len_mismatch"),
        |b| {
            b.iter(|| {
                let raw = black_box(sha1.as_slice());
                let digits = black_box(prefix_digits);
                let expected = black_box(prefix6);
                let len = digits.min(raw.len() * 2);
                if expected.len() != len {
                    return black_box(false);
                }
                let mut buf = [0u8; 64];
                let encoded = Hex::new(raw)
                    .leading_digits(len)
                    .encode_to(&mut buf)
                    .unwrap();
                black_box(encoded.as_bytes() == expected)
            });
        },
    );

    group.finish();
}

criterion_group!(benches, formatting, leading_digits, eq_comparison);
criterion_main!(benches);
