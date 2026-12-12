# faster-hex

[![Crates.io](https://img.shields.io/crates/v/faster-hex.svg)](https://crates.io/crates/faster-hex)
[![docs.rs](https://img.shields.io/docsrs/faster-hex?label=docs.rs)](https://docs.rs/faster-hex)

Fast, checked hex encoding and decoding with SIMD on x86 and AArch64, a
portable scalar fallback, and `no_std` support. Requires Rust 1.95 or later.

## Usage

```toml
[dependencies]
faster-hex = "2.2"
```

```rust
use faster_hex::{hex_decode, hex_encode};

fn main() -> Result<(), faster_hex::Error> {
    let mut encoded = [0; 10];
    let text = hex_encode(b"hello", &mut encoded)?;
    assert_eq!(text, "68656c6c6f");

    let mut decoded = [0; 5];
    assert_eq!(hex_decode(text.as_bytes(), &mut decoded)?, b"hello");
    Ok(())
}
```

Both calls return the written slice and preserve the buffer on error.
`hex_decode` accepts mixed-case ASCII hex and reports the first invalid digit's
byte offset. Use `hex_validate` to check hex pairs without an output buffer, or
`hex_decode_append` (with `alloc`) to extend an existing `Vec<u8>`.

## Hashes and prefixes

Given `let hex = Hex::new(bytes)`, use `let prefix = hex.leading_digits(n)`
to select up to `n` digits. For example, seven digits of `deadbeef1234` use
four input bytes and produce `deadbee`. Zero selects an empty prefix.

| Task | Full value | Prefix |
| --- | --- | --- |
| Encode into `&mut [u8]` | `hex_encode(bytes, dst)` | `prefix.encode_to(dst)` |
| Encode into `&mut [MaybeUninit<u8>]` | `hex_encode_uninit(bytes, dst)` | `prefix.encode_to_uninit(dst)` |
| Write raw digits to `fmt::Write` | `hex.write_to(out)` | `prefix.write_to(out)` |
| Apply formatting flags | `write!(out, "{hex:#X}")` | `write!(out, "{prefix:#X}")` |
| Compare ASCII hex without a buffer | `hex.eq_with_case(text, case)` | `prefix.eq_with_case(text, case)` |

Each digit needs one byte. Writing into `Vec::spare_capacity_mut()` returns
a usable `&mut str` and leaves the vector's length unchanged.

If `n` exceeds the available digits, the prefix covers the whole input.
For a fixed width, use `prefix.len() == n && prefix.eq_with_case(text, case)`.

Timings across prefix lengths are in the [2.1 benchmarks for SHA-1 and SHA-256](https://github.com/nervosnetwork/faster-hex/pull/77).

## Features

`std` and `serde` are enabled by default. Set `default-features = false` for a
dependency-free `no_std` build. Enable `alloc` for owned strings and vectors,
`heapless-09` for fixed-capacity strings, or `defmt` for defmt 1.x logging.

## Security

`faster-hex` is a throughput-oriented codec, **not** a constant-time
implementation, and it does not zeroize temporary stack or spare heap buffers.
Do not use it on secrets where timing side channels or memory residue matter,
and enforce raw input size limits at the transport or parser boundary before
calling allocating decoders (`hex_decode_vec`, `hex_decode_append`, or Serde
adapters; `deserialize_bounded` only caps decoded output length) on untrusted
data. See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

[API documentation](https://docs.rs/faster-hex) · [Changelog](CHANGELOG.md) · [Migration guide](MIGRATION.md) · [Security](SECURITY.md)

## License

[MIT](LICENSE). See the [third-party notices](LICENSE-THIRD-PARTY).
