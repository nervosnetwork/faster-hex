use crate::encode::encode;
use crate::CheckCase;
use core::fmt::{self, Alignment, Write};
use core::mem::MaybeUninit;

/// A borrowed hexadecimal view of a byte slice, available without allocation.
///
/// [`Display`](fmt::Display) and [`LowerHex`](fmt::LowerHex) use lowercase digits;
/// [`UpperHex`](fmt::UpperHex) uses uppercase. Every byte produces two digits in
/// source order, including leading zeroes. The slice is borrowed, not copied.
/// This is a byte-sequence view: it does not interpret the input as an integer
/// or reverse bytes according to the machine's endianness.
///
/// # Formatting
///
/// All three formatting traits use the following integer-style flags:
///
/// - `#` adds `0x`, also for uppercase output and an empty slice.
/// - `+` adds a leading plus sign. Width includes the sign and prefix.
/// - Width, fill and alignment apply to the complete value; default alignment is right.
///   Width counts Unicode characters, so a non-ASCII fill character counts as one.
/// - `0` pads after the sign/prefix, overriding fill and alignment.
/// - Precision and `-` are ignored. Precision never truncates a byte sequence.
///
/// # Allocation and writer errors
///
/// Available without `alloc` or `std`. Formatting uses bounded stack storage and
/// allocates no intermediate string; the destination writer may still allocate.
/// For example, `format!` allocates its resulting string, while `write!` can write
/// into existing storage.
///
/// An error from the writer is returned immediately and no further writes are
/// attempted. Text already accepted by the writer remains written, including a
/// partial write from the failing call. The number and size of writes are
/// unspecified. To make output atomic, format into a separate buffer first.
///
/// # Examples
///
/// ```
/// use faster_hex::Hex;
/// let bytes = [0, 0xab, 0xcd];
/// let hex = Hex::new(&bytes);
/// assert_eq!(format!("{hex}"), "00abcd");
/// assert_eq!(format!("{hex:#010X}"), "0x0000ABCD");
/// assert_eq!(format!("{hex:.2}"), "00abcd");
/// ```
///
/// Append to a text destination without creating an intermediate hex string:
///
/// ```
/// use core::fmt::Write;
/// use faster_hex::Hex;
///
/// let mut output = String::with_capacity(64);
/// write!(output, "hash={:#X}", Hex::new(&[0, 0xab, 0xcd]))?;
/// assert_eq!(output, "hash=0x00ABCD");
/// # Ok::<(), core::fmt::Error>(())
/// ```
#[derive(Clone, Copy, Debug)]
#[must_use]
pub struct Hex<'a> {
    bytes: &'a [u8],
}

impl<'a> Hex<'a> {
    /// Borrows bytes for hexadecimal formatting without copying or allocating.
    ///
    /// The view cannot outlive `bytes`. It accepts an empty slice and is usable
    /// in constant expressions. Creating a view does not perform any encoding.
    ///
    /// # Examples
    ///
    /// ```
    /// use faster_hex::Hex;
    ///
    /// const ID: Hex<'static> = Hex::new(&[0, 0xab]);
    /// assert_eq!(format!("{ID}"), "00ab");
    /// assert_eq!(format!("{ID:#X}"), "0x00AB");
    /// ```
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Returns whether `hex` is the exact hexadecimal encoding of these bytes
    /// under `case`, without allocating or writing to a temporary buffer.
    ///
    /// Every input byte must match two ASCII hex digits in `hex` with no `0x`
    /// prefix, whitespace, or separators. Empty bytes match only an empty `hex`
    /// slice. [`CheckCase::None`] accepts mixed case; [`CheckCase::Lower`] and
    /// [`CheckCase::Upper`] require lowercase or uppercase letters respectively.
    ///
    /// # Security
    ///
    /// This comparison optimizes for throughput and is **not** constant-time:
    /// it may return early on length mismatch or mismatching blocks and uses
    /// lookup tables on scalar/short paths. Do not use it to compare secrets,
    /// MACs, or authentication tags.
    ///
    /// # Examples
    ///
    /// ```
    /// use faster_hex::{CheckCase, Hex};
    ///
    /// let hex = Hex::new(&[0x00, 0xab, 0xcd]);
    /// assert!(hex.eq_with_case(b"00abcd", CheckCase::Lower));
    /// assert!(!hex.eq_with_case(b"00ABCD", CheckCase::Lower));
    /// assert!(hex.eq_with_case(b"00ABCD", CheckCase::Upper));
    /// assert!(hex.eq_with_case(b"00aBcD", CheckCase::None));
    /// assert!(!hex.eq_with_case(b"00ab", CheckCase::None));
    /// ```
    #[inline]
    pub fn eq_with_case(&self, hex: &[u8], case: CheckCase) -> bool {
        if self.bytes.len().checked_mul(2) != Some(hex.len()) {
            return false;
        }
        eq::eq_hex_bytes(self.bytes, hex, case)
    }

    /// Writes lowercase hexadecimal digits directly to `dst` without allocation
    /// or formatting flags.
    ///
    /// Unlike [`Display`](fmt::Display) and [`LowerHex`](fmt::LowerHex), this
    /// writes raw hex digits through [`fmt::Write`] and ignores any
    /// [`fmt::Formatter`] flags such as `#`, `+`, width, alignment, or padding.
    /// This avoids creating a nested formatter when implementing custom
    /// formatting traits or writing directly into a [`fmt::Write`] buffer.
    ///
    /// Empty input returns `Ok(())` without writing to `dst`. For uppercase
    /// digits, use [`Self::write_upper_to`].
    ///
    /// # Errors
    ///
    /// Returns [`fmt::Error`] immediately if `dst.write_str` fails, without
    /// attempting further writes. Text already accepted by `dst` remains
    /// written.
    ///
    /// # Examples
    ///
    /// Write directly into any [`fmt::Write`] destination:
    ///
    /// ```
    /// use faster_hex::Hex;
    ///
    /// let mut out = String::from("0x");
    /// Hex::new(&[0, 0xab, 0xcd]).write_to(&mut out)?;
    /// assert_eq!(out, "0x00abcd");
    /// # Ok::<(), core::fmt::Error>(())
    /// ```
    ///
    /// Implement a custom [`LowerHex`](core::fmt::LowerHex) without
    /// propagating width or padding flags or creating a nested formatter:
    ///
    /// ```
    /// use core::fmt;
    /// use faster_hex::Hex;
    ///
    /// struct Hash([u8; 3]);
    ///
    /// impl fmt::LowerHex for Hash {
    ///     fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    ///         if f.alternate() {
    ///             f.write_str("0x")?;
    ///         }
    ///         Hex::new(&self.0).write_to(f)
    ///     }
    /// }
    ///
    /// let hash = Hash([0, 0xab, 0xcd]);
    /// assert_eq!(format!("{hash:#x}"), "0x00abcd");
    /// assert_eq!(format!("{hash:>20x}"), "00abcd");
    /// ```
    #[inline]
    pub fn write_to<W: fmt::Write + ?Sized>(&self, dst: &mut W) -> fmt::Result {
        self.write_hex(&mut WriteSink(dst), false)
    }

    /// Writes uppercase hexadecimal digits directly to `dst` without allocation
    /// or formatting flags.
    ///
    /// This is the uppercase counterpart of [`Self::write_to`], using `A`
    /// through `F` instead of `a` through `f`. Empty input returns `Ok(())`
    /// without writing to `dst`.
    ///
    /// # Errors
    ///
    /// Returns [`fmt::Error`] immediately if `dst.write_str` fails, without
    /// attempting further writes. Text already accepted by `dst` remains
    /// written.
    ///
    /// # Examples
    ///
    /// ```
    /// use faster_hex::Hex;
    ///
    /// let mut out = String::new();
    /// Hex::new(&[0, 0xab, 0xcd]).write_upper_to(&mut out)?;
    /// assert_eq!(out, "00ABCD");
    /// # Ok::<(), core::fmt::Error>(())
    /// ```
    #[inline]
    pub fn write_upper_to<W: fmt::Write + ?Sized>(&self, dst: &mut W) -> fmt::Result {
        self.write_hex(&mut WriteSink(dst), true)
    }

    fn format(&self, f: &mut fmt::Formatter<'_>, upper: bool) -> fmt::Result {
        // The usual hash/logging format has no field width. It needs neither
        // encoded-length arithmetic nor alignment/padding calculations.
        if let Some(width) = f.width() {
            return self.format_padded(f, upper, width);
        }
        if f.sign_plus() {
            f.write_str("+")?;
        }
        if f.alternate() {
            f.write_str("0x")?;
        }
        self.write_hex(f, upper)
    }

    // Padding needs more live state; keep it out of the usual hash/logging path.
    #[inline(never)]
    fn format_padded(&self, f: &mut fmt::Formatter<'_>, upper: bool, width: usize) -> fmt::Result {
        let prefix = if f.alternate() { "0x" } else { "" };
        let sign = if f.sign_plus() { "+" } else { "" };
        // Saturation is sufficient for width comparison: if the complete output
        // exceeds usize::MAX characters, no representable width adds padding.
        let len = self
            .bytes
            .len()
            .saturating_mul(2)
            .saturating_add(prefix.len())
            .saturating_add(sign.len());
        let padding = width.saturating_sub(len);
        let zero_pad = f.sign_aware_zero_pad();
        let (left, right) = if zero_pad {
            (0, 0)
        } else {
            match f.align().unwrap_or(Alignment::Right) {
                Alignment::Left => (0, padding),
                Alignment::Right => (padding, 0),
                Alignment::Center => (padding / 2, padding - padding / 2),
            }
        };
        let fill = f.fill();
        write_fill(f, fill, left)?;
        if !sign.is_empty() {
            f.write_str(sign)?;
        }
        if !prefix.is_empty() {
            f.write_str(prefix)?;
        }
        if zero_pad {
            write_fill(f, '0', padding)?;
        }

        self.write_hex(f, upper)?;
        write_fill(f, fill, right)
    }

    #[inline]
    fn write_hex<S: StrSink + ?Sized>(&self, dst: &mut S, upper: bool) -> fmt::Result {
        if self.bytes.is_empty() {
            return Ok(());
        }
        if self.bytes.len() <= 128 {
            // Hashes and short identifiers need one encode and one writer call.
            let mut buffer = [MaybeUninit::uninit(); 256];
            let text = encode(self.bytes, &mut buffer, upper)
                .expect("short input fits the fixed encoding buffer");
            return dst.write_hex_str(text);
        }
        write_long(self.bytes, dst, upper)
    }
}

// Route `Formatter` straight to its inherent `write_str` so `Display`/`LowerHex`/`UpperHex`
// avoid the non-inlined `<Formatter as fmt::Write>::write_str` forwarding thunk in libcore.
trait StrSink {
    fn write_hex_str(&mut self, text: &str) -> fmt::Result;
}

impl StrSink for fmt::Formatter<'_> {
    #[inline(always)]
    fn write_hex_str(&mut self, text: &str) -> fmt::Result {
        fmt::Formatter::write_str(self, text)
    }
}

struct WriteSink<'a, W: fmt::Write + ?Sized>(&'a mut W);

impl<W: fmt::Write + ?Sized> StrSink for WriteSink<'_, W> {
    #[inline(always)]
    fn write_hex_str(&mut self, text: &str) -> fmt::Result {
        self.0.write_str(text)
    }
}

// Keep the larger scratch space and streaming loop out of short hash calls.
#[inline(never)]
fn write_long<S: StrSink + ?Sized>(bytes: &[u8], dst: &mut S, upper: bool) -> fmt::Result {
    let mut buffer = [MaybeUninit::uninit(); 1024];
    for chunk in bytes.chunks(buffer.len() / 2) {
        // Each chunk is at most half this fixed, nonempty buffer. Its
        // encoded length cannot overflow or exceed capacity. Keep the
        // checked encoder's initialization boundary intact.
        let text =
            encode(chunk, &mut buffer, upper).expect("each chunk fits the fixed encoding buffer");
        dst.write_hex_str(text)?;
    }
    Ok(())
}

fn write_fill(f: &mut fmt::Formatter<'_>, fill: char, mut count: usize) -> fmt::Result {
    // Common integer padding needs one write per block, not per character.
    let block = match fill {
        ' ' => "                                ",
        '0' => "00000000000000000000000000000000",
        _ => {
            for _ in 0..count {
                f.write_char(fill)?;
            }
            return Ok(());
        }
    };
    while count >= block.len() {
        f.write_str(block)?;
        count -= block.len();
    }
    if count != 0 {
        f.write_str(&block[..count])?;
    }
    Ok(())
}

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.format(f, false)
    }
}

impl fmt::LowerHex for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.format(f, false)
    }
}

impl fmt::UpperHex for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.format(f, true)
    }
}

pub(crate) mod eq;
mod leading;
pub use leading::LeadingDigits;
