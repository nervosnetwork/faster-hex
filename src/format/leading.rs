use crate::encode::{encode_prefix, encode_prefix_odd, encode_prefix_uninit};
use crate::CheckCase;
use core::fmt::{self, Alignment, Write as _};
use core::mem::MaybeUninit;

use super::{eq, Hex};

/// A borrowed view of the leading hexadecimal digits selected by [`Hex::leading_digits`].
/// Supports the same formatting flags as [`Hex`]. Use [`Self::encode_to`],
/// [`Self::encode_to_uninit`], [`Self::encode_upper_to`], or
/// [`Self::encode_upper_to_uninit`] to write its digits into a byte slice,
/// [`Self::write_to`] or [`Self::write_upper_to`] to stream raw digits into any
/// [`fmt::Write`] without formatting flags, or [`Self::eq_with_case`] to
/// compare directly against ASCII hex without a buffer.
#[derive(Clone, Copy, Debug)]
#[must_use]
pub struct LeadingDigits<'a> {
    hex: Hex<'a>,
    omit_low_nibble: bool,
}

impl<'a> Hex<'a> {
    #[inline]
    pub(super) const fn digits(self) -> LeadingDigits<'a> {
        LeadingDigits {
            hex: self,
            omit_low_nibble: false,
        }
    }

    /// Selects at most `count` leading hexadecimal digits for formatting or encoding.
    ///
    /// Each byte contributes two digits. Any count is valid, including zero.
    /// An odd count ends with the high nibble of the last selected byte. A count
    /// beyond the end shows the whole input. Only the selected bytes are encoded.
    /// Formatting width and padding apply to the visible digits. A sign or `0x`
    /// prefix does not count toward `count`.
    ///
    /// ```
    /// use faster_hex::Hex;
    /// let id = Hex::new(&[0xde, 0xad, 0xbe, 0xef, 0x12, 0x34]);
    /// assert_eq!(id.leading_digits(5).to_string(), "deadb");
    /// assert_eq!(format!("{:#X}", id.leading_digits(10)), "0xDEADBEEF12");
    /// assert_eq!(id.leading_digits(20).to_string(), "deadbeef1234");
    /// ```
    #[inline]
    pub const fn leading_digits(self, count: usize) -> LeadingDigits<'a> {
        let Some((bytes, _)) = self.bytes.split_at_checked(count.div_ceil(2)) else {
            return self.digits();
        };
        LeadingDigits {
            hex: Self::new(bytes),
            omit_low_nibble: !count.is_multiple_of(2),
        }
    }
}

impl LeadingDigits<'_> {
    /// Returns the number of hexadecimal digits selected by this view.
    ///
    /// This equals `count.min(bytes.len() * 2)` from [`Hex::leading_digits`],
    /// including odd digit counts and zero.
    ///
    /// # Examples
    ///
    /// ```
    /// use faster_hex::Hex;
    ///
    /// let hex = Hex::new(&[0xde, 0xad, 0xbe, 0xef]);
    /// assert_eq!(hex.leading_digits(0).len(), 0);
    /// assert_eq!(hex.leading_digits(7).len(), 7);
    /// assert_eq!(hex.leading_digits(20).len(), 8);
    /// ```
    #[inline]
    pub const fn len(&self) -> usize {
        self.hex.bytes.len() * 2 - self.omit_low_nibble as usize
    }

    /// Returns `true` if this view selects zero hexadecimal digits.
    ///
    /// # Examples
    ///
    /// ```
    /// use faster_hex::Hex;
    ///
    /// assert!(Hex::new(&[0xde, 0xad]).leading_digits(0).is_empty());
    /// assert!(Hex::new(&[]).leading_digits(7).is_empty());
    /// assert!(!Hex::new(&[0xde, 0xad]).leading_digits(1).is_empty());
    /// ```
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.hex.bytes.is_empty()
    }

    /// Returns whether `hex` matches the selected leading digits under `case`,
    /// without allocating or writing to a temporary buffer.
    ///
    /// The text must match the entire view. If the requested count exceeds
    /// the available digits, the view contains the whole input. Check
    /// [`Self::len`] as well when a protocol requires an exact width.
    /// No `0x` prefix, whitespace, or separators are accepted.
    ///
    /// # Security
    ///
    /// This comparison is **not** constant-time; do not use it on secrets.
    ///
    /// # Examples
    ///
    /// ```
    /// use faster_hex::{CheckCase, Hex};
    ///
    /// let prefix = Hex::new(&[0xde, 0xad, 0xbe, 0xef]).leading_digits(7);
    /// assert!(prefix.eq_with_case(b"deadbee", CheckCase::Lower));
    /// assert!(!prefix.eq_with_case(b"DEADBEE", CheckCase::Lower));
    /// assert!(prefix.eq_with_case(b"DEADBEE", CheckCase::Upper));
    /// assert!(prefix.eq_with_case(b"DeAdBeE", CheckCase::None));
    /// assert!(!prefix.eq_with_case(b"deadbeef", CheckCase::None));
    ///
    /// let n = 7;
    /// let short = Hex::new(&[0xde, 0xad]).leading_digits(n);
    /// assert!(short.eq_with_case(b"dead", CheckCase::Lower));
    /// let exact = short.len() == n && short.eq_with_case(b"dead", CheckCase::Lower);
    /// assert!(!exact);
    /// ```
    #[inline]
    pub fn eq_with_case(&self, hex: &[u8], case: CheckCase) -> bool {
        if self.len() != hex.len() {
            return false;
        }
        eq::eq_leading_bytes(self.hex.bytes, self.omit_low_nibble, hex, case)
    }

    /// Encodes the selected lowercase digits into caller-provided storage.
    /// Returns the written prefix, borrowing only `dst`. No space is needed
    /// for the unused low nibble of an odd-length prefix.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::OutputTooSmall`] if the selected digits do not fit,
    /// leaving the destination unchanged. Spare capacity is left untouched on success.
    ///
    /// ```
    /// use faster_hex::Hex;
    /// let mut dst = [0; 7];
    /// let text = Hex::new(&[0xde, 0xad, 0xbe, 0xef]).leading_digits(7).encode_to(&mut dst)?;
    /// assert_eq!(text, "deadbee");
    /// # Ok::<(), faster_hex::Error>(())
    /// ```
    #[inline]
    pub fn encode_to(self, dst: &mut [u8]) -> Result<&mut str, crate::Error> {
        self.encode_init::<false>(dst)
    }

    /// Encodes the selected lowercase digits into uninitialized caller-provided storage.
    ///
    /// This is the [`MaybeUninit`] counterpart of [`Self::encode_to`], allowing
    /// callers to encode into stack arrays such as `[MaybeUninit::uninit(); 64]`
    /// or `Vec::spare_capacity_mut()` without pre-zeroing them or writing
    /// `unsafe` code. When writing into `Vec::spare_capacity_mut()`, the
    /// returned `&mut str` is safe to use immediately while `Vec::len()`
    /// remains unchanged. Returns the initialized prefix, borrowing only `dst`.
    /// No space is needed for the unused low nibble of an odd-length prefix.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::OutputTooSmall`] if the selected digits do not fit,
    /// without writing to `dst`. Spare capacity is left untouched on success.
    ///
    /// ```
    /// use core::mem::MaybeUninit;
    /// use faster_hex::Hex;
    ///
    /// let mut dst = [MaybeUninit::uninit(); 7];
    /// let text = Hex::new(&[0xde, 0xad, 0xbe, 0xef])
    ///     .leading_digits(7)
    ///     .encode_to_uninit(&mut dst)?;
    /// assert_eq!(text, "deadbee");
    /// # Ok::<(), faster_hex::Error>(())
    /// ```
    #[inline]
    pub fn encode_to_uninit(self, dst: &mut [MaybeUninit<u8>]) -> Result<&mut str, crate::Error> {
        self.encode_uninit::<false>(dst)
    }

    /// Encodes the selected uppercase digits into caller-provided storage.
    ///
    /// This is the uppercase counterpart of [`Self::encode_to`]. Returns the
    /// written prefix, borrowing only `dst`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::OutputTooSmall`] if the selected digits do not fit,
    /// leaving the destination unchanged. Spare capacity is left untouched on success.
    ///
    /// ```
    /// use faster_hex::Hex;
    ///
    /// let mut dst = [0; 7];
    /// let text = Hex::new(&[0xde, 0xad, 0xbe, 0xef])
    ///     .leading_digits(7)
    ///     .encode_upper_to(&mut dst)?;
    /// assert_eq!(text, "DEADBEE");
    /// # Ok::<(), faster_hex::Error>(())
    /// ```
    #[inline]
    pub fn encode_upper_to(self, dst: &mut [u8]) -> Result<&mut str, crate::Error> {
        self.encode_init::<true>(dst)
    }

    /// Encodes the selected uppercase digits into uninitialized caller-provided storage.
    ///
    /// This is the uppercase counterpart of [`Self::encode_to_uninit`]. Returns
    /// the initialized prefix, borrowing only `dst`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::OutputTooSmall`] if the selected digits do not fit,
    /// without writing to `dst`. Spare capacity is left untouched on success.
    ///
    /// ```
    /// use core::mem::MaybeUninit;
    /// use faster_hex::Hex;
    ///
    /// let mut dst = [MaybeUninit::uninit(); 7];
    /// let text = Hex::new(&[0xde, 0xad, 0xbe, 0xef])
    ///     .leading_digits(7)
    ///     .encode_upper_to_uninit(&mut dst)?;
    /// assert_eq!(text, "DEADBEE");
    /// # Ok::<(), faster_hex::Error>(())
    /// ```
    #[inline]
    pub fn encode_upper_to_uninit(
        self,
        dst: &mut [MaybeUninit<u8>],
    ) -> Result<&mut str, crate::Error> {
        self.encode_uninit::<true>(dst)
    }

    #[inline]
    fn encode_init<const UPPER: bool>(self, dst: &mut [u8]) -> Result<&mut str, crate::Error> {
        // SAFETY: `MaybeUninit<u8>` has the same layout as `u8`. `encode_uninit`
        // only writes initialized ASCII bytes and never writes uninitialized values
        // into `dst`, including on error.
        let output = unsafe { core::slice::from_raw_parts_mut(dst.as_mut_ptr().cast(), dst.len()) };
        self.encode_uninit::<UPPER>(output)
    }

    #[inline]
    fn encode_uninit<const UPPER: bool>(
        self,
        dst: &mut [MaybeUninit<u8>],
    ) -> Result<&mut str, crate::Error> {
        if self.omit_low_nibble {
            encode_prefix_odd::<UPPER>(self.hex.bytes, dst)
        } else {
            encode_prefix::<UPPER>(self.hex.bytes, dst)
        }
    }

    /// Writes the selected lowercase digits directly to `dst` without
    /// allocation or formatting flags.
    ///
    /// Unlike [`Display`](fmt::Display) and [`LowerHex`](fmt::LowerHex), this
    /// writes raw hex digits through [`fmt::Write`] and ignores any
    /// [`fmt::Formatter`] flags such as `#`, `+`, width, alignment, or padding.
    /// Works for empty, odd, even, and clamped digit counts. Empty input
    /// returns `Ok(())` without writing to `dst`. For uppercase digits, use
    /// [`Self::write_upper_to`].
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
    /// Hex::new(&[0xde, 0xad, 0xbe, 0xef])
    ///     .leading_digits(7)
    ///     .write_to(&mut out)?;
    /// assert_eq!(out, "deadbee");
    /// # Ok::<(), core::fmt::Error>(())
    /// ```
    #[inline]
    pub fn write_to<W: fmt::Write + ?Sized>(&self, dst: &mut W) -> fmt::Result {
        self.write_digits::<false, _>(dst)
    }

    /// Writes the selected uppercase digits directly to `dst` without
    /// allocation or formatting flags.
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
    /// Hex::new(&[0xde, 0xad, 0xbe, 0xef])
    ///     .leading_digits(7)
    ///     .write_upper_to(&mut out)?;
    /// assert_eq!(out, "DEADBEE");
    /// # Ok::<(), core::fmt::Error>(())
    /// ```
    #[inline]
    pub fn write_upper_to<W: fmt::Write + ?Sized>(&self, dst: &mut W) -> fmt::Result {
        self.write_digits::<true, _>(dst)
    }

    #[inline]
    fn format<const UPPER: bool>(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(width) = f.width() {
            return self.format_padded::<UPPER>(f, width);
        }
        if f.sign_plus() {
            f.write_str("+")?;
        }
        if f.alternate() {
            f.write_str("0x")?;
        }
        self.write_digits::<UPPER, _>(f)
    }

    // Generic on case so callers that only format `Hex` do not pull this into rlib CGUs.
    #[inline(never)]
    fn format_padded<const UPPER: bool>(
        &self,
        f: &mut fmt::Formatter<'_>,
        width: usize,
    ) -> fmt::Result {
        let prefix = if f.alternate() { "0x" } else { "" };
        let sign = if f.sign_plus() { "+" } else { "" };
        let digits = self.len();
        let len = digits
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
        self.write_digits::<UPPER, _>(f)?;
        write_fill(f, fill, right)
    }

    #[inline]
    fn write_digits<const UPPER: bool, W: fmt::Write + ?Sized>(&self, dst: &mut W) -> fmt::Result {
        let bytes = self.hex.bytes;
        if bytes.is_empty() {
            return Ok(());
        }
        if bytes.len() <= 128 {
            let mut buffer = [MaybeUninit::uninit(); 256];
            return dst.write_str(self.encode_chunk::<UPPER>(&mut buffer));
        }
        self.write_long::<UPPER, _>(dst)
    }

    // Pass the view intact so short prefixes need no setup for the streaming path.
    #[inline(never)]
    fn write_long<const UPPER: bool, W: fmt::Write + ?Sized>(&self, dst: &mut W) -> fmt::Result {
        let mut buffer = [MaybeUninit::uninit(); 1024];
        let mut remaining = self.hex.bytes;
        while !remaining.is_empty() {
            let (chunk, tail) = remaining.split_at(remaining.len().min(buffer.len() / 2));
            let view = Self {
                hex: Hex::new(chunk),
                omit_low_nibble: self.omit_low_nibble && tail.is_empty(),
            };
            dst.write_str(view.encode_chunk::<UPPER>(&mut buffer))?;
            remaining = tail;
        }
        Ok(())
    }

    // Scratch space holds whole pairs even when the final low nibble is hidden.
    #[inline]
    fn encode_chunk<'a, const UPPER: bool>(&self, buffer: &'a mut [MaybeUninit<u8>]) -> &'a str {
        let bytes = self.hex.bytes;
        let output = &mut buffer[..bytes.len() * 2];
        // SAFETY: `output` has exactly two slots per byte. The encoder fills
        // them with ASCII, and `self.len()` omits at most the last digit.
        unsafe {
            encode_prefix_uninit::<UPPER>(bytes, output);
            core::str::from_utf8_unchecked(core::slice::from_raw_parts(
                output.as_ptr().cast(),
                self.len(),
            ))
        }
    }
}

impl fmt::Display for LeadingDigits<'_> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.format::<false>(f)
    }
}

impl fmt::LowerHex for LeadingDigits<'_> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.format::<false>(f)
    }
}

impl fmt::UpperHex for LeadingDigits<'_> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.format::<true>(f)
    }
}

#[inline]
fn write_fill(f: &mut fmt::Formatter<'_>, fill: char, mut count: usize) -> fmt::Result {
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
