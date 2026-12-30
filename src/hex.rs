//! Hexadecimal encoding and decoding helpers for NFC frames, APDUs, and ATRs.

#![forbid(unsafe_code)]

use crate::error::{NfcError, Result};

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Encodes `bytes` into an uppercase hexadecimal string with no separators.
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_UPPER[(b >> 4) as usize] as char);
        out.push(HEX_UPPER[(b & 0x0F) as usize] as char);
    }
    out
}

/// Encodes `bytes` into a space-separated uppercase hexadecimal string (for example `"00 A4 04 00"`).
pub fn encode_hex_spaced(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(bytes.len() * 3 - 1);
    for (idx, &b) in bytes.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push(HEX_UPPER[(b >> 4) as usize] as char);
        out.push(HEX_UPPER[(b & 0x0F) as usize] as char);
    }
    out
}

/// Parses a hexadecimal string into raw bytes, ignoring ASCII whitespace, `:`, `-`, and `_` separators
/// as well as optional leading `0x` / `0X` prefixes.
pub fn decode_hex(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);

    let mut nibbles = Vec::with_capacity(stripped.len());
    for ch in stripped.chars() {
        if ch.is_ascii_whitespace() || ch == ':' || ch == '-' || ch == '_' {
            continue;
        }
        let val = ch
            .to_digit(16)
            .ok_or_else(|| NfcError::InvalidArgument(format!("invalid hex character '{ch}'")))?;
        nibbles.push(val as u8);
    }

    if !nibbles.len().is_multiple_of(2) {
        return Err(NfcError::InvalidArgument(format!(
            "hex input must contain an even number of hex digits (got {})",
            nibbles.len()
        )));
    }

    let mut out = Vec::with_capacity(nibbles.len() / 2);
    for pair in nibbles.as_chunks::<2>().0 {
        out.push((pair[0] << 4) | pair[1]);
    }
    Ok(out)
}

/// Validates that a `u16` byte parameter fits within `0x00..=0xFF`.
pub(crate) fn checked_u8(value: u16, field: &str) -> Result<u8> {
    u8::try_from(value)
        .map_err(|_| NfcError::InvalidArgument(format!("{field} must be in 0..=255 (got {value})")))
}
