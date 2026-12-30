//! NFC Forum Type 2 Tag (NTAG213/215/216, MIFARE Ultralight) TLV framing and memory capacity checks.

#![forbid(unsafe_code)]

#[cfg(feature = "nsh")]
use nsh_core::element::{JsObject, PropEnum};
use serde::{Deserialize, Serialize};

use crate::error::{NfcError, Result};

/// Type 2 Tag NULL TLV tag (`0x00`, 1 byte with no length or value).
pub const TLV_NULL: u8 = 0x00;
/// Type 2 Tag Lock Control TLV tag (`0x01`).
pub const TLV_LOCK_CONTROL: u8 = 0x01;
/// Type 2 Tag Memory Control TLV tag (`0x02`).
pub const TLV_MEMORY_CONTROL: u8 = 0x02;
/// Type 2 Tag NDEF Message TLV tag (`0x03`).
pub const TLV_NDEF_MESSAGE: u8 = 0x03;
/// Type 2 Tag Proprietary TLV tag (`0xFD`).
pub const TLV_PROPRIETARY: u8 = 0xFD;
/// Type 2 Tag Terminator TLV tag (`0xFE`, 1 byte terminating the TLV stream).
pub const TLV_TERMINATOR: u8 = 0xFE;

/// Common NFC Forum Type 2 Tag IC models and their usable NDEF TLV user memory sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum Type2TagModel {
    /// NXP NTAG213 — 144 bytes user memory (36 pages × 4 bytes).
    Ntag213,
    /// NXP NTAG215 — 504 bytes user memory (126 pages × 4 bytes).
    Ntag215,
    /// NXP NTAG216 — 888 bytes user memory (222 pages × 4 bytes).
    Ntag216,
    /// NXP MIFARE Ultralight C — 144 bytes user memory.
    UltralightC,
    /// NXP MIFARE Ultralight EV1 (MF0UL11) — 48 bytes user memory.
    UltralightEv1Mf0ul11,
    /// NXP MIFARE Ultralight EV1 (MF0UL21) — 128 bytes user memory.
    UltralightEv1Mf0ul21,
}

impl Type2TagModel {
    /// Returns the usable user-memory capacity in bytes for this tag model.
    pub const fn user_memory_bytes(self) -> usize {
        match self {
            Self::Ntag213 => 144,
            Self::Ntag215 => 504,
            Self::Ntag216 => 888,
            Self::UltralightC => 144,
            Self::UltralightEv1Mf0ul11 => 48,
            Self::UltralightEv1Mf0ul21 => 128,
        }
    }

    /// Returns a human-readable model label.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Ntag213 => "NTAG213",
            Self::Ntag215 => "NTAG215",
            Self::Ntag216 => "NTAG216",
            Self::UltralightC => "MIFARE Ultralight C",
            Self::UltralightEv1Mf0ul11 => "MIFARE Ultralight EV1 (MF0UL11)",
            Self::UltralightEv1Mf0ul21 => "MIFARE Ultralight EV1 (MF0UL21)",
        }
    }
}

/// Result of verifying whether an NDEF message fits inside a Type 2 Tag's user memory after TLV framing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct TagCapacityCheck {
    /// Target Type 2 Tag IC model.
    pub tag_model: Type2TagModel,
    /// Total usable user memory in bytes.
    pub user_memory_bytes: u32,
    /// Raw NDEF message length in bytes.
    pub ndef_bytes: u32,
    /// Encoded TLV block length (`0x03` + 1-or-3-byte length + NDEF + `0xFE`) in bytes.
    pub tlv_total_bytes: u32,
    /// Remaining free bytes (`user_memory_bytes - tlv_total_bytes`; negative when overflowing).
    pub remaining_bytes: i32,
    /// `true` when the framed TLV fits within `user_memory_bytes`.
    pub fits: bool,
    /// Percentage of tag user memory consumed (`0.0..=100.0+`).
    pub utilization_percent: f64,
}

/// Computes the exact Type 2 Tag TLV byte length (`0x03` + length field + payload + `0xFE`).
pub fn type2_tlv_encoded_len(ndef_len: usize) -> Result<usize> {
    if ndef_len > 0xFFFE {
        return Err(NfcError::MalformedTlv(format!(
            "Type 2 Tag NDEF TLV length {ndef_len} exceeds 65534 bytes"
        )));
    }
    let len_field = if ndef_len < 0xFF { 1 } else { 3 };
    Ok(1 + len_field + ndef_len + 1)
}

/// Wraps raw NDEF message bytes in NFC Forum Type 2 Tag TLV framing:
/// `0x03 <1-byte or 3-byte length> <NDEF> 0xFE`.
pub fn encode_type2_tlv(ndef_bytes: &[u8]) -> Result<Vec<u8>> {
    let total_len = type2_tlv_encoded_len(ndef_bytes.len())?;
    let mut out = Vec::with_capacity(total_len);
    out.push(TLV_NDEF_MESSAGE);
    if ndef_bytes.len() < 0xFF {
        out.push(ndef_bytes.len() as u8);
    } else {
        out.push(0xFF);
        out.extend_from_slice(&(ndef_bytes.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(ndef_bytes);
    out.push(TLV_TERMINATOR);
    Ok(out)
}

/// Extracts the NDEF Message TLV (`0x03`) payload from a Type 2 Tag user-memory TLV stream,
/// skipping leading NULL (`0x00`), Lock Control (`0x01`), Memory Control (`0x02`), and
/// Proprietary (`0xFD`) TLVs and stopping cleanly at the Terminator TLV (`0xFE`).
pub fn decode_type2_tlv(tlv_bytes: &[u8]) -> Result<Vec<u8>> {
    let mut cursor = 0usize;
    while cursor < tlv_bytes.len() {
        let tag = tlv_bytes[cursor];
        cursor += 1;

        match tag {
            TLV_NULL => continue,
            TLV_TERMINATOR => break,
            TLV_NDEF_MESSAGE | TLV_LOCK_CONTROL | TLV_MEMORY_CONTROL | TLV_PROPRIETARY => {
                if cursor >= tlv_bytes.len() {
                    return Err(NfcError::MalformedTlv(format!(
                        "truncated TLV 0x{tag:02X} length field at offset {cursor}"
                    )));
                }
                let first_len = tlv_bytes[cursor];
                cursor += 1;
                let value_len = if first_len == 0xFF {
                    if tlv_bytes.len() - cursor < 2 {
                        return Err(NfcError::MalformedTlv(format!(
                            "truncated 3-byte extended TLV length for tag 0x{tag:02X}"
                        )));
                    }
                    let len = u16::from_be_bytes([tlv_bytes[cursor], tlv_bytes[cursor + 1]]);
                    cursor += 2;
                    if len == 0xFFFF {
                        return Err(NfcError::MalformedTlv(
                            "TLV extended length 0xFFFF is reserved/invalid".to_owned(),
                        ));
                    }
                    len as usize
                } else {
                    first_len as usize
                };

                if tlv_bytes.len() - cursor < value_len {
                    return Err(NfcError::MalformedTlv(format!(
                        "TLV 0x{tag:02X} declares {value_len} bytes but only {} remain",
                        tlv_bytes.len() - cursor
                    )));
                }
                let value = &tlv_bytes[cursor..cursor + value_len];
                cursor += value_len;

                if tag == TLV_NDEF_MESSAGE {
                    return Ok(value.to_vec());
                }
            },
            other => {
                return Err(NfcError::MalformedTlv(format!(
                    "unsupported Type 2 Tag TLV block type 0x{other:02X}"
                )));
            },
        }
    }

    Err(NfcError::MalformedTlv(
        "no NDEF Message TLV (0x03) found in Type 2 Tag data".to_owned(),
    ))
}

/// Checks whether an NDEF message of `ndef_bytes_len` bytes fits within `tag_model`'s user memory
/// once Type 2 Tag TLV framing (`0x03` + length + `0xFE`) is applied.
pub fn check_type2_capacity(tag_model: Type2TagModel, ndef_bytes_len: usize) -> Result<TagCapacityCheck> {
    let tlv_total = type2_tlv_encoded_len(ndef_bytes_len)?;
    let capacity = tag_model.user_memory_bytes();
    let remaining = capacity as i64 - tlv_total as i64;
    let utilization = (tlv_total as f64 / capacity as f64) * 100.0;

    Ok(TagCapacityCheck {
        tag_model,
        user_memory_bytes: capacity as u32,
        ndef_bytes: ndef_bytes_len as u32,
        tlv_total_bytes: tlv_total as u32,
        remaining_bytes: remaining.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
        fits: tlv_total <= capacity,
        utilization_percent: (utilization * 100.0).round() / 100.0,
    })
}

/// Encodes `ndef_bytes` into Type 2 Tag TLV framing and verifies it fits inside `tag_model`.
pub fn encode_type2_tlv_for_tag(tag_model: Type2TagModel, ndef_bytes: &[u8]) -> Result<Vec<u8>> {
    let check = check_type2_capacity(tag_model, ndef_bytes.len())?;
    if !check.fits {
        return Err(NfcError::CapacityExceeded {
            tag_type: tag_model.display_name().to_owned(),
            required: check.tlv_total_bytes as usize,
            capacity: check.user_memory_bytes as usize,
        });
    }
    encode_type2_tlv(ndef_bytes)
}
