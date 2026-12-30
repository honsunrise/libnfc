//! Pure-Rust ISO/IEC 7816-3 Answer To Reset (ATR) parser with PC/SC Part 3 contactless storage
//! card standard identification (MIFARE Classic/Ultralight, NTAG, DESFire, ISO 14443-4, FeliCa).

#![forbid(unsafe_code)]

#[cfg(feature = "nsh")]
use nsh_core::element::{JsObject, PropEnum};
use serde::{Deserialize, Serialize};

use crate::error::{NfcError, Result};
use crate::hex::encode_hex;

/// PC/SC Workgroup Registered Application Provider Identifier (RID) used in contactless storage
/// card ATR historical bytes (`A0 00 00 03 06`).
const PCSC_RID: [u8; 5] = [0xA0, 0x00, 0x00, 0x03, 0x06];

/// ISO/IEC 7816-3 initial byte (`TS`) bit-order and polarity convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum AtrConvention {
    /// Direct convention (`TS = 0x3B`).
    Direct,
    /// Inverse convention (`TS = 0x3F`).
    Inverse,
}

/// One indexed set of ISO/IEC 7816-3 interface bytes (`TA_i`, `TB_i`, `TC_i`, `TD_i`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct AtrInterfaceGroup {
    /// 1-based interface group index (`1`, `2`, `3`, ...).
    pub index: u16,
    /// Protocol number advertised in `TD_i`'s low nibble (`0..=15`), if `TD_i` is present.
    pub protocol: Option<u16>,
    /// Interface byte `TA_i` (`0x00..=0xFF`), if present.
    pub ta: Option<u16>,
    /// Interface byte `TB_i` (`0x00..=0xFF`), if present.
    pub tb: Option<u16>,
    /// Interface byte `TC_i` (`0x00..=0xFF`), if present.
    pub tc: Option<u16>,
    /// Interface byte `TD_i` (`0x00..=0xFF`), if present.
    pub td: Option<u16>,
}

/// Parsed ISO/IEC 7816-3 Answer To Reset (ATR) and PC/SC contactless card classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct ParsedAtr {
    /// Complete raw ATR encoded as uppercase hex.
    pub raw_hex: String,
    /// Initial character `TS` (`0x3B` or `0x3F`).
    pub ts: u16,
    /// Bit-order convention derived from `TS`.
    pub convention: AtrConvention,
    /// Format character `T0`.
    pub t0: u16,
    /// Number of historical bytes `K` (`0..=15`).
    pub historical_count: u16,
    /// Decoded `TA_i`/`TB_i`/`TC_i`/`TD_i` interface byte groups.
    pub interface_groups: Vec<AtrInterfaceGroup>,
    /// Supported transmission protocol numbers (for example `[0]`, `[1]`, `[0, 1]`).
    pub protocols: Vec<u16>,
    /// Formatted protocol labels (for example `["T=0"]`, `["T=1"]`).
    pub protocol_names: Vec<String>,
    /// Raw historical bytes `T1..TK`.
    pub historical_bytes: Vec<u8>,
    /// Historical bytes encoded as uppercase hex.
    pub historical_hex: String,
    /// Check byte `TCK`, if present.
    pub tck: Option<u16>,
    /// Whether `TCK` matches the XOR checksum of `T0..TCK`, when `TCK` is present.
    pub tck_valid: Option<bool>,
    /// `true` when historical bytes match the PC/SC Part 3 contactless storage card format (`80 4F ... A000000306`).
    pub is_pcsc_storage_card: bool,
    /// Identified contactless/smart-card standard (for example `"ISO 14443A Part 3"`, `"FeliCa"`, `"ISO 14443-4"`).
    pub card_standard: Option<String>,
    /// Identified card family or IC name (for example `"MIFARE Classic 1K"`, `"MIFARE Ultralight / NTAG"`, `"MIFARE DESFire"`).
    pub card_name: Option<String>,
}

/// Parses an ISO/IEC 7816-3 Answer To Reset (ATR) byte slice and identifies standard PC/SC
/// contactless cards when present.
pub fn parse_atr(bytes: &[u8]) -> Result<ParsedAtr> {
    if bytes.len() < 2 {
        return Err(NfcError::MalformedAtr(format!(
            "ATR must be at least 2 bytes (TS and T0); got {} byte(s)",
            bytes.len()
        )));
    }

    let ts = bytes[0];
    let convention = match ts {
        0x3B => AtrConvention::Direct,
        0x3F => AtrConvention::Inverse,
        other => {
            return Err(NfcError::MalformedAtr(format!(
                "invalid ATR initial byte TS=0x{other:02X} (expected 0x3B or 0x3F)"
            )));
        },
    };

    let t0 = bytes[1];
    let historical_count = (t0 & 0x0F) as usize;
    let mut y = (t0 >> 4) & 0x0F;
    let mut cursor = 2usize;

    let mut interface_groups = Vec::new();
    let mut protocols: Vec<u16> = Vec::new();
    let mut requires_tck = false;
    let mut group_idx = 1u16;

    while y != 0 {
        let mut ta = None;
        let mut tb = None;
        let mut tc = None;
        let mut td = None;

        if (y & 0x01) != 0 {
            if cursor >= bytes.len() {
                return Err(NfcError::MalformedAtr(format!(
                    "truncated ATR: missing TA{group_idx} at offset {cursor}"
                )));
            }
            ta = Some(u16::from(bytes[cursor]));
            cursor += 1;
        }
        if (y & 0x02) != 0 {
            if cursor >= bytes.len() {
                return Err(NfcError::MalformedAtr(format!(
                    "truncated ATR: missing TB{group_idx} at offset {cursor}"
                )));
            }
            tb = Some(u16::from(bytes[cursor]));
            cursor += 1;
        }
        if (y & 0x04) != 0 {
            if cursor >= bytes.len() {
                return Err(NfcError::MalformedAtr(format!(
                    "truncated ATR: missing TC{group_idx} at offset {cursor}"
                )));
            }
            tc = Some(u16::from(bytes[cursor]));
            cursor += 1;
        }
        let mut next_y = 0u8;
        let mut proto = None;
        if (y & 0x08) != 0 {
            if cursor >= bytes.len() {
                return Err(NfcError::MalformedAtr(format!(
                    "truncated ATR: missing TD{group_idx} at offset {cursor}"
                )));
            }
            let td_byte = bytes[cursor];
            cursor += 1;
            td = Some(u16::from(td_byte));
            next_y = (td_byte >> 4) & 0x0F;
            let p = td_byte & 0x0F;
            proto = Some(u16::from(p));
            if p != 0 {
                requires_tck = true;
            }
            if p < 15 && !protocols.contains(&u16::from(p)) {
                protocols.push(u16::from(p));
            }
        }

        interface_groups.push(AtrInterfaceGroup {
            index: group_idx,
            protocol: proto,
            ta,
            tb,
            tc,
            td,
        });
        y = next_y;
        group_idx = group_idx.saturating_add(1);
    }

    if protocols.is_empty() {
        protocols.push(0);
    }

    if bytes.len() - cursor < historical_count {
        return Err(NfcError::MalformedAtr(format!(
            "truncated ATR: expected {historical_count} historical bytes at offset {cursor}, only {} remain",
            bytes.len() - cursor
        )));
    }
    let historical_bytes = bytes[cursor..cursor + historical_count].to_vec();
    cursor += historical_count;

    let remaining = bytes.len() - cursor;
    let (tck, tck_valid) = match remaining {
        0 => {
            if requires_tck {
                return Err(NfcError::MalformedAtr(
                    "ATR advertises non-T=0 protocol(s) and is missing mandatory TCK check byte".to_owned(),
                ));
            }
            (None, None)
        },
        1 => {
            if !requires_tck {
                return Err(NfcError::MalformedAtr(
                    "ATR advertises only T=0 and must not include a trailing TCK byte".to_owned(),
                ));
            }
            let tck_byte = bytes[cursor];
            let xor = bytes[1..].iter().fold(0u8, |acc, &b| acc ^ b);
            (Some(u16::from(tck_byte)), Some(xor == 0))
        },
        extra => {
            return Err(NfcError::MalformedAtr(format!(
                "ATR contains {extra} unexpected trailing byte(s) after historical bytes"
            )));
        },
    };

    let (is_pcsc_storage_card, card_standard, card_name) =
        identify_contactless_card(&historical_bytes, &protocols);
    let protocol_names = protocols.iter().map(|p| format!("T={p}")).collect();

    Ok(ParsedAtr {
        raw_hex: encode_hex(bytes),
        ts: u16::from(ts),
        convention,
        t0: u16::from(t0),
        historical_count: historical_count as u16,
        interface_groups,
        protocols,
        protocol_names,
        historical_hex: encode_hex(&historical_bytes),
        historical_bytes,
        tck,
        tck_valid,
        is_pcsc_storage_card,
        card_standard,
        card_name,
    })
}

fn identify_contactless_card(historical: &[u8], protocols: &[u16]) -> (bool, Option<String>, Option<String>) {
    // PC/SC Part 3 Supplemental Document (Section 3.1.3.2.3.1):
    // 80 4F <len> <RID: A0 00 00 03 06> <SS: 1B> <NN: 2B> [RFU...]
    if historical.len() >= 11
        && historical[0] == 0x80
        && historical[1] == 0x4F
        && historical[3..8] == PCSC_RID
    {
        let standard_byte = historical[8];
        let name_code = u16::from_be_bytes([historical[9], historical[10]]);
        let standard = match standard_byte {
            0x03 => "ISO 14443A Part 3",
            0x04 => "ISO 14443A Part 4",
            0x05 => "ISO 14443B Part 3",
            0x06 => "ISO 14443B Part 4",
            0x07 => "Topaz / Jewel",
            0x08 => "FeliCa",
            0x0B => "ISO 15693 Part 3",
            0x0C => "ISO 15693 Part 4",
            0x11 => "FeliCa (212 kbps)",
            0x12 => "FeliCa (424 kbps)",
            _ => "PC/SC Contactless Storage Card",
        };
        let card_name = match name_code {
            0x0001 => "MIFARE Classic 1K",
            0x0002 => "MIFARE Classic 4K",
            0x0003 => "MIFARE Ultralight / NTAG",
            0x0026 => "MIFARE Mini",
            0x0030 => "Topaz and Jewel",
            0x0036 => "MIFARE Plus SL1 2K",
            0x0037 => "MIFARE Plus SL1 4K",
            0x0038 => "MIFARE Plus SL2 2K",
            0x0039 => "MIFARE Plus SL2 4K",
            0x003A => "MIFARE Ultralight C",
            0x003B => "FeliCa",
            0x0044 => "NTAG (Type 2 Tag)",
            0xF004 => "Topaz / Jewel",
            0xF011 => "FeliCa 212K",
            0xF012 => "FeliCa 424K",
            _ => match standard_byte {
                0x08 | 0x11 | 0x12 => "FeliCa",
                0x04 | 0x06 => "ISO 14443-4 Smart Card",
                _ => "PC/SC Storage Card",
            },
        };
        return (true, Some(standard.to_owned()), Some(card_name.to_owned()));
    }

    // NXP MIFARE DESFire ISO 14443-4 ATS-derived ATRs (for example 3B 81 80 01 80 80).
    if historical == [0x80] && protocols.contains(&1) {
        return (
            false,
            Some("ISO 14443-4".to_owned()),
            Some("MIFARE DESFire / ISO 14443-4 Tag".to_owned()),
        );
    }

    if protocols.contains(&1) && !historical.is_empty() && historical[0] == 0x80 {
        return (false, Some("ISO 14443-4".to_owned()), Some("ISO 14443-4 Smart Card".to_owned()));
    }

    (false, None, None)
}
