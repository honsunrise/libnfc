//! Pure-Rust ISO/IEC 7816-4 Command/Response APDU codec and NFC Forum Type 4 Tag helpers
//! (NDEF Tag Application selection, file selection, `READ BINARY`, `UPDATE BINARY`, and Capability
//! Container `CC` parsing).

#![forbid(unsafe_code)]

#[cfg(feature = "nsh")]
use nsh_core::element::{JsObject, PropEnum};
use serde::{Deserialize, Serialize};

use crate::error::{NfcError, Result};
use crate::hex::{checked_u8, encode_hex};

/// NFC Forum Type 4 Tag NDEF Tag Application Identifier (AID: `D2 76 00 00 85 01 01`).
pub const NDEF_TAG_APPLICATION_AID: [u8; 7] = [0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01];
/// NFC Forum Type 4 Tag Capability Container (`CC`) file identifier (`0xE103`).
pub const CC_FILE_ID: u16 = 0xE103;
/// Default NFC Forum Type 4 Tag NDEF file identifier (`0xE104`).
pub const DEFAULT_NDEF_FILE_ID: u16 = 0xE104;

/// ISO/IEC 7816-4 Command APDU framing case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum ApduCase {
    /// Case 1: no command data (`Lc` absent) and no expected response length (`Le` absent).
    Case1,
    /// Case 2S: no command data, short `Le` (`1..=256`).
    Case2Short,
    /// Case 2E: no command data, extended `Le` (`257..=65536`).
    Case2Extended,
    /// Case 3S: short `Lc` (`1..=255`), no `Le`.
    Case3Short,
    /// Case 3E: extended `Lc` (`256..=65535`), no `Le`.
    Case3Extended,
    /// Case 4S: short `Lc` (`1..=255`) and short `Le` (`1..=256`).
    Case4Short,
    /// Case 4E: extended `Lc` and/or extended `Le`.
    Case4Extended,
}

/// ISO/IEC 7816-4 Command APDU (`CLA INS P1 P2 [Lc Data] [Le]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct CommandApdu {
    /// Instruction class byte (`0x00..=0xFF`).
    pub cla: u16,
    /// Instruction code byte (`0x00..=0xFF`).
    pub ins: u16,
    /// Instruction parameter 1 (`0x00..=0xFF`).
    pub p1: u16,
    /// Instruction parameter 2 (`0x00..=0xFF`).
    pub p2: u16,
    /// Optional command data field (`0..=65535` bytes).
    pub data: Vec<u8>,
    /// Optional maximum expected response length (`1..=65536`; `256` encodes as short `0x00`, `65536` encodes as extended `0x0000`).
    pub le: Option<u32>,
}

impl CommandApdu {
    /// Constructs a new [`CommandApdu`].
    pub fn new(cla: u8, ins: u8, p1: u8, p2: u8, data: Vec<u8>, le: Option<u32>) -> Self {
        Self {
            cla: u16::from(cla),
            ins: u16::from(ins),
            p1: u16::from(p1),
            p2: u16::from(p2),
            data,
            le,
        }
    }

    /// Classifies this command into one of the seven ISO/IEC 7816-4 APDU cases.
    pub fn apdu_case(&self) -> Result<ApduCase> {
        let _ = checked_u8(self.cla, "cla")?;
        let _ = checked_u8(self.ins, "ins")?;
        let _ = checked_u8(self.p1, "p1")?;
        let _ = checked_u8(self.p2, "p2")?;

        if self.data.len() > 65_535 {
            return Err(NfcError::MalformedApdu(format!(
                "command data length {} exceeds ISO 7816-4 extended Lc limit (65535)",
                self.data.len()
            )));
        }
        if let Some(le) = self.le
            && (le == 0 || le > 65_536)
        {
            return Err(NfcError::MalformedApdu(format!("Le must be in 1..=65536 (got {le})")));
        }

        let has_data = !self.data.is_empty();
        let extended_data = self.data.len() > 255;
        let has_le = self.le.is_some();
        let extended_le = self.le.is_some_and(|v| v > 256);

        Ok(match (has_data, has_le) {
            (false, false) => ApduCase::Case1,
            (false, true) if !extended_le => ApduCase::Case2Short,
            (false, true) => ApduCase::Case2Extended,
            (true, false) if !extended_data => ApduCase::Case3Short,
            (true, false) => ApduCase::Case3Extended,
            (true, true) if !extended_data && !extended_le => ApduCase::Case4Short,
            (true, true) => ApduCase::Case4Extended,
        })
    }

    /// Encodes this command into ISO/IEC 7816-4 wire bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode_command_apdu(self)
    }

    /// Encodes this command into an uppercase hexadecimal string.
    pub fn to_hex(&self) -> Result<String> {
        Ok(encode_hex(&self.to_bytes()?))
    }
}

/// Encodes a [`CommandApdu`] into ISO/IEC 7816-4 wire bytes covering all 4 cases (short & extended).
pub fn encode_command_apdu(cmd: &CommandApdu) -> Result<Vec<u8>> {
    let case = cmd.apdu_case()?;
    let cla = cmd.cla as u8;
    let ins = cmd.ins as u8;
    let p1 = cmd.p1 as u8;
    let p2 = cmd.p2 as u8;

    let mut out = Vec::with_capacity(9 + cmd.data.len());
    out.extend_from_slice(&[cla, ins, p1, p2]);

    match case {
        ApduCase::Case1 => {},
        ApduCase::Case2Short => {
            let le = cmd.le.expect("Case2Short has Le");
            out.push(if le == 256 { 0x00 } else { le as u8 });
        },
        ApduCase::Case2Extended => {
            let le = cmd.le.expect("Case2Extended has Le");
            out.push(0x00);
            let encoded = if le == 65_536 { 0u16 } else { le as u16 };
            out.extend_from_slice(&encoded.to_be_bytes());
        },
        ApduCase::Case3Short => {
            out.push(cmd.data.len() as u8);
            out.extend_from_slice(&cmd.data);
        },
        ApduCase::Case3Extended => {
            out.push(0x00);
            out.extend_from_slice(&(cmd.data.len() as u16).to_be_bytes());
            out.extend_from_slice(&cmd.data);
        },
        ApduCase::Case4Short => {
            let le = cmd.le.expect("Case4Short has Le");
            out.push(cmd.data.len() as u8);
            out.extend_from_slice(&cmd.data);
            out.push(if le == 256 { 0x00 } else { le as u8 });
        },
        ApduCase::Case4Extended => {
            let le = cmd.le.expect("Case4Extended has Le");
            out.push(0x00);
            out.extend_from_slice(&(cmd.data.len() as u16).to_be_bytes());
            out.extend_from_slice(&cmd.data);
            let encoded = if le == 65_536 { 0u16 } else { le as u16 };
            out.extend_from_slice(&encoded.to_be_bytes());
        },
    }

    Ok(out)
}

/// Parses an ISO/IEC 7816-4 Command APDU wire buffer (Cases 1, 2S, 2E, 3S, 3E, 4S, and 4E).
pub fn parse_command_apdu(bytes: &[u8]) -> Result<CommandApdu> {
    if bytes.len() < 4 {
        return Err(NfcError::MalformedApdu(format!(
            "Command APDU must be at least 4 bytes (got {})",
            bytes.len()
        )));
    }
    let cla = u16::from(bytes[0]);
    let ins = u16::from(bytes[1]);
    let p1 = u16::from(bytes[2]);
    let p2 = u16::from(bytes[3]);

    if bytes.len() == 4 {
        return Ok(CommandApdu {
            cla,
            ins,
            p1,
            p2,
            data: Vec::new(),
            le: None,
        });
    }

    if bytes.len() == 5 {
        let le = if bytes[4] == 0 { 256 } else { u32::from(bytes[4]) };
        return Ok(CommandApdu {
            cla,
            ins,
            p1,
            p2,
            data: Vec::new(),
            le: Some(le),
        });
    }

    let b4 = bytes[4];
    if b4 != 0x00 {
        let lc = b4 as usize;
        if bytes.len() == 5 + lc {
            return Ok(CommandApdu {
                cla,
                ins,
                p1,
                p2,
                data: bytes[5..5 + lc].to_vec(),
                le: None,
            });
        }
        if bytes.len() == 6 + lc {
            let raw_le = bytes[5 + lc];
            let le = if raw_le == 0 { 256 } else { u32::from(raw_le) };
            return Ok(CommandApdu {
                cla,
                ins,
                p1,
                p2,
                data: bytes[5..5 + lc].to_vec(),
                le: Some(le),
            });
        }
        return Err(NfcError::MalformedApdu(format!(
            "short Command APDU with Lc={lc} has invalid total length {} (expected {} or {})",
            bytes.len(),
            5 + lc,
            6 + lc
        )));
    }

    // Extended length encoding (bytes[4] == 0x00)
    if bytes.len() < 7 {
        return Err(NfcError::MalformedApdu(format!(
            "extended Command APDU starting with 0x00 must be at least 7 bytes (got {})",
            bytes.len()
        )));
    }
    if bytes.len() == 7 {
        let raw_le = u16::from_be_bytes([bytes[5], bytes[6]]);
        let le = if raw_le == 0 { 65_536 } else { u32::from(raw_le) };
        return Ok(CommandApdu {
            cla,
            ins,
            p1,
            p2,
            data: Vec::new(),
            le: Some(le),
        });
    }

    let lc = u16::from_be_bytes([bytes[5], bytes[6]]) as usize;
    if lc == 0 {
        return Err(NfcError::MalformedApdu(
            "extended Command APDU Lc cannot be zero when command data is present".to_owned(),
        ));
    }
    if bytes.len() == 7 + lc {
        return Ok(CommandApdu {
            cla,
            ins,
            p1,
            p2,
            data: bytes[7..7 + lc].to_vec(),
            le: None,
        });
    }
    if bytes.len() == 9 + lc {
        let raw_le = u16::from_be_bytes([bytes[7 + lc], bytes[8 + lc]]);
        let le = if raw_le == 0 { 65_536 } else { u32::from(raw_le) };
        return Ok(CommandApdu {
            cla,
            ins,
            p1,
            p2,
            data: bytes[7..7 + lc].to_vec(),
            le: Some(le),
        });
    }

    Err(NfcError::MalformedApdu(format!(
        "extended Command APDU with Lc={lc} has invalid total length {} (expected {} or {})",
        bytes.len(),
        7 + lc,
        9 + lc
    )))
}

/// Decoded ISO/IEC 7816-4 Response APDU (`[Data] SW1 SW2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct ResponseApdu {
    /// Response payload bytes excluding the trailing 2-byte status word.
    pub data: Vec<u8>,
    /// First status byte (`SW1`, `0x00..=0xFF`).
    pub sw1: u16,
    /// Second status byte (`SW2`, `0x00..=0xFF`).
    pub sw2: u16,
    /// Combined 16-bit big-endian status word (`(sw1 << 8) | sw2`).
    pub status_word: u16,
    /// Uppercase 4-digit hex status word (for example `"9000"`).
    pub status_hex: String,
    /// `true` when `status_word == 0x9000`.
    pub is_success: bool,
    /// Standard ISO/IEC 7816-4 description for `(sw1, sw2)`.
    pub status_description: String,
}

impl ResponseApdu {
    /// Constructs a [`ResponseApdu`] from response data and status bytes.
    pub fn new(data: Vec<u8>, sw1: u8, sw2: u8) -> Self {
        let status_word = u16::from_be_bytes([sw1, sw2]);
        Self {
            data,
            sw1: u16::from(sw1),
            sw2: u16::from(sw2),
            status_word,
            status_hex: format!("{status_word:04X}"),
            is_success: status_word == 0x9000,
            status_description: describe_status_word(sw1, sw2),
        }
    }

    /// Returns `Ok(())` if `SW1 SW2 == 9000`, otherwise returns [`NfcError::CardStatus`].
    pub fn require_success(&self) -> Result<()> {
        if self.is_success {
            return Ok(());
        }
        Err(NfcError::CardStatus {
            sw1: self.sw1 as u8,
            sw2: self.sw2 as u8,
            description: self.status_description.clone(),
        })
    }
}

/// Parses raw ISO/IEC 7816-4 Response APDU bytes (`>= 2` bytes ending with `SW1 SW2`).
pub fn parse_response_apdu(bytes: &[u8]) -> Result<ResponseApdu> {
    if bytes.len() < 2 {
        return Err(NfcError::MalformedApdu(format!(
            "Response APDU must be at least 2 bytes (got {})",
            bytes.len()
        )));
    }
    let split = bytes.len() - 2;
    Ok(ResponseApdu::new(bytes[..split].to_vec(), bytes[split], bytes[split + 1]))
}

/// Returns a standard ISO/IEC 7816-4 human-readable description for a `(sw1, sw2)` status word.
pub fn describe_status_word(sw1: u8, sw2: u8) -> String {
    match (sw1, sw2) {
        (0x90, 0x00) => "Normal processing (Success)".to_owned(),
        (0x61, n) => format!("Normal processing: {n} response byte(s) still available (GET RESPONSE)"),
        (0x62, 0x00) => "Warning: state of non-volatile memory unchanged".to_owned(),
        (0x62, 0x81) => "Warning: part of returned data may be corrupted".to_owned(),
        (0x62, 0x82) => "Warning: end of file or record reached before reading Ne bytes".to_owned(),
        (0x62, 0x83) => "Warning: selected file deactivated".to_owned(),
        (0x62, 0x84) => "Warning: file control information not formatted properly".to_owned(),
        (0x62, 0x85) => "Warning: selected file in termination state".to_owned(),
        (0x63, 0x00) => {
            "Warning: state of non-volatile memory changed (authentication/verification failed)".to_owned()
        },
        (0x63, 0x81) => "Warning: file filled up by the last write".to_owned(),
        (0x63, x) if (x & 0xF0) == 0xC0 => {
            format!("Warning: verification failed, {} retry attempt(s) remaining", x & 0x0F)
        },
        (0x64, 0x00) => "Execution error: state of non-volatile memory unchanged".to_owned(),
        (0x65, 0x00) => "Execution error: state of non-volatile memory changed".to_owned(),
        (0x65, 0x81) => "Execution error: memory failure".to_owned(),
        (0x67, 0x00) => "Wrong length (Lc or Le invalid)".to_owned(),
        (0x68, 0x00) => "Functions in CLA not supported".to_owned(),
        (0x68, 0x81) => "Logical channel not supported".to_owned(),
        (0x68, 0x82) => "Secure messaging not supported".to_owned(),
        (0x68, 0x83) => "Last command of the chain expected".to_owned(),
        (0x68, 0x84) => "Command chaining not supported".to_owned(),
        (0x69, 0x00) => "Command not allowed".to_owned(),
        (0x69, 0x81) => "Command incompatible with file structure".to_owned(),
        (0x69, 0x82) => "Security status not satisfied".to_owned(),
        (0x69, 0x83) => "Authentication method blocked".to_owned(),
        (0x69, 0x84) => "Reference data not usable".to_owned(),
        (0x69, 0x85) => "Conditions of use not satisfied".to_owned(),
        (0x69, 0x86) => "Command not allowed (no current EF)".to_owned(),
        (0x69, 0x87) => "Expected secure messaging data objects missing".to_owned(),
        (0x69, 0x88) => "Incorrect secure messaging data objects".to_owned(),
        (0x6A, 0x00) => "Wrong parameters P1-P2".to_owned(),
        (0x6A, 0x80) => "Incorrect parameters in command data field".to_owned(),
        (0x6A, 0x81) => "Function not supported".to_owned(),
        (0x6A, 0x82) => "File or application not found".to_owned(),
        (0x6A, 0x83) => "Record not found".to_owned(),
        (0x6A, 0x84) => "Not enough memory space in the file".to_owned(),
        (0x6A, 0x85) => "Nc inconsistent with TLV structure".to_owned(),
        (0x6A, 0x86) => "Incorrect parameters P1-P2".to_owned(),
        (0x6A, 0x87) => "Nc inconsistent with parameters P1-P2".to_owned(),
        (0x6A, 0x88) => "Referenced data or reference data not found".to_owned(),
        (0x6A, 0x89) => "File already exists".to_owned(),
        (0x6A, 0x8A) => "DF name already exists".to_owned(),
        (0x6B, 0x00) => "Wrong parameters P1-P2 (offset outside EF)".to_owned(),
        (0x6C, exact) => format!("Wrong Le field: exact length is {exact} byte(s)"),
        (0x6D, 0x00) => "Instruction code not supported or invalid".to_owned(),
        (0x6E, 0x00) => "Class not supported".to_owned(),
        (0x6F, 0x00) => "No precise diagnosis".to_owned(),
        (s1, s2) => format!("Unrecognized ISO 7816-4 status word 0x{s1:02X}{s2:02X}"),
    }
}

/// Builds the NFC Forum Type 4 Tag `SELECT NDEF Tag Application` Command APDU
/// (`00 A4 04 00 07 D2760000850101 00`).
pub fn select_ndef_application() -> CommandApdu {
    CommandApdu::new(0x00, 0xA4, 0x04, 0x00, NDEF_TAG_APPLICATION_AID.to_vec(), Some(256))
}

/// Builds an ISO/IEC 7816-4 `SELECT FILE` by 16-bit File Identifier Command APDU
/// (`00 A4 00 0C 02 <hi> <lo>`, for example `0xE103` for CC or `0xE104` for NDEF).
pub fn select_file(file_id: u16) -> CommandApdu {
    CommandApdu::new(0x00, 0xA4, 0x00, 0x0C, file_id.to_be_bytes().to_vec(), None)
}

/// Builds an ISO/IEC 7816-4 `READ BINARY` Command APDU (`00 B0 <off_hi> <off_lo> <Le>`).
///
/// Offset must be `<= 0x7FFF` (bit 15 clear per ISO 7816-4 non-SFI `READ BINARY`), and
/// `length` must be in `1..=65536`.
pub fn read_binary(offset: u16, length: u32) -> Result<CommandApdu> {
    if (offset & 0x8000) != 0 {
        return Err(NfcError::InvalidArgument(format!(
            "READ BINARY offset 0x{offset:04X} must have bit 15 clear (<= 0x7FFF)"
        )));
    }
    if length == 0 || length > 65_536 {
        return Err(NfcError::InvalidArgument(format!(
            "READ BINARY length must be in 1..=65536 (got {length})"
        )));
    }
    let [p1, p2] = offset.to_be_bytes();
    Ok(CommandApdu::new(0x00, 0xB0, p1, p2, Vec::new(), Some(length)))
}

/// Builds an ISO/IEC 7816-4 `UPDATE BINARY` Command APDU (`00 D6 <off_hi> <off_lo> <Lc> <data>`).
pub fn update_binary(offset: u16, data: Vec<u8>) -> Result<CommandApdu> {
    if (offset & 0x8000) != 0 {
        return Err(NfcError::InvalidArgument(format!(
            "UPDATE BINARY offset 0x{offset:04X} must have bit 15 clear (<= 0x7FFF)"
        )));
    }
    if data.is_empty() || data.len() > 65_535 {
        return Err(NfcError::InvalidArgument(format!(
            "UPDATE BINARY data length must be in 1..=65535 (got {})",
            data.len()
        )));
    }
    let [p1, p2] = offset.to_be_bytes();
    Ok(CommandApdu::new(0x00, 0xD6, p1, p2, data, None))
}

/// Builds an ISO/IEC 7816-4 `GET RESPONSE` Command APDU (`00 C0 00 00 <Le>`).
pub fn get_response(length: u32) -> Result<CommandApdu> {
    if length == 0 || length > 256 {
        return Err(NfcError::InvalidArgument(format!(
            "GET RESPONSE length must be in 1..=256 (got {length})"
        )));
    }
    Ok(CommandApdu::new(0x00, 0xC0, 0x00, 0x00, Vec::new(), Some(length)))
}

/// Parsed NFC Forum Type 4 Tag Capability Container (`CC`, file ID `E103`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct CapabilityContainer {
    /// Total length of the Capability Container in bytes (`>= 15`).
    pub cc_length: u16,
    /// Mapping version major nibble (for example `2` for `"2.0"`).
    pub mapping_version_major: u16,
    /// Mapping version minor nibble (for example `0` for `"2.0"`).
    pub mapping_version_minor: u16,
    /// Formatted mapping version string (for example `"2.0"`).
    pub mapping_version: String,
    /// Maximum number of bytes that can be read in a single `READ BINARY` response (`MLe`, `>= 15`).
    pub mle: u16,
    /// Maximum number of bytes that can be written in a single `UPDATE BINARY` command (`MLc`, `>= 1`).
    pub mlc: u16,
    /// Elementary File ID of the NDEF file (typically `0xE104`).
    pub ndef_file_id: u16,
    /// Uppercase 4-digit hex NDEF file ID (for example `"E104"`).
    pub ndef_file_id_hex: String,
    /// Maximum NDEF file size in bytes (including the 2-byte NLEN prefix, `>= 5`).
    pub max_ndef_size: u16,
    /// Raw read access security condition byte (`0x00` = granted without security).
    pub read_access: u16,
    /// Human-readable read access policy (`"free"`, `"proprietary"`, `"rfu"`).
    pub read_access_label: String,
    /// Raw write access security condition byte (`0x00` = free, `0xFF` = read-only).
    pub write_access: u16,
    /// Human-readable write access policy (`"free"`, `"read-only"`, `"proprietary"`, `"rfu"`).
    pub write_access_label: String,
    /// `true` when `read_access == 0x00`.
    pub is_read_allowed: bool,
    /// `true` when `write_access == 0x00`.
    pub is_write_allowed: bool,
}

fn describe_read_access(code: u8) -> &'static str {
    match code {
        0x00 => "free",
        0x80..=0xFE => "proprietary",
        _ => "rfu",
    }
}

fn describe_write_access(code: u8) -> &'static str {
    match code {
        0x00 => "free",
        0xFF => "read-only",
        0x80..=0xFE => "proprietary",
        _ => "rfu",
    }
}

/// Parses an NFC Forum Type 4 Tag Capability Container (`CC`) file binary payload.
pub fn parse_capability_container(bytes: &[u8]) -> Result<CapabilityContainer> {
    if bytes.len() < 15 {
        return Err(NfcError::MalformedCapabilityContainer(format!(
            "Capability Container must be at least 15 bytes (got {})",
            bytes.len()
        )));
    }
    let cc_length = u16::from_be_bytes([bytes[0], bytes[1]]);
    if cc_length < 15 || (cc_length as usize) > bytes.len() {
        return Err(NfcError::MalformedCapabilityContainer(format!(
            "invalid CCLEN {cc_length} for buffer of {} bytes",
            bytes.len()
        )));
    }

    let version_byte = bytes[2];
    let major = u16::from((version_byte >> 4) & 0x0F);
    let minor = u16::from(version_byte & 0x0F);
    let mle = u16::from_be_bytes([bytes[3], bytes[4]]);
    let mlc = u16::from_be_bytes([bytes[5], bytes[6]]);

    if mle < 0x000F {
        return Err(NfcError::MalformedCapabilityContainer(format!(
            "CC MLe ({mle}) must be at least 15 bytes"
        )));
    }
    if mlc < 0x0001 {
        return Err(NfcError::MalformedCapabilityContainer(
            "CC MLc must be at least 1 byte".to_owned(),
        ));
    }

    let cc_slice = &bytes[..cc_length as usize];
    let mut cursor = 7usize;
    let mut ndef_control: Option<(u16, u16, u8, u8)> = None;

    while cursor < cc_slice.len() {
        if cc_slice.len() - cursor < 2 {
            return Err(NfcError::MalformedCapabilityContainer(format!(
                "truncated File Control TLV header at offset {cursor}"
            )));
        }
        let tlv_type = cc_slice[cursor];
        let tlv_len = cc_slice[cursor + 1] as usize;
        cursor += 2;
        if cc_slice.len() - cursor < tlv_len {
            return Err(NfcError::MalformedCapabilityContainer(format!(
                "truncated File Control TLV 0x{tlv_type:02X} value at offset {cursor}"
            )));
        }
        let val = &cc_slice[cursor..cursor + tlv_len];
        cursor += tlv_len;

        if tlv_type == 0x04 {
            if tlv_len != 6 {
                return Err(NfcError::MalformedCapabilityContainer(format!(
                    "NDEF File Control TLV (0x04) must have length 6 (got {tlv_len})"
                )));
            }
            let file_id = u16::from_be_bytes([val[0], val[1]]);
            if matches!(file_id, 0x0000 | 0xE102 | 0xE103 | 0x3F00 | 0x3FFF | 0xFFFF) {
                return Err(NfcError::MalformedCapabilityContainer(format!(
                    "NDEF File ID 0x{file_id:04X} is reserved by NFC Forum Type 4 Tag specification"
                )));
            }
            let max_size = u16::from_be_bytes([val[2], val[3]]);
            if max_size < 5 {
                return Err(NfcError::MalformedCapabilityContainer(format!(
                    "NDEF max file size {max_size} must be at least 5 bytes"
                )));
            }
            ndef_control = Some((file_id, max_size, val[4], val[5]));
            break;
        }
    }

    let (ndef_file_id, max_ndef_size, read_access, write_access) = ndef_control.ok_or_else(|| {
        NfcError::MalformedCapabilityContainer(
            "Capability Container is missing NDEF File Control TLV (0x04)".to_owned(),
        )
    })?;

    Ok(CapabilityContainer {
        cc_length,
        mapping_version_major: major,
        mapping_version_minor: minor,
        mapping_version: format!("{major}.{minor}"),
        mle,
        mlc,
        ndef_file_id,
        ndef_file_id_hex: format!("{ndef_file_id:04X}"),
        max_ndef_size,
        read_access: u16::from(read_access),
        read_access_label: describe_read_access(read_access).to_owned(),
        write_access: u16::from(write_access),
        write_access_label: describe_write_access(write_access).to_owned(),
        is_read_allowed: read_access == 0x00,
        is_write_allowed: write_access == 0x00,
    })
}
