//! High-level NFC Forum Record Type Definition (RTD), Wi-Fi WSC, Bluetooth OOB, vCard, MIME,
//! Android Application Record (AAR), and External Type record builders and decoders.

#![forbid(unsafe_code)]

#[cfg(feature = "nsh")]
use nsh_core::element::{JsObject, PropEnum};
use serde::{Deserialize, Serialize};

use crate::error::{NfcError, Result};
use crate::hex::{decode_hex, encode_hex};
use crate::ndef::{NdefRecord, Tnf, decode_ndef_message, encode_ndef_message};

/// Complete NFC Forum URI Record Type Definition (RTD 1.0) identifier prefix table (`0x00..=0x23`).
pub const URI_PREFIXES: [&str; 36] = [
    "",                           // 0x00
    "http://www.",                // 0x01
    "https://www.",               // 0x02
    "http://",                    // 0x03
    "https://",                   // 0x04
    "tel:",                       // 0x05
    "mailto:",                    // 0x06
    "ftp://anonymous:anonymous@", // 0x07
    "ftp://ftp.",                 // 0x08
    "ftps://",                    // 0x09
    "sftp://",                    // 0x0A
    "smb://",                     // 0x0B
    "nfs://",                     // 0x0C
    "ftp://",                     // 0x0D
    "dav://",                     // 0x0E
    "news:",                      // 0x0F
    "telnet://",                  // 0x10
    "imap:",                      // 0x11
    "rtsp://",                    // 0x12
    "urn:",                       // 0x13
    "pop:",                       // 0x14
    "sip:",                       // 0x15
    "sips:",                      // 0x16
    "tftp:",                      // 0x17
    "btspp://",                   // 0x18
    "btl2cap://",                 // 0x19
    "btgoep://",                  // 0x1A
    "tcpobex://",                 // 0x1B
    "irdaobex://",                // 0x1C
    "file://",                    // 0x1D
    "urn:epc:id:",                // 0x1E
    "urn:epc:tag:",               // 0x1F
    "urn:epc:pat:",               // 0x20
    "urn:epc:raw:",               // 0x21
    "urn:epc:",                   // 0x22
    "urn:nfc:",                   // 0x23
];

/// MIME type for Wi-Fi Simple Configuration (WSC) NDEF records.
pub const MIME_WIFI_WSC: &str = "application/vnd.wfa.wsc";
/// MIME type for Bluetooth Out-Of-Band (OOB) Handover NDEF records.
pub const MIME_BLUETOOTH_OOB: &str = "application/vnd.bluetooth.ep.oob";
/// MIME type for vCard NDEF records.
pub const MIME_VCARD: &str = "text/vcard";
/// External type name for Android Application Records (AAR).
pub const EXTERNAL_AAR_TYPE: &str = "android.com:pkg";

/// Decoded NFC Forum URI (`U`) record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct UriRecord {
    /// Full reconstructed URI string.
    pub uri: String,
    /// NFC Forum URI identifier code (`0x00..=0x23`).
    pub prefix_code: u16,
    /// Expanded prefix string for `prefix_code`.
    pub prefix: String,
}

/// Character encoding used inside an NFC Forum Text (`T`) record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum TextEncoding {
    /// UTF-8 encoding (`status & 0x80 == 0`).
    #[default]
    Utf8,
    /// UTF-16 encoding (`status & 0x80 != 0`).
    Utf16,
}

/// Decoded or input NFC Forum Text (`T`) record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct TextRecord {
    /// Decoded text body.
    pub text: String,
    /// IANA language code (for example `"en"`, `"en-US"`, `"ja"`).
    pub language: String,
    /// Wire character encoding (`utf8` or `utf16`).
    pub encoding: TextEncoding,
}

/// Recommended action for an NFC Forum Smart Poster (`Sp`) record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum SmartPosterAction {
    /// `0x00` — Execute the action immediately (for example open URL or dial number).
    DoAction,
    /// `0x01` — Save the target for later use.
    SaveForLater,
    /// `0x02` — Open the target for editing.
    OpenForEditing,
}

impl SmartPosterAction {
    /// Encodes the action to its 1-byte RTD wire value.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::DoAction => 0x00,
            Self::SaveForLater => 0x01,
            Self::OpenForEditing => 0x02,
        }
    }

    /// Decodes a 1-byte Smart Poster action wire code.
    pub fn from_u8(code: u8) -> Result<Self> {
        match code {
            0x00 => Ok(Self::DoAction),
            0x01 => Ok(Self::SaveForLater),
            0x02 => Ok(Self::OpenForEditing),
            other => Err(NfcError::MalformedNdef(format!(
                "unknown Smart Poster action code 0x{other:02X}"
            ))),
        }
    }
}

/// NFC Forum Smart Poster (`Sp`) record payload containing nested NDEF records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct SmartPosterRecord {
    /// Mandatory target URI.
    pub uri: String,
    /// Zero or more localized title records.
    pub titles: Vec<TextRecord>,
    /// Optional recommended action (`act` sub-record).
    pub action: Option<SmartPosterAction>,
    /// Optional target resource size in bytes (`s` sub-record).
    pub size: Option<u32>,
    /// Optional target MIME type (`t` sub-record).
    pub mime_type: Option<String>,
}

/// Wi-Fi Simple Configuration (WSC) authentication type (`0x1003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum WifiAuthType {
    /// Open network (`0x0001`).
    Open,
    /// WPA-Personal (`0x0002`).
    WpaPersonal,
    /// Shared WEP (`0x0004`).
    Shared,
    /// WPA-Enterprise (`0x0008`).
    WpaEnterprise,
    /// WPA2-Enterprise (`0x0010`).
    Wpa2Enterprise,
    /// WPA2-Personal (`0x0020`).
    Wpa2Personal,
    /// WPA3-SAE (`0x0040`).
    Wpa3Sae,
}

impl WifiAuthType {
    /// Returns the 16-bit WSC authentication bitmask.
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::Open => 0x0001,
            Self::WpaPersonal => 0x0002,
            Self::Shared => 0x0004,
            Self::WpaEnterprise => 0x0008,
            Self::Wpa2Enterprise => 0x0010,
            Self::Wpa2Personal => 0x0020,
            Self::Wpa3Sae => 0x0040,
        }
    }

    /// Parses a 16-bit WSC authentication bitmask, prioritizing the strongest advertised method
    /// when a credential combines multiple flags (for example WPA-Personal | WPA2-Personal).
    pub fn from_u16(mask: u16) -> Result<Self> {
        if (mask & 0x0040) != 0 {
            Ok(Self::Wpa3Sae)
        } else if (mask & 0x0020) != 0 {
            Ok(Self::Wpa2Personal)
        } else if (mask & 0x0010) != 0 {
            Ok(Self::Wpa2Enterprise)
        } else if (mask & 0x0008) != 0 {
            Ok(Self::WpaEnterprise)
        } else if (mask & 0x0002) != 0 {
            Ok(Self::WpaPersonal)
        } else if (mask & 0x0004) != 0 {
            Ok(Self::Shared)
        } else if (mask & 0x0001) != 0 {
            Ok(Self::Open)
        } else {
            Err(NfcError::MalformedNdef(format!(
                "unsupported WSC authentication type mask 0x{mask:04X}"
            )))
        }
    }
}

/// Wi-Fi Simple Configuration (WSC) encryption type (`0x100F`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum WifiEncryptionType {
    /// No encryption (`0x0001`).
    None,
    /// WEP (`0x0002`).
    Wep,
    /// TKIP (`0x0004`).
    Tkip,
    /// AES / CCMP (`0x0008`).
    Aes,
}

impl WifiEncryptionType {
    /// Returns the 16-bit WSC encryption bitmask.
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::None => 0x0001,
            Self::Wep => 0x0002,
            Self::Tkip => 0x0004,
            Self::Aes => 0x0008,
        }
    }

    /// Parses a 16-bit WSC encryption bitmask, prioritizing the strongest advertised cipher
    /// when a credential combines TKIP and AES.
    pub fn from_u16(mask: u16) -> Result<Self> {
        if (mask & 0x0008) != 0 {
            Ok(Self::Aes)
        } else if (mask & 0x0004) != 0 {
            Ok(Self::Tkip)
        } else if (mask & 0x0002) != 0 {
            Ok(Self::Wep)
        } else if (mask & 0x0001) != 0 {
            Ok(Self::None)
        } else {
            Err(NfcError::MalformedNdef(format!(
                "unsupported WSC encryption type mask 0x{mask:04X}"
            )))
        }
    }
}

/// Wi-Fi Simple Configuration (`application/vnd.wfa.wsc`) credential payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct WifiConfig {
    /// Network SSID (1..=32 UTF-8 bytes).
    pub ssid: String,
    /// Authentication mode (`open`, `wpa-personal`, `wpa2-personal`, `wpa2-enterprise`, `wpa3-sae`, etc.).
    pub auth_type: WifiAuthType,
    /// Encryption cipher (`none`, `wep`, `tkip`, `aes`).
    pub encryption_type: WifiEncryptionType,
    /// Optional passphrase or pre-shared key (0..=64 bytes).
    pub network_key: Option<String>,
    /// Optional MAC address (`"AA:BB:CC:DD:EE:FF"`; defaults to broadcast `"FF:FF:FF:FF:FF:FF"`).
    pub mac_address: Option<String>,
    /// Optional WSC network index (defaults to `1`).
    pub network_index: Option<u16>,
}

/// Bluetooth Out-Of-Band (`application/vnd.bluetooth.ep.oob`) handover payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct BluetoothOobRecord {
    /// Bluetooth device address in standard big-endian notation (for example `"01:23:45:67:89:AB"`).
    pub mac_address: String,
    /// Optional Bluetooth local device name (EIR AD type `0x09` / `0x08`).
    pub device_name: Option<String>,
    /// Optional 3-byte Class of Device as 6 uppercase hex digits (EIR AD type `0x0D`).
    pub class_of_device: Option<String>,
    /// Optional 16-byte Simple Pairing Hash C as 32 uppercase hex digits (EIR AD type `0x0E`).
    pub simple_pairing_hash: Option<String>,
    /// Optional 16-byte Simple Pairing Randomizer R as 32 uppercase hex digits (EIR AD type `0x0F`).
    pub simple_pairing_randomizer: Option<String>,
}

/// Structured vCard (`text/vcard`) NDEF record representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct VCardRecord {
    /// Formatted contact name (`FN`).
    pub full_name: String,
    /// Optional organization (`ORG`).
    pub organization: Option<String>,
    /// Optional job title (`TITLE`).
    pub title: Option<String>,
    /// Optional phone number (`TEL`).
    pub phone: Option<String>,
    /// Optional email address (`EMAIL`).
    pub email: Option<String>,
    /// Optional website URL (`URL`).
    pub url: Option<String>,
    /// Full raw vCard text (when decoded or explicitly supplied).
    pub raw_vcard: Option<String>,
}

/// High-level semantic classification of a decoded [`NdefRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct DecodedRecordSummary {
    /// Semantic kind (`"uri"`, `"text"`, `"smart-poster"`, `"wifi"`, `"bluetooth-oob"`, `"vcard"`, `"aar"`, `"mime"`, `"external"`, `"absolute-uri"`, `"empty"`, `"unknown"`).
    pub kind: String,
    /// Wire Type Name Format.
    pub tnf: Tnf,
    /// UTF-8 record type string (lossy if non-UTF-8).
    pub type_name: String,
    /// Payload length in bytes.
    pub payload_len: u32,
    /// Human-readable one-line summary of the record content.
    pub summary: String,
    /// Uppercase hexadecimal payload bytes.
    pub payload_hex: String,
    /// Decoded URI record when `kind == "uri"`.
    pub uri: Option<UriRecord>,
    /// Decoded Text record when `kind == "text"`.
    pub text: Option<TextRecord>,
    /// Decoded Smart Poster record when `kind == "smart-poster"`.
    pub smart_poster: Option<SmartPosterRecord>,
    /// Decoded Wi-Fi WSC credential when `kind == "wifi"`.
    pub wifi: Option<WifiConfig>,
    /// Decoded Bluetooth OOB handover data when `kind == "bluetooth-oob"`.
    pub bluetooth_oob: Option<BluetoothOobRecord>,
    /// Decoded vCard contact when `kind == "vcard"`.
    pub vcard: Option<VCardRecord>,
    /// Android package name when `kind == "aar"`.
    pub aar_package: Option<String>,
}

/// Builds an NFC Forum URI (`U`) record using longest-matching prefix compression across all 36
/// NFC Forum URI identifier codes (`0x00..=0x23`).
pub fn build_uri_record(uri: &str) -> Result<NdefRecord> {
    if uri.is_empty() {
        return Err(NfcError::InvalidArgument("URI must not be empty".to_owned()));
    }

    let mut best_code: u8 = 0x00;
    let mut best_len: usize = 0;
    for (idx, prefix) in URI_PREFIXES.iter().enumerate().skip(1) {
        if uri.starts_with(prefix) && prefix.len() > best_len {
            best_code = idx as u8;
            best_len = prefix.len();
        }
    }

    let remainder = &uri[best_len..];
    let mut payload = Vec::with_capacity(1 + remainder.len());
    payload.push(best_code);
    payload.extend_from_slice(remainder.as_bytes());
    Ok(NdefRecord::new(Tnf::WellKnown, b"U".to_vec(), None, payload))
}

/// Decodes an NFC Forum URI (`U`) record.
pub fn decode_uri_record(record: &NdefRecord) -> Result<UriRecord> {
    if record.tnf != Tnf::WellKnown || record.record_type != b"U" {
        return Err(NfcError::MalformedNdef("expected Well-Known URI ('U') NDEF record".to_owned()));
    }
    let (&code, rest) = record.payload.split_first().ok_or_else(|| {
        NfcError::MalformedNdef("URI record payload is missing identifier code byte".to_owned())
    })?;
    let prefix = *URI_PREFIXES.get(code as usize).ok_or_else(|| {
        NfcError::MalformedNdef(format!("URI identifier code 0x{code:02X} is reserved/unknown (max 0x23)"))
    })?;
    let remainder = std::str::from_utf8(rest)
        .map_err(|err| NfcError::MalformedNdef(format!("URI payload is not valid UTF-8: {err}")))?;
    let mut uri = String::with_capacity(prefix.len() + remainder.len());
    uri.push_str(prefix);
    uri.push_str(remainder);
    Ok(UriRecord {
        uri,
        prefix_code: u16::from(code),
        prefix: prefix.to_owned(),
    })
}

/// Builds an NFC Forum Text (`T`) record with the specified IANA language code and UTF-8/UTF-16 encoding.
pub fn build_text_record(text: &str, language: &str, encoding: TextEncoding) -> Result<NdefRecord> {
    if language.is_empty() || language.len() > 63 || !language.is_ascii() {
        return Err(NfcError::InvalidArgument(
            "Text record language code must be 1..=63 US-ASCII characters (e.g. \"en\")".to_owned(),
        ));
    }

    let status_byte = match encoding {
        TextEncoding::Utf8 => language.len() as u8,
        TextEncoding::Utf16 => 0x80 | (language.len() as u8),
    };

    let mut payload = Vec::with_capacity(1 + language.len() + text.len() * 2 + 2);
    payload.push(status_byte);
    payload.extend_from_slice(language.as_bytes());
    match encoding {
        TextEncoding::Utf8 => payload.extend_from_slice(text.as_bytes()),
        TextEncoding::Utf16 => {
            // NFC Forum Text RTD 1.0 recommends explicit BOM for UTF-16 payloads.
            payload.extend_from_slice(&[0xFE, 0xFF]);
            for unit in text.encode_utf16() {
                payload.extend_from_slice(&unit.to_be_bytes());
            }
        },
    }

    Ok(NdefRecord::new(Tnf::WellKnown, b"T".to_vec(), None, payload))
}

/// Decodes an NFC Forum Text (`T`) record (supporting UTF-8 and UTF-16BE/UTF-16LE with or without BOM).
pub fn decode_text_record(record: &NdefRecord) -> Result<TextRecord> {
    if record.tnf != Tnf::WellKnown || record.record_type != b"T" {
        return Err(NfcError::MalformedNdef("expected Well-Known Text ('T') NDEF record".to_owned()));
    }
    let (&status, rest) = record
        .payload
        .split_first()
        .ok_or_else(|| NfcError::MalformedNdef("Text record payload is missing status byte".to_owned()))?;
    if (status & 0x40) != 0 {
        return Err(NfcError::MalformedNdef(
            "Text record status byte RFU bit 6 must be 0".to_owned(),
        ));
    }
    let encoding = if (status & 0x80) != 0 {
        TextEncoding::Utf16
    } else {
        TextEncoding::Utf8
    };
    let lang_len = (status & 0x3F) as usize;
    if lang_len == 0 || rest.len() < lang_len {
        return Err(NfcError::MalformedNdef(format!(
            "Text record language length {lang_len} is invalid for payload length {}",
            record.payload.len()
        )));
    }
    let (lang_bytes, text_bytes) = rest.split_at(lang_len);
    if !lang_bytes.is_ascii() {
        return Err(NfcError::MalformedNdef("Text record language code must be US-ASCII".to_owned()));
    }
    let language = std::str::from_utf8(lang_bytes)
        .expect("validated ASCII")
        .to_owned();

    let text = match encoding {
        TextEncoding::Utf8 => std::str::from_utf8(text_bytes)
            .map_err(|err| NfcError::MalformedNdef(format!("invalid UTF-8 text payload: {err}")))?
            .to_owned(),
        TextEncoding::Utf16 => decode_utf16_bytes(text_bytes)?,
    };

    Ok(TextRecord {
        text,
        language,
        encoding,
    })
}

fn decode_utf16_bytes(bytes: &[u8]) -> Result<String> {
    if !bytes.len().is_multiple_of(2) {
        return Err(NfcError::MalformedNdef("UTF-16 text payload has odd byte length".to_owned()));
    }
    let (little_endian, body) = if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        (true, rest)
    } else if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        (false, rest)
    } else {
        // NFC Forum Text RTD 1.0 defaults to UTF-16BE when no BOM is present.
        (false, bytes)
    };

    let mut units = Vec::with_capacity(body.len() / 2);
    for pair in body.as_chunks::<2>().0 {
        let unit = if little_endian {
            u16::from_le_bytes([pair[0], pair[1]])
        } else {
            u16::from_be_bytes([pair[0], pair[1]])
        };
        units.push(unit);
    }
    String::from_utf16(&units)
        .map_err(|err| NfcError::MalformedNdef(format!("invalid UTF-16 text payload: {err}")))
}

/// Builds an NFC Forum Smart Poster (`Sp`) record with nested URI, localized titles, action, size,
/// and MIME type sub-records.
pub fn build_smart_poster_record(poster: &SmartPosterRecord) -> Result<NdefRecord> {
    let mut nested = Vec::new();
    nested.push(build_uri_record(&poster.uri)?);

    for title in &poster.titles {
        nested.push(build_text_record(&title.text, &title.language, title.encoding)?);
    }
    if let Some(action) = poster.action {
        nested.push(NdefRecord::new(Tnf::WellKnown, b"act".to_vec(), None, vec![action.as_u8()]));
    }
    if let Some(size) = poster.size {
        nested.push(NdefRecord::new(
            Tnf::WellKnown,
            b"s".to_vec(),
            None,
            size.to_be_bytes().to_vec(),
        ));
    }
    if let Some(mime_type) = &poster.mime_type {
        if mime_type.is_empty() {
            return Err(NfcError::InvalidArgument(
                "Smart Poster mime_type must not be empty when specified".to_owned(),
            ));
        }
        nested.push(NdefRecord::new(
            Tnf::WellKnown,
            b"t".to_vec(),
            None,
            mime_type.as_bytes().to_vec(),
        ));
    }

    let payload = encode_ndef_message(&nested)?;
    Ok(NdefRecord::new(Tnf::WellKnown, b"Sp".to_vec(), None, payload))
}

/// Decodes an NFC Forum Smart Poster (`Sp`) record and its nested NDEF message.
pub fn decode_smart_poster_record(record: &NdefRecord) -> Result<SmartPosterRecord> {
    if record.tnf != Tnf::WellKnown || record.record_type != b"Sp" {
        return Err(NfcError::MalformedNdef(
            "expected Well-Known Smart Poster ('Sp') NDEF record".to_owned(),
        ));
    }
    let nested = decode_ndef_message(&record.payload)?;

    let mut uri: Option<String> = None;
    let mut titles = Vec::new();
    let mut action: Option<SmartPosterAction> = None;
    let mut size: Option<u32> = None;
    let mut mime_type: Option<String> = None;

    for sub in &nested.records {
        if sub.tnf != Tnf::WellKnown {
            continue;
        }
        match sub.record_type.as_slice() {
            b"U" => {
                if uri.is_some() {
                    return Err(NfcError::MalformedNdef(
                        "Smart Poster must contain only one URI ('U') sub-record".to_owned(),
                    ));
                }
                uri = Some(decode_uri_record(sub)?.uri);
            },
            b"T" => {
                titles.push(decode_text_record(sub)?);
            },
            b"act" => {
                if action.is_some() {
                    return Err(NfcError::MalformedNdef(
                        "Smart Poster must contain at most one action ('act') sub-record".to_owned(),
                    ));
                }
                if sub.payload.len() != 1 {
                    return Err(NfcError::MalformedNdef(
                        "Smart Poster action ('act') sub-record must be exactly 1 byte".to_owned(),
                    ));
                }
                action = Some(SmartPosterAction::from_u8(sub.payload[0])?);
            },
            b"s" => {
                if size.is_some() {
                    return Err(NfcError::MalformedNdef(
                        "Smart Poster must contain at most one size ('s') sub-record".to_owned(),
                    ));
                }
                if sub.payload.len() != 4 {
                    return Err(NfcError::MalformedNdef(
                        "Smart Poster size ('s') sub-record must be exactly 4 bytes".to_owned(),
                    ));
                }
                size = Some(u32::from_be_bytes([
                    sub.payload[0],
                    sub.payload[1],
                    sub.payload[2],
                    sub.payload[3],
                ]));
            },
            b"t" => {
                if mime_type.is_some() {
                    return Err(NfcError::MalformedNdef(
                        "Smart Poster must contain at most one type ('t') sub-record".to_owned(),
                    ));
                }
                let mime = std::str::from_utf8(&sub.payload).map_err(|err| {
                    NfcError::MalformedNdef(format!(
                        "Smart Poster type ('t') sub-record is not valid UTF-8: {err}"
                    ))
                })?;
                mime_type = Some(mime.to_owned());
            },
            _ => {},
        }
    }

    let uri = uri.ok_or_else(|| {
        NfcError::MalformedNdef("Smart Poster is missing mandatory URI ('U') sub-record".to_owned())
    })?;

    Ok(SmartPosterRecord {
        uri,
        titles,
        action,
        size,
        mime_type,
    })
}

const WSC_ATTR_AUTH_TYPE: u16 = 0x1003;
const WSC_ATTR_CREDENTIAL: u16 = 0x100E;
const WSC_ATTR_ENCRYPTION_TYPE: u16 = 0x100F;
const WSC_ATTR_MAC_ADDRESS: u16 = 0x1020;
const WSC_ATTR_NETWORK_INDEX: u16 = 0x1026;
const WSC_ATTR_NETWORK_KEY: u16 = 0x1027;
const WSC_ATTR_SSID: u16 = 0x1045;

fn push_wsc_tlv(out: &mut Vec<u8>, attr_id: u16, value: &[u8]) -> Result<()> {
    let len = u16::try_from(value.len()).map_err(|_| {
        NfcError::InvalidArgument(format!("WSC attribute 0x{attr_id:04X} exceeds 65535 bytes"))
    })?;
    out.extend_from_slice(&attr_id.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

fn parse_mac_address(mac: &str) -> Result<[u8; 6]> {
    let bytes = decode_hex(mac)?;
    if bytes.len() != 6 {
        return Err(NfcError::InvalidArgument(format!(
            "MAC address must be exactly 6 bytes (got {} bytes)",
            bytes.len()
        )));
    }
    let mut out = [0u8; 6];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn format_mac_address(bytes: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

/// Builds a Wi-Fi Simple Configuration (`application/vnd.wfa.wsc`) NDEF record containing a WSC
/// `0x100E` Credential TLV container.
pub fn build_wifi_record(config: &WifiConfig) -> Result<NdefRecord> {
    if config.ssid.is_empty() || config.ssid.len() > 32 {
        return Err(NfcError::InvalidArgument(
            "Wi-Fi SSID must be between 1 and 32 UTF-8 bytes".to_owned(),
        ));
    }
    if let Some(key) = &config.network_key
        && key.len() > 64
    {
        return Err(NfcError::InvalidArgument(
            "Wi-Fi network key must be at most 64 bytes".to_owned(),
        ));
    }

    let network_index = match config.network_index {
        Some(idx) => u8::try_from(idx).map_err(|_| {
            NfcError::InvalidArgument(format!("Wi-Fi network_index must be 0..=255 (got {idx})"))
        })?,
        None => 1,
    };

    let mac_bytes = match &config.mac_address {
        Some(mac) => parse_mac_address(mac)?,
        None => [0xFF; 6],
    };

    let mut cred = Vec::new();
    push_wsc_tlv(&mut cred, WSC_ATTR_NETWORK_INDEX, &[network_index])?;
    push_wsc_tlv(&mut cred, WSC_ATTR_SSID, config.ssid.as_bytes())?;
    push_wsc_tlv(&mut cred, WSC_ATTR_AUTH_TYPE, &config.auth_type.as_u16().to_be_bytes())?;
    push_wsc_tlv(
        &mut cred,
        WSC_ATTR_ENCRYPTION_TYPE,
        &config.encryption_type.as_u16().to_be_bytes(),
    )?;
    if let Some(key) = &config.network_key {
        push_wsc_tlv(&mut cred, WSC_ATTR_NETWORK_KEY, key.as_bytes())?;
    }
    push_wsc_tlv(&mut cred, WSC_ATTR_MAC_ADDRESS, &mac_bytes)?;

    let mut payload = Vec::with_capacity(4 + cred.len());
    push_wsc_tlv(&mut payload, WSC_ATTR_CREDENTIAL, &cred)?;

    Ok(NdefRecord::new(Tnf::Media, MIME_WIFI_WSC.as_bytes().to_vec(), None, payload))
}

fn parse_wsc_tlvs(mut input: &[u8]) -> Result<Vec<(u16, &[u8])>> {
    let mut items = Vec::new();
    while !input.is_empty() {
        if input.len() < 4 {
            return Err(NfcError::MalformedNdef(
                "truncated WSC attribute header (expected 4 bytes)".to_owned(),
            ));
        }
        let attr_id = u16::from_be_bytes([input[0], input[1]]);
        let len = u16::from_be_bytes([input[2], input[3]]) as usize;
        input = &input[4..];
        if input.len() < len {
            return Err(NfcError::MalformedNdef(format!(
                "truncated WSC attribute 0x{attr_id:04X}: expected {len} bytes, got {}",
                input.len()
            )));
        }
        let (val, rest) = input.split_at(len);
        items.push((attr_id, val));
        input = rest;
    }
    Ok(items)
}

/// Decodes a Wi-Fi Simple Configuration (`application/vnd.wfa.wsc`) NDEF record.
pub fn decode_wifi_record(record: &NdefRecord) -> Result<WifiConfig> {
    if record.tnf != Tnf::Media || record.record_type != MIME_WIFI_WSC.as_bytes() {
        return Err(NfcError::MalformedNdef(format!("expected Media '{MIME_WIFI_WSC}' NDEF record")));
    }

    let top_tlvs = parse_wsc_tlvs(&record.payload)?;
    let cred_slice = top_tlvs
        .iter()
        .find(|(id, _)| *id == WSC_ATTR_CREDENTIAL)
        .map(|(_, val)| *val);

    let attrs = match cred_slice {
        Some(inner) => parse_wsc_tlvs(inner)?,
        None => top_tlvs,
    };

    let mut ssid: Option<String> = None;
    let mut auth_type: Option<WifiAuthType> = None;
    let mut encryption_type: Option<WifiEncryptionType> = None;
    let mut network_key: Option<String> = None;
    let mut mac_address: Option<String> = None;
    let mut network_index: Option<u16> = None;

    for (attr_id, val) in attrs {
        match attr_id {
            WSC_ATTR_NETWORK_INDEX => {
                if val.len() != 1 {
                    return Err(NfcError::MalformedNdef(
                        "WSC Network Index (0x1026) must be 1 byte".to_owned(),
                    ));
                }
                network_index = Some(u16::from(val[0]));
            },
            WSC_ATTR_SSID => {
                if val.is_empty() || val.len() > 32 {
                    return Err(NfcError::MalformedNdef(format!(
                        "WSC SSID (0x1045) length {} must be between 1 and 32 bytes",
                        val.len()
                    )));
                }
                let s = std::str::from_utf8(val)
                    .map_err(|err| NfcError::MalformedNdef(format!("WSC SSID is not valid UTF-8: {err}")))?;
                ssid = Some(s.to_owned());
            },
            WSC_ATTR_AUTH_TYPE => {
                if val.len() != 2 {
                    return Err(NfcError::MalformedNdef(
                        "WSC Authentication Type (0x1003) must be 2 bytes".to_owned(),
                    ));
                }
                auth_type = Some(WifiAuthType::from_u16(u16::from_be_bytes([val[0], val[1]]))?);
            },
            WSC_ATTR_ENCRYPTION_TYPE => {
                if val.len() != 2 {
                    return Err(NfcError::MalformedNdef(
                        "WSC Encryption Type (0x100F) must be 2 bytes".to_owned(),
                    ));
                }
                encryption_type = Some(WifiEncryptionType::from_u16(u16::from_be_bytes([val[0], val[1]]))?);
            },
            WSC_ATTR_NETWORK_KEY => {
                if val.len() > 64 {
                    return Err(NfcError::MalformedNdef(format!(
                        "WSC Network Key (0x1027) length {} exceeds 64 bytes",
                        val.len()
                    )));
                }
                let k = std::str::from_utf8(val).map_err(|err| {
                    NfcError::MalformedNdef(format!("WSC Network Key is not valid UTF-8: {err}"))
                })?;
                network_key = Some(k.to_owned());
            },
            WSC_ATTR_MAC_ADDRESS => {
                if val.len() != 6 {
                    return Err(NfcError::MalformedNdef(
                        "WSC MAC Address (0x1020) must be 6 bytes".to_owned(),
                    ));
                }
                let mut arr = [0u8; 6];
                arr.copy_from_slice(val);
                mac_address = Some(format_mac_address(&arr));
            },
            _ => {},
        }
    }

    let ssid =
        ssid.ok_or_else(|| NfcError::MalformedNdef("WSC credential is missing SSID (0x1045)".to_owned()))?;
    let auth_type = auth_type.ok_or_else(|| {
        NfcError::MalformedNdef("WSC credential is missing Authentication Type (0x1003)".to_owned())
    })?;
    let encryption_type = encryption_type.ok_or_else(|| {
        NfcError::MalformedNdef("WSC credential is missing Encryption Type (0x100F)".to_owned())
    })?;

    Ok(WifiConfig {
        ssid,
        auth_type,
        encryption_type,
        network_key,
        mac_address,
        network_index,
    })
}

fn push_eir_field(out: &mut Vec<u8>, ad_type: u8, data: &[u8]) -> Result<()> {
    let field_len = data
        .len()
        .checked_add(1)
        .ok_or_else(|| NfcError::InvalidArgument("Bluetooth EIR field length overflow".to_owned()))?;
    let len_byte = u8::try_from(field_len).map_err(|_| {
        NfcError::InvalidArgument(format!("Bluetooth EIR field exceeds 254 bytes (got {})", data.len()))
    })?;
    out.push(len_byte);
    out.push(ad_type);
    out.extend_from_slice(data);
    Ok(())
}

/// Builds a Bluetooth Out-Of-Band (`application/vnd.bluetooth.ep.oob`) handover NDEF record.
pub fn build_bluetooth_oob_record(oob: &BluetoothOobRecord) -> Result<NdefRecord> {
    let mut mac_le = parse_mac_address(&oob.mac_address)?;
    mac_le.reverse();

    let mut body = Vec::with_capacity(32);
    body.extend_from_slice(&mac_le);

    if let Some(name) = &oob.device_name
        && !name.is_empty()
    {
        push_eir_field(&mut body, 0x09, name.as_bytes())?;
    }
    if let Some(cod_hex) = &oob.class_of_device {
        let cod = decode_hex(cod_hex)?;
        if cod.len() != 3 {
            return Err(NfcError::InvalidArgument(format!(
                "Bluetooth Class of Device must be 3 bytes (got {})",
                cod.len()
            )));
        }
        push_eir_field(&mut body, 0x0D, &cod)?;
    }
    if let Some(hash_hex) = &oob.simple_pairing_hash {
        let hash = decode_hex(hash_hex)?;
        if hash.len() != 16 {
            return Err(NfcError::InvalidArgument(format!(
                "Bluetooth Simple Pairing Hash C must be 16 bytes (got {})",
                hash.len()
            )));
        }
        push_eir_field(&mut body, 0x0E, &hash)?;
    }
    if let Some(rand_hex) = &oob.simple_pairing_randomizer {
        let rand = decode_hex(rand_hex)?;
        if rand.len() != 16 {
            return Err(NfcError::InvalidArgument(format!(
                "Bluetooth Simple Pairing Randomizer R must be 16 bytes (got {})",
                rand.len()
            )));
        }
        push_eir_field(&mut body, 0x0F, &rand)?;
    }

    let total_len = u16::try_from(body.len() + 2)
        .map_err(|_| NfcError::InvalidArgument("Bluetooth OOB payload exceeds 65535 bytes".to_owned()))?;
    let mut payload = Vec::with_capacity(total_len as usize);
    payload.extend_from_slice(&total_len.to_le_bytes());
    payload.extend_from_slice(&body);

    Ok(NdefRecord::new(
        Tnf::Media,
        MIME_BLUETOOTH_OOB.as_bytes().to_vec(),
        None,
        payload,
    ))
}

/// Decodes a Bluetooth Out-Of-Band (`application/vnd.bluetooth.ep.oob`) NDEF record.
pub fn decode_bluetooth_oob_record(record: &NdefRecord) -> Result<BluetoothOobRecord> {
    if record.tnf != Tnf::Media || record.record_type != MIME_BLUETOOTH_OOB.as_bytes() {
        return Err(NfcError::MalformedNdef(format!(
            "expected Media '{MIME_BLUETOOTH_OOB}' NDEF record"
        )));
    }
    if record.payload.len() < 8 {
        return Err(NfcError::MalformedNdef(
            "Bluetooth OOB payload must be at least 8 bytes (2-byte length + 6-byte BD_ADDR)".to_owned(),
        ));
    }

    let declared_len = u16::from_le_bytes([record.payload[0], record.payload[1]]) as usize;
    if declared_len != record.payload.len() {
        return Err(NfcError::MalformedNdef(format!(
            "Bluetooth OOB declared length {declared_len} does not match payload length {}",
            record.payload.len()
        )));
    }

    let mut mac_be = [0u8; 6];
    mac_be.copy_from_slice(&record.payload[2..8]);
    mac_be.reverse();
    let mac_address = format_mac_address(&mac_be);

    let mut device_name = None;
    let mut class_of_device = None;
    let mut simple_pairing_hash = None;
    let mut simple_pairing_randomizer = None;

    let mut cursor = 8usize;
    while cursor < record.payload.len() {
        let field_len = record.payload[cursor] as usize;
        cursor += 1;
        if field_len == 0 {
            break;
        }
        if record.payload.len() - cursor < field_len {
            return Err(NfcError::MalformedNdef(format!(
                "truncated Bluetooth EIR field at offset {cursor}"
            )));
        }
        let ad_type = record.payload[cursor];
        let ad_data = &record.payload[cursor + 1..cursor + field_len];
        cursor += field_len;

        match ad_type {
            0x08 | 0x09 => {
                let name = std::str::from_utf8(ad_data).map_err(|err| {
                    NfcError::MalformedNdef(format!("Bluetooth device name is not UTF-8: {err}"))
                })?;
                device_name = Some(name.to_owned());
            },
            0x0D if ad_data.len() == 3 => {
                class_of_device = Some(encode_hex(ad_data));
            },
            0x0E if ad_data.len() == 16 => {
                simple_pairing_hash = Some(encode_hex(ad_data));
            },
            0x0F if ad_data.len() == 16 => {
                simple_pairing_randomizer = Some(encode_hex(ad_data));
            },
            _ => {},
        }
    }

    Ok(BluetoothOobRecord {
        mac_address,
        device_name,
        class_of_device,
        simple_pairing_hash,
        simple_pairing_randomizer,
    })
}

/// Builds a vCard (`text/vcard`) NDEF record.
pub fn build_vcard_record(card: &VCardRecord) -> Result<NdefRecord> {
    let body = if let Some(raw) = &card.raw_vcard {
        if raw.trim().is_empty() {
            return Err(NfcError::InvalidArgument("raw vCard payload must not be empty".to_owned()));
        }
        raw.clone()
    } else {
        if card.full_name.trim().is_empty() {
            return Err(NfcError::InvalidArgument("vCard full_name must not be empty".to_owned()));
        }
        let mut lines = vec![
            "BEGIN:VCARD".to_owned(),
            "VERSION:3.0".to_owned(),
            format!("FN:{}", card.full_name.trim()),
        ];
        if let Some(org) = &card.organization
            && !org.trim().is_empty()
        {
            lines.push(format!("ORG:{}", org.trim()));
        }
        if let Some(title) = &card.title
            && !title.trim().is_empty()
        {
            lines.push(format!("TITLE:{}", title.trim()));
        }
        if let Some(phone) = &card.phone
            && !phone.trim().is_empty()
        {
            lines.push(format!("TEL:{}", phone.trim()));
        }
        if let Some(email) = &card.email
            && !email.trim().is_empty()
        {
            lines.push(format!("EMAIL:{}", email.trim()));
        }
        if let Some(url) = &card.url
            && !url.trim().is_empty()
        {
            lines.push(format!("URL:{}", url.trim()));
        }
        lines.push("END:VCARD".to_owned());
        format!("{}\r\n", lines.join("\r\n"))
    };

    Ok(NdefRecord::new(
        Tnf::Media,
        MIME_VCARD.as_bytes().to_vec(),
        None,
        body.into_bytes(),
    ))
}

/// Decodes a vCard (`text/vcard` or `text/x-vcard`) NDEF record.
pub fn decode_vcard_record(record: &NdefRecord) -> Result<VCardRecord> {
    let type_str = record.type_str().unwrap_or_default();
    if record.tnf != Tnf::Media
        || (!type_str.eq_ignore_ascii_case(MIME_VCARD) && !type_str.eq_ignore_ascii_case("text/x-vcard"))
    {
        return Err(NfcError::MalformedNdef("expected Media 'text/vcard' NDEF record".to_owned()));
    }
    let raw = std::str::from_utf8(&record.payload)
        .map_err(|err| NfcError::MalformedNdef(format!("vCard payload is not valid UTF-8: {err}")))?;
    if !raw.contains("BEGIN:VCARD") || !raw.contains("END:VCARD") {
        return Err(NfcError::MalformedNdef(
            "vCard payload is missing BEGIN:VCARD / END:VCARD delimiters".to_owned(),
        ));
    }

    let mut full_name = String::new();
    let mut organization = None;
    let mut title = None;
    let mut phone = None;
    let mut email = None;
    let mut url = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        let Some((key_part, val)) = trimmed.split_once(':') else {
            continue;
        };
        let prop = key_part.split(';').next().unwrap_or(key_part);
        if prop.eq_ignore_ascii_case("FN") {
            full_name = val.trim().to_owned();
        } else if prop.eq_ignore_ascii_case("ORG") {
            organization = Some(val.trim().to_owned());
        } else if prop.eq_ignore_ascii_case("TITLE") {
            title = Some(val.trim().to_owned());
        } else if prop.eq_ignore_ascii_case("TEL") && phone.is_none() {
            phone = Some(val.trim().to_owned());
        } else if prop.eq_ignore_ascii_case("EMAIL") && email.is_none() {
            email = Some(val.trim().to_owned());
        } else if prop.eq_ignore_ascii_case("URL") && url.is_none() {
            url = Some(val.trim().to_owned());
        }
    }

    Ok(VCardRecord {
        full_name,
        organization,
        title,
        phone,
        email,
        url,
        raw_vcard: Some(raw.to_owned()),
    })
}

/// Builds a MIME Media (`TNF = Media`) NDEF record.
pub fn build_mime_record(mime_type: &str, payload: Vec<u8>) -> Result<NdefRecord> {
    let trimmed = mime_type.trim();
    if trimmed.is_empty() || !trimmed.contains('/') || trimmed.len() > u8::MAX as usize {
        return Err(NfcError::InvalidArgument(
            "MIME type must be a non-empty 'type/subtype' string of at most 255 bytes".to_owned(),
        ));
    }
    Ok(NdefRecord::new(Tnf::Media, trimmed.as_bytes().to_vec(), None, payload))
}

/// Builds an Android Application Record (`TNF = External`, type `"android.com:pkg"`).
pub fn build_aar_record(package_name: &str) -> Result<NdefRecord> {
    let trimmed = package_name.trim();
    if trimmed.is_empty() || !trimmed.is_ascii() || trimmed.contains(char::is_whitespace) {
        return Err(NfcError::InvalidArgument(
            "Android package name must be a non-empty ASCII identifier".to_owned(),
        ));
    }
    Ok(NdefRecord::new(
        Tnf::External,
        EXTERNAL_AAR_TYPE.as_bytes().to_vec(),
        None,
        trimmed.as_bytes().to_vec(),
    ))
}

/// Decodes an Android Application Record (`android.com:pkg`) into its package name string.
pub fn decode_aar_record(record: &NdefRecord) -> Result<String> {
    if record.tnf != Tnf::External || record.record_type != EXTERNAL_AAR_TYPE.as_bytes() {
        return Err(NfcError::MalformedNdef(
            "expected External 'android.com:pkg' NDEF record".to_owned(),
        ));
    }
    let pkg = std::str::from_utf8(&record.payload)
        .map_err(|err| NfcError::MalformedNdef(format!("AAR payload is not valid UTF-8: {err}")))?;
    if pkg.is_empty() {
        return Err(NfcError::MalformedNdef("AAR package name is empty".to_owned()));
    }
    Ok(pkg.to_owned())
}

/// Builds an NFC Forum External Type (`TNF = External`, `<domain>:<type>`) record.
pub fn build_external_record(domain: &str, record_type: &str, payload: Vec<u8>) -> Result<NdefRecord> {
    let d = domain.trim();
    let t = record_type.trim();
    if d.is_empty() || t.is_empty() || d.contains(':') {
        return Err(NfcError::InvalidArgument(
            "external record domain and record_type must be non-empty (domain cannot contain ':')".to_owned(),
        ));
    }
    let full = format!("{d}:{t}");
    if full.len() > u8::MAX as usize {
        return Err(NfcError::InvalidArgument(
            "external type '<domain>:<type>' exceeds 255 bytes".to_owned(),
        ));
    }
    Ok(NdefRecord::new(Tnf::External, full.into_bytes(), None, payload))
}

/// Builds an NFC Forum Empty (`TNF = Empty`) NDEF record.
pub fn build_empty_record() -> NdefRecord {
    NdefRecord::new(Tnf::Empty, Vec::new(), None, Vec::new())
}

/// Inspects a decoded [`NdefRecord`] and returns a rich [`DecodedRecordSummary`] containing any
/// recognized RTD, Wi-Fi WSC, Bluetooth OOB, vCard, or AAR interpretation.
pub fn inspect_record(record: &NdefRecord) -> DecodedRecordSummary {
    let type_name = String::from_utf8_lossy(&record.record_type).into_owned();
    let payload_len = u32::try_from(record.payload.len()).unwrap_or(u32::MAX);
    let payload_hex = encode_hex(&record.payload);

    let mut out = DecodedRecordSummary {
        kind: "unknown".to_owned(),
        tnf: record.tnf,
        type_name: type_name.clone(),
        payload_len,
        summary: String::new(),
        payload_hex,
        uri: None,
        text: None,
        smart_poster: None,
        wifi: None,
        bluetooth_oob: None,
        vcard: None,
        aar_package: None,
    };

    match record.tnf {
        Tnf::Empty => {
            out.kind = "empty".to_owned();
            out.summary = "Empty NDEF record".to_owned();
        },
        Tnf::WellKnown => match record.record_type.as_slice() {
            b"U" => {
                if let Ok(u) = decode_uri_record(record) {
                    out.kind = "uri".to_owned();
                    out.summary = format!("URI: {}", u.uri);
                    out.uri = Some(u);
                } else {
                    out.summary = format!("Malformed URI record ({payload_len} bytes)");
                }
            },
            b"T" => {
                if let Ok(t) = decode_text_record(record) {
                    out.kind = "text".to_owned();
                    out.summary = format!("Text [{}]: {}", t.language, t.text);
                    out.text = Some(t);
                } else {
                    out.summary = format!("Malformed Text record ({payload_len} bytes)");
                }
            },
            b"Sp" => {
                if let Ok(sp) = decode_smart_poster_record(record) {
                    out.kind = "smart-poster".to_owned();
                    let title_hint = sp
                        .titles
                        .first()
                        .map(|t| format!(" ({})", t.text))
                        .unwrap_or_default();
                    out.summary = format!("Smart Poster: {}{title_hint}", sp.uri);
                    out.smart_poster = Some(sp);
                } else {
                    out.summary = format!("Malformed Smart Poster record ({payload_len} bytes)");
                }
            },
            _ => {
                out.kind = "well-known".to_owned();
                out.summary = format!("Well-Known '{type_name}' ({payload_len} bytes)");
            },
        },
        Tnf::Media => {
            if type_name == MIME_WIFI_WSC
                && let Ok(w) = decode_wifi_record(record)
            {
                out.kind = "wifi".to_owned();
                out.summary = format!("Wi-Fi SSID: {} ({:?}/{:?})", w.ssid, w.auth_type, w.encryption_type);
                out.wifi = Some(w);
            } else if type_name == MIME_BLUETOOTH_OOB
                && let Ok(bt) = decode_bluetooth_oob_record(record)
            {
                out.kind = "bluetooth-oob".to_owned();
                let name = bt
                    .device_name
                    .as_deref()
                    .map(|n| format!(" ({n})"))
                    .unwrap_or_default();
                out.summary = format!("Bluetooth OOB: {}{name}", bt.mac_address);
                out.bluetooth_oob = Some(bt);
            } else if (type_name.eq_ignore_ascii_case(MIME_VCARD)
                || type_name.eq_ignore_ascii_case("text/x-vcard"))
                && let Ok(vc) = decode_vcard_record(record)
            {
                out.kind = "vcard".to_owned();
                out.summary = format!("vCard: {}", vc.full_name);
                out.vcard = Some(vc);
            } else {
                out.kind = "mime".to_owned();
                out.summary = format!("MIME {type_name} ({payload_len} bytes)");
            }
        },
        Tnf::AbsoluteUri => {
            out.kind = "absolute-uri".to_owned();
            out.summary = format!("Absolute URI: {type_name}");
        },
        Tnf::External => {
            if type_name == EXTERNAL_AAR_TYPE
                && let Ok(pkg) = decode_aar_record(record)
            {
                out.kind = "aar".to_owned();
                out.summary = format!("Android App: {pkg}");
                out.aar_package = Some(pkg);
            } else {
                out.kind = "external".to_owned();
                out.summary = format!("External {type_name} ({payload_len} bytes)");
            }
        },
        Tnf::Unknown | Tnf::Unchanged | Tnf::Reserved => {
            out.summary = format!("{:?} record ({payload_len} bytes)", record.tnf);
        },
    }

    out
}
