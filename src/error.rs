//! Error types and stable error codes for `libnfc` and `nsh-nfc`.

#![forbid(unsafe_code)]

use std::fmt;

#[cfg(feature = "nsh")]
use nsh_core::element::JsError;

/// Result alias used across `libnfc` and `nsh-nfc`.
pub type Result<T> = std::result::Result<T, NfcError>;

/// Error returned by NFC codec, APDU/ATR parsing, and PC/SC reader operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NfcError {
    /// Caller supplied an invalid argument or out-of-range value.
    InvalidArgument(String),
    /// NDEF message or record binary encoding violates the NFC Forum NDEF specification.
    MalformedNdef(String),
    /// Type 2 Tag TLV stream is truncated or structurally invalid.
    MalformedTlv(String),
    /// Encoded NDEF TLV payload exceeds the selected NFC tag's user memory capacity.
    CapacityExceeded {
        /// Human-readable tag model name (for example `"NTAG213"`).
        tag_type: String,
        /// Required TLV byte length (including header and terminator).
        required: usize,
        /// Available user memory capacity in bytes.
        capacity: usize,
    },
    /// Command or Response APDU violates ISO/IEC 7816-4 framing rules.
    MalformedApdu(String),
    /// Smart-card Answer To Reset (ATR) violates ISO/IEC 7816-3 structure or checksum.
    MalformedAtr(String),
    /// NFC Forum Type 4 Tag Capability Container (`CC`) file is malformed.
    MalformedCapabilityContainer(String),
    /// PC/SC shared library or smart-card daemon is unavailable on this host.
    PcscUnavailable(String),
    /// PC/SC runtime returned a non-success status code.
    PcscError {
        /// Raw 32-bit PC/SC status code (for example `0x8010000C`).
        code: u32,
        /// Human-readable diagnostic message.
        message: String,
    },
    /// Smart card returned a non-`9000` ISO/IEC 7816-4 status word.
    CardStatus {
        /// First status byte (`SW1`).
        sw1: u8,
        /// Second status byte (`SW2`).
        sw2: u8,
        /// Standard ISO/IEC 7816-4 description for `(sw1, sw2)`.
        description: String,
    },
    /// Operation attempted on a disconnected card session.
    SessionClosed,
    /// Native Shell capability sandbox denied access to a hardware reader operation.
    AccessDenied {
        /// Human-readable refusal message.
        message: String,
        /// Required capability name (for example `"application"`).
        capability: String,
        /// Denied operation name.
        target: String,
    },
    /// Requested operation is unsupported on the current target platform.
    Unsupported(String),
}

impl NfcError {
    /// Returns a stable machine-readable error code string.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidArgument(_) => "EINVAL",
            Self::MalformedNdef(_) => "ERR_NDEF_MALFORMED",
            Self::MalformedTlv(_) => "ERR_TLV_MALFORMED",
            Self::CapacityExceeded { .. } => "ERR_TAG_CAPACITY_EXCEEDED",
            Self::MalformedApdu(_) => "ERR_APDU_MALFORMED",
            Self::MalformedAtr(_) => "ERR_ATR_MALFORMED",
            Self::MalformedCapabilityContainer(_) => "ERR_CC_MALFORMED",
            Self::PcscUnavailable(_) => "ERR_PCSC_UNAVAILABLE",
            Self::PcscError { .. } => "ERR_PCSC",
            Self::CardStatus { .. } => "ERR_CARD_STATUS",
            Self::SessionClosed => "ERR_SESSION_CLOSED",
            Self::AccessDenied { .. } => "ERR_ACCESS_DENIED",
            Self::Unsupported(_) => "ERR_UNSUPPORTED",
        }
    }
}

impl fmt::Display for NfcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg)
            | Self::MalformedNdef(msg)
            | Self::MalformedTlv(msg)
            | Self::MalformedApdu(msg)
            | Self::MalformedAtr(msg)
            | Self::MalformedCapabilityContainer(msg)
            | Self::PcscUnavailable(msg)
            | Self::Unsupported(msg) => f.write_str(msg),
            Self::CapacityExceeded {
                tag_type,
                required,
                capacity,
            } => write!(
                f,
                "payload requires {required} bytes, exceeding {tag_type} capacity of {capacity} bytes"
            ),
            Self::PcscError { code, message } => write!(f, "PC/SC error 0x{code:08X}: {message}"),
            Self::CardStatus {
                sw1,
                sw2,
                description,
            } => write!(f, "card returned status {sw1:02X}{sw2:02X}: {description}"),
            Self::SessionClosed => f.write_str("card session is disconnected"),
            Self::AccessDenied { message, .. } => f.write_str(message),
        }
    }
}

impl std::error::Error for NfcError {}

#[cfg(feature = "nsh")]
impl From<NfcError> for JsError {
    fn from(error: NfcError) -> Self {
        let code = error.code();
        match error {
            NfcError::AccessDenied {
                message,
                capability,
                target,
            } => JsError::access_denied(message, &capability, target),
            NfcError::InvalidArgument(msg) => JsError::Type(msg).with_code(code),
            other => JsError::Error(other.to_string()).with_code(code),
        }
    }
}
