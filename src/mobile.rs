//! Mobile platform NFC integration contracts for iOS (`CoreNFC`) and Android (`NfcAdapter` / `IsoDep`).
//!
//! Desktop targets use dynamic PC/SC readers via [`crate::pcsc`]; iOS and Android apps declare
//! platform permissions, entitlements, and reader session capabilities documented here.

#![forbid(unsafe_code)]

#[cfg(feature = "nsh")]
use nsh_core::element::JsObject;
use serde::{Deserialize, Serialize};

/// Platform-specific NFC permission, entitlement, and technology contract for mobile targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct MobilePlatformContract {
    /// Target mobile OS (`"ios"` or `"android"`).
    pub platform: String,
    /// Primary platform NFC framework (`"CoreNFC"` or `"android.nfc.NfcAdapter"`).
    pub framework: String,
    /// OS manifest or runtime permissions required.
    pub required_permissions: Vec<String>,
    /// Platform entitlements or feature flags required.
    pub entitlements: Vec<String>,
    /// Required app descriptor keys (such as `Info.plist` keys on iOS or `<uses-feature>` on Android).
    pub manifest_keys: Vec<String>,
    /// Supported NFC tag / smart-card technologies.
    pub supported_tag_technologies: Vec<String>,
    /// Whether NDEF message reading is supported.
    pub supports_ndef_read: bool,
    /// Whether NDEF message writing is supported.
    pub supports_ndef_write: bool,
    /// Whether raw ISO/IEC 7816-4 APDU transceive is supported.
    pub supports_iso7816_apdu: bool,
    /// Platform integration guidance.
    pub notes: String,
}

/// Returns the documented iOS `CoreNFC` integration contract.
pub fn ios_corenfc_contract() -> MobilePlatformContract {
    MobilePlatformContract {
        platform: "ios".to_owned(),
        framework: "CoreNFC".to_owned(),
        required_permissions: vec!["NFCReaderUsageDescription".to_owned()],
        entitlements: vec![
            "com.apple.developer.nfc.readersession.formats:NDEF".to_owned(),
            "com.apple.developer.nfc.readersession.formats:TAG".to_owned(),
        ],
        manifest_keys: vec![
            "NFCReaderUsageDescription".to_owned(),
            "com.apple.developer.nfc.readersession.iso7816.select-identifiers:D2760000850101"
                .to_owned(),
        ],
        supported_tag_technologies: vec![
            "NFCNDEFReaderSession".to_owned(),
            "NFCTagReaderSession".to_owned(),
            "NFCISO7816Tag".to_owned(),
            "NFCMiFareTag".to_owned(),
            "NFCFeliCaTag".to_owned(),
            "NFCISO15693Tag".to_owned(),
        ],
        supports_ndef_read: true,
        supports_ndef_write: true,
        supports_iso7816_apdu: true,
        notes: "Requires iOS 13+ on physical NFC-capable hardware; declare NFCReaderUsageDescription and allowed ISO 7816 AIDs in Info.plist.".to_owned(),
    }
}

/// Returns the documented Android `NfcAdapter` / `IsoDep` integration contract.
pub fn android_nfc_contract() -> MobilePlatformContract {
    MobilePlatformContract {
        platform: "android".to_owned(),
        framework: "android.nfc.NfcAdapter".to_owned(),
        required_permissions: vec!["android.permission.NFC".to_owned()],
        entitlements: vec!["android.hardware.nfc".to_owned()],
        manifest_keys: vec![
            "<uses-permission android:name=\"android.permission.NFC\" />".to_owned(),
            "<uses-feature android:name=\"android.hardware.nfc\" android:required=\"false\" />"
                .to_owned(),
        ],
        supported_tag_technologies: vec![
            "android.nfc.tech.Ndef".to_owned(),
            "android.nfc.tech.NdefFormatable".to_owned(),
            "android.nfc.tech.IsoDep".to_owned(),
            "android.nfc.tech.NfcA".to_owned(),
            "android.nfc.tech.NfcB".to_owned(),
            "android.nfc.tech.NfcF".to_owned(),
            "android.nfc.tech.NfcV".to_owned(),
            "android.nfc.tech.MifareUltralight".to_owned(),
            "android.nfc.tech.MifareClassic".to_owned(),
        ],
        supports_ndef_read: true,
        supports_ndef_write: true,
        supports_iso7816_apdu: true,
        notes: "Use NfcAdapter.enableReaderMode() with IsoDep.transceive() for Type 4 Tags and Ndef.get()/writeNdefMessage() for NDEF tags.".to_owned(),
    }
}

/// Returns all documented mobile NFC contracts (iOS CoreNFC and Android NfcAdapter).
pub fn mobile_contracts() -> Vec<MobilePlatformContract> {
    vec![ios_corenfc_contract(), android_nfc_contract()]
}
