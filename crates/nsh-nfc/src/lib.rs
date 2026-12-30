//! Native Shell (`nshm`) NFC Forum NDEF codec, ISO/IEC 7816-4 APDU & Type 4 Tag engine,
//! and dynamic PC/SC smart-card reader module backed by [`libnfc`].
//!
//! Pure NDEF/RTD/Wi-Fi/Smart Poster/TLV/APDU/CC/ATR codecs require no OS capabilities.
//! Hardware PC/SC reader probing, reader enumeration, card connections, APDU transmission,
//! and Type 4 Tag reads/writes require `"application": true` in `nsh.json` (or unrestricted mode).

#![deny(missing_docs)]
#![forbid(unsafe_code)]

#[cfg(feature = "nsh")]
pub mod nsh_api;

pub use libnfc::{
    ApduCase, AtrConvention, AtrInterfaceGroup, BluetoothOobRecord, CC_FILE_ID, CapabilityContainer,
    CardConnectionInfo, CardProtocol, CardSession, CommandApdu, DEFAULT_NDEF_FILE_ID, DecodedRecordSummary,
    Disposition, EXTERNAL_AAR_TYPE, FLAG_CF, FLAG_IL, FLAG_MB, FLAG_ME, FLAG_SR, MASK_TNF,
    MIME_BLUETOOTH_OOB, MIME_VCARD, MIME_WIFI_WSC, MobilePlatformContract, NDEF_TAG_APPLICATION_AID,
    NdefMessage, NdefRecord, NfcError, ParsedAtr, PcscProbeResult, ResponseApdu, Result, ShareMode,
    SmartPosterAction, SmartPosterRecord, TLV_LOCK_CONTROL, TLV_MEMORY_CONTROL, TLV_NDEF_MESSAGE, TLV_NULL,
    TLV_PROPRIETARY, TLV_TERMINATOR, TagCapacityCheck, TextEncoding, TextRecord, Tnf, Type2TagModel,
    URI_PREFIXES, UriRecord, VCardRecord, WifiAuthType, WifiConfig, WifiEncryptionType, android_nfc_contract,
    apdu, atr, build_aar_record, build_bluetooth_oob_record, build_empty_record, build_external_record,
    build_mime_record, build_smart_poster_record, build_text_record, build_uri_record, build_vcard_record,
    build_wifi_record, check_type2_capacity, decode_aar_record, decode_bluetooth_oob_record, decode_hex,
    decode_ndef_message, decode_smart_poster_record, decode_text_record, decode_type2_tlv, decode_uri_record,
    decode_vcard_record, decode_wifi_record, describe_status_word, encode_command_apdu, encode_hex,
    encode_hex_spaced, encode_ndef_chunked, encode_ndef_message, encode_type2_tlv, encode_type2_tlv_for_tag,
    error, get_response, hex, inspect_record, ios_corenfc_contract, list_readers, mobile, mobile_contracts,
    ndef, parse_atr, parse_capability_container, parse_command_apdu, parse_response_apdu, pcsc, probe_pcsc,
    read_binary, read_type4_ndef, read_type4_ndef_with, records, select_file, select_ndef_application, tlv,
    type2_tlv_encoded_len, update_binary, write_type4_ndef, write_type4_ndef_with,
};
#[cfg(feature = "nsh")]
pub use nsh_api::{CardSession as NshCardSession, Nfc, authorize_pcsc_access};

/// Native Shell (`nshm`) entry point exporting `Nfc` and `CardSession` under `"nsh-nfc"`.
#[cfg(feature = "nsh")]
#[nsh_core::element::native_module("nsh-nfc")]
fn native(registry: &mut nsh_core::element::Registry) {
    registry.module::<nsh_api::Nfc>().class::<nsh_api::CardSession>();
}
