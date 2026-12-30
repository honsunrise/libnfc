//! Pure-Rust NFC Forum NDEF codec, Type 2/4 Tag framing, ISO/IEC 7816-4 APDU & ATR engine,
//! and zero-link dynamic PC/SC smart-card reader bridge.
//!
//! By default `libnfc` has zero `nsh-core` dependency (`default = []`). Enable the optional
//! `nsh` feature to derive Native Shell `JsObject` / `PropEnum` bridges on public data structures.

#![deny(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod apdu;
pub mod atr;
pub mod error;
pub mod hex;
pub mod mobile;
pub mod ndef;
pub mod pcsc;
pub mod records;
pub mod tlv;

pub use apdu::{
    ApduCase, CC_FILE_ID, CapabilityContainer, CommandApdu, DEFAULT_NDEF_FILE_ID, NDEF_TAG_APPLICATION_AID,
    ResponseApdu, describe_status_word, encode_command_apdu, get_response, parse_capability_container,
    parse_command_apdu, parse_response_apdu, read_binary, select_file, select_ndef_application,
    update_binary,
};
pub use atr::{AtrConvention, AtrInterfaceGroup, ParsedAtr, parse_atr};
pub use error::{NfcError, Result};
pub use hex::{decode_hex, encode_hex, encode_hex_spaced};
pub use mobile::{MobilePlatformContract, android_nfc_contract, ios_corenfc_contract, mobile_contracts};
pub use ndef::{
    FLAG_CF, FLAG_IL, FLAG_MB, FLAG_ME, FLAG_SR, MASK_TNF, NdefMessage, NdefRecord, Tnf, decode_ndef_message,
    encode_ndef_chunked, encode_ndef_message,
};
pub use pcsc::{
    CardConnectionInfo, CardProtocol, CardSession, Disposition, PcscProbeResult, ShareMode, list_readers,
    probe_pcsc, read_type4_ndef, read_type4_ndef_with, write_type4_ndef, write_type4_ndef_with,
};
pub use records::{
    BluetoothOobRecord, DecodedRecordSummary, EXTERNAL_AAR_TYPE, MIME_BLUETOOTH_OOB, MIME_VCARD,
    MIME_WIFI_WSC, SmartPosterAction, SmartPosterRecord, TextEncoding, TextRecord, URI_PREFIXES, UriRecord,
    VCardRecord, WifiAuthType, WifiConfig, WifiEncryptionType, build_aar_record, build_bluetooth_oob_record,
    build_empty_record, build_external_record, build_mime_record, build_smart_poster_record,
    build_text_record, build_uri_record, build_vcard_record, build_wifi_record, decode_aar_record,
    decode_bluetooth_oob_record, decode_smart_poster_record, decode_text_record, decode_uri_record,
    decode_vcard_record, decode_wifi_record, inspect_record,
};
pub use tlv::{
    TLV_LOCK_CONTROL, TLV_MEMORY_CONTROL, TLV_NDEF_MESSAGE, TLV_NULL, TLV_PROPRIETARY, TLV_TERMINATOR,
    TagCapacityCheck, Type2TagModel, check_type2_capacity, decode_type2_tlv, encode_type2_tlv,
    encode_type2_tlv_for_tag, type2_tlv_encoded_len,
};
