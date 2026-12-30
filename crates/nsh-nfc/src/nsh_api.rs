//! Native Shell (`nshm`) bindings exposing `Nfc` and `CardSession` to TSX.
//!
//! Pure NDEF/RTD/TLV/APDU/CC/ATR codecs are always permitted without OS capabilities;
//! PC/SC smart-card reader operations enforce `capabilities.application`.

#![forbid(unsafe_code)]

use libnfc::{
    BluetoothOobRecord, CapabilityContainer, CardConnectionInfo, CardProtocol, CommandApdu,
    DecodedRecordSummary, Disposition, MobilePlatformContract, NdefMessage, NdefRecord, NfcError, ParsedAtr,
    PcscProbeResult, ResponseApdu, ShareMode, SmartPosterRecord, TagCapacityCheck, TextEncoding, TextRecord,
    Type2TagModel, UriRecord, VCardRecord, WifiConfig,
};
use nsh_core::element::{Instance, JsError, System, class, module};

/// Authorizes PC/SC smart-card reader hardware access against Native Shell `System` capabilities.
///
/// Permits unrestricted standalone sessions and apps declaring `"application": true` in `nsh.json`.
pub fn authorize_pcsc_access(sys: &System, operation: &str) -> Result<(), NfcError> {
    if sys.access.is_unrestricted() || sys.access.allows_application() {
        return Ok(());
    }
    Err(NfcError::AccessDenied {
        message: format!(
            "nsh-nfc.{operation}() is not granted: add `\"application\": true` to capabilities in nsh.json"
        ),
        capability: "application".to_owned(),
        target: operation.to_owned(),
    })
}

/// Active PC/SC smart-card session handle exposed to Native Shell JS/TSX applications.
#[class]
pub struct CardSession {
    inner: libnfc::CardSession,
}

#[class]
impl CardSession {
    /// Whether this smart-card session is currently connected.
    #[getter]
    pub fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    /// Name of the PC/SC smart-card reader for this session.
    #[getter]
    pub fn reader(&self) -> String {
        self.inner.reader().to_owned()
    }

    /// Returns card connection metadata including raw and parsed ATR.
    pub fn info(&self) -> CardConnectionInfo {
        self.inner.info()
    }

    /// Transmits a structured ISO/IEC 7816-4 Command APDU (requires `capabilities.application`).
    pub fn transmit(&self, command: CommandApdu, sys: System) -> Result<ResponseApdu, JsError> {
        authorize_pcsc_access(&sys, "CardSession.transmit")?;
        self.inner.transmit_apdu(&command).map_err(Into::into)
    }

    /// Transmits raw APDU bytes to the connected smart card (requires `capabilities.application`).
    pub fn transmit_raw(&self, apdu_bytes: Vec<u8>, sys: System) -> Result<ResponseApdu, JsError> {
        authorize_pcsc_access(&sys, "CardSession.transmitRaw")?;
        self.inner.transmit_raw(&apdu_bytes).map_err(Into::into)
    }

    /// Disconnects the card session with an optional disposition (`"leave"` by default;
    /// requires `capabilities.application`).
    pub fn disconnect(&self, disposition: Option<Disposition>, sys: System) -> Result<(), JsError> {
        authorize_pcsc_access(&sys, "CardSession.disconnect")?;
        self.inner
            .disconnect(disposition.unwrap_or_default())
            .map_err(Into::into)
    }
}

/// NFC Forum NDEF codec, ISO/IEC 7816-4 APDU & Type 4 Tag engine, and PC/SC reader module.
#[module]
#[derive(Default)]
#[non_exhaustive]
pub struct Nfc;

#[module]
impl Nfc {
    // ── Pure NDEF binary codec (no OS capability required) ───────────────────────────────────

    /// Encodes one or more NDEF records into NFC Forum NDEF binary wire bytes.
    pub fn encode_ndef_message(records: Vec<NdefRecord>) -> Result<Vec<u8>, JsError> {
        libnfc::encode_ndef_message(&records).map_err(Into::into)
    }

    /// Encodes a single logical NDEF record into chunked frames of at most `chunkSize` bytes each.
    pub fn encode_ndef_chunked(record: NdefRecord, chunk_size: u32) -> Result<Vec<u8>, JsError> {
        libnfc::encode_ndef_chunked(&record, chunk_size as usize).map_err(Into::into)
    }

    /// Decodes an NFC Forum NDEF binary message, reassembling chunked records and validating bounds.
    pub fn decode_ndef_message(bytes: Vec<u8>) -> Result<NdefMessage, JsError> {
        libnfc::decode_ndef_message(&bytes).map_err(Into::into)
    }

    /// Decodes a hexadecimal string containing an NFC Forum NDEF binary message.
    pub fn decode_ndef_hex(hex: String) -> Result<NdefMessage, JsError> {
        let bytes = libnfc::decode_hex(&hex)?;
        libnfc::decode_ndef_message(&bytes).map_err(Into::into)
    }

    /// Decodes an NDEF binary message and returns rich semantic summaries for every record.
    pub fn inspect_ndef_message(bytes: Vec<u8>) -> Result<Vec<DecodedRecordSummary>, JsError> {
        let msg = libnfc::decode_ndef_message(&bytes)?;
        Ok(msg.records.iter().map(libnfc::inspect_record).collect())
    }

    /// Decodes a hexadecimal NDEF string and returns rich semantic summaries for every record.
    pub fn inspect_ndef_hex(hex: String) -> Result<Vec<DecodedRecordSummary>, JsError> {
        let bytes = libnfc::decode_hex(&hex)?;
        let msg = libnfc::decode_ndef_message(&bytes)?;
        Ok(msg.records.iter().map(libnfc::inspect_record).collect())
    }

    // ── Typed RTD, Wi-Fi WSC, Bluetooth OOB, vCard, MIME, AAR, External records ─────────────

    /// Builds an NFC Forum URI (`U`) record with longest-matching prefix compression (`0x00..=0x23`).
    pub fn build_uri_record(uri: String) -> Result<NdefRecord, JsError> {
        libnfc::build_uri_record(&uri).map_err(Into::into)
    }

    /// Decodes an NFC Forum URI (`U`) record.
    pub fn decode_uri_record(record: NdefRecord) -> Result<UriRecord, JsError> {
        libnfc::decode_uri_record(&record).map_err(Into::into)
    }

    /// Builds an NFC Forum Text (`T`) record with IANA language code and UTF-8 or UTF-16 encoding.
    pub fn build_text_record(
        text: String,
        language: String,
        encoding: Option<TextEncoding>,
    ) -> Result<NdefRecord, JsError> {
        libnfc::build_text_record(&text, &language, encoding.unwrap_or_default()).map_err(Into::into)
    }

    /// Decodes an NFC Forum Text (`T`) record.
    pub fn decode_text_record(record: NdefRecord) -> Result<TextRecord, JsError> {
        libnfc::decode_text_record(&record).map_err(Into::into)
    }

    /// Builds an NFC Forum Smart Poster (`Sp`) record with nested NDEF sub-records.
    pub fn build_smart_poster_record(poster: SmartPosterRecord) -> Result<NdefRecord, JsError> {
        libnfc::build_smart_poster_record(&poster).map_err(Into::into)
    }

    /// Decodes an NFC Forum Smart Poster (`Sp`) record.
    pub fn decode_smart_poster_record(record: NdefRecord) -> Result<SmartPosterRecord, JsError> {
        libnfc::decode_smart_poster_record(&record).map_err(Into::into)
    }

    /// Builds a Wi-Fi Simple Configuration (`application/vnd.wfa.wsc`) credential record.
    pub fn build_wifi_record(config: WifiConfig) -> Result<NdefRecord, JsError> {
        libnfc::build_wifi_record(&config).map_err(Into::into)
    }

    /// Decodes a Wi-Fi Simple Configuration (`application/vnd.wfa.wsc`) credential record.
    pub fn decode_wifi_record(record: NdefRecord) -> Result<WifiConfig, JsError> {
        libnfc::decode_wifi_record(&record).map_err(Into::into)
    }

    /// Builds a Bluetooth Out-Of-Band (`application/vnd.bluetooth.ep.oob`) record.
    pub fn build_bluetooth_oob_record(oob: BluetoothOobRecord) -> Result<NdefRecord, JsError> {
        libnfc::build_bluetooth_oob_record(&oob).map_err(Into::into)
    }

    /// Decodes a Bluetooth Out-Of-Band (`application/vnd.bluetooth.ep.oob`) record.
    pub fn decode_bluetooth_oob_record(record: NdefRecord) -> Result<BluetoothOobRecord, JsError> {
        libnfc::decode_bluetooth_oob_record(&record).map_err(Into::into)
    }

    /// Builds a vCard (`text/vcard`) NDEF record.
    pub fn build_vcard_record(card: VCardRecord) -> Result<NdefRecord, JsError> {
        libnfc::build_vcard_record(&card).map_err(Into::into)
    }

    /// Decodes a vCard (`text/vcard`) NDEF record.
    pub fn decode_vcard_record(record: NdefRecord) -> Result<VCardRecord, JsError> {
        libnfc::decode_vcard_record(&record).map_err(Into::into)
    }

    /// Builds a MIME Media (`TNF = media`) NDEF record.
    pub fn build_mime_record(mime_type: String, payload: Vec<u8>) -> Result<NdefRecord, JsError> {
        libnfc::build_mime_record(&mime_type, payload).map_err(Into::into)
    }

    /// Builds an Android Application Record (`android.com:pkg`).
    pub fn build_aar_record(package_name: String) -> Result<NdefRecord, JsError> {
        libnfc::build_aar_record(&package_name).map_err(Into::into)
    }

    /// Decodes an Android Application Record (`android.com:pkg`) into its package name.
    pub fn decode_aar_record(record: NdefRecord) -> Result<String, JsError> {
        libnfc::decode_aar_record(&record).map_err(Into::into)
    }

    /// Builds an NFC Forum External Type (`<domain>:<recordType>`) NDEF record.
    pub fn build_external_record(
        domain: String,
        record_type: String,
        payload: Vec<u8>,
    ) -> Result<NdefRecord, JsError> {
        libnfc::build_external_record(&domain, &record_type, payload).map_err(Into::into)
    }

    /// Builds an NFC Forum Empty (`TNF = empty`) NDEF record.
    pub fn build_empty_record() -> NdefRecord {
        libnfc::build_empty_record()
    }

    // ── Type 2 Tag (NTAG213/215/216) TLV framing & capacity checks ──────────────────────────

    /// Wraps raw NDEF bytes in Type 2 Tag TLV framing (`0x03 <len> <NDEF> 0xFE`).
    pub fn encode_type2_tlv(ndef_bytes: Vec<u8>) -> Result<Vec<u8>, JsError> {
        libnfc::encode_type2_tlv(&ndef_bytes).map_err(Into::into)
    }

    /// Extracts the NDEF Message TLV (`0x03`) payload from a Type 2 Tag TLV byte stream.
    pub fn decode_type2_tlv(tlv_bytes: Vec<u8>) -> Result<Vec<u8>, JsError> {
        libnfc::decode_type2_tlv(&tlv_bytes).map_err(Into::into)
    }

    /// Checks whether an NDEF message of `ndefBytesLen` bytes fits inside `tagModel`'s memory.
    pub fn check_type2_capacity(
        tag_model: Type2TagModel,
        ndef_bytes_len: u32,
    ) -> Result<TagCapacityCheck, JsError> {
        libnfc::check_type2_capacity(tag_model, ndef_bytes_len as usize).map_err(Into::into)
    }

    // ── ISO/IEC 7816-4 APDU, Type 4 Tag helpers & ATR parser ────────────────────────────────

    /// Encodes an ISO/IEC 7816-4 Command APDU across all 4 cases (short & extended Lc/Le).
    pub fn encode_command_apdu(command: CommandApdu) -> Result<Vec<u8>, JsError> {
        libnfc::encode_command_apdu(&command).map_err(Into::into)
    }

    /// Parses an ISO/IEC 7816-4 Command APDU wire byte buffer.
    pub fn parse_command_apdu(bytes: Vec<u8>) -> Result<CommandApdu, JsError> {
        libnfc::parse_command_apdu(&bytes).map_err(Into::into)
    }

    /// Parses an ISO/IEC 7816-4 Command APDU from a hexadecimal string.
    pub fn parse_command_apdu_hex(hex: String) -> Result<CommandApdu, JsError> {
        let bytes = libnfc::decode_hex(&hex)?;
        libnfc::parse_command_apdu(&bytes).map_err(Into::into)
    }

    /// Parses an ISO/IEC 7816-4 Response APDU wire buffer (`[Data] SW1 SW2`).
    pub fn parse_response_apdu(bytes: Vec<u8>) -> Result<ResponseApdu, JsError> {
        libnfc::parse_response_apdu(&bytes).map_err(Into::into)
    }

    /// Parses an ISO/IEC 7816-4 Response APDU from a hexadecimal string.
    pub fn parse_response_apdu_hex(hex: String) -> Result<ResponseApdu, JsError> {
        let bytes = libnfc::decode_hex(&hex)?;
        libnfc::parse_response_apdu(&bytes).map_err(Into::into)
    }

    /// Returns the standard ISO/IEC 7816-4 description for `(sw1, sw2)`.
    pub fn describe_status_word(sw1: u16, sw2: u16) -> Result<String, JsError> {
        let b1 = u8::try_from(sw1)
            .map_err(|_| NfcError::InvalidArgument(format!("sw1 must be 0..=255 (got {sw1})")))?;
        let b2 = u8::try_from(sw2)
            .map_err(|_| NfcError::InvalidArgument(format!("sw2 must be 0..=255 (got {sw2})")))?;
        Ok(libnfc::describe_status_word(b1, b2))
    }

    /// Builds the NFC Forum Type 4 Tag `SELECT NDEF Tag Application` (`D2760000850101`) Command APDU.
    pub fn select_ndef_application() -> CommandApdu {
        libnfc::select_ndef_application()
    }

    /// Builds an ISO/IEC 7816-4 `SELECT FILE` Command APDU (for example `0xE103` CC or `0xE104` NDEF).
    pub fn select_file(file_id: u16) -> CommandApdu {
        libnfc::select_file(file_id)
    }

    /// Builds an ISO/IEC 7816-4 `READ BINARY` Command APDU.
    pub fn read_binary(offset: u16, length: u32) -> Result<CommandApdu, JsError> {
        libnfc::read_binary(offset, length).map_err(Into::into)
    }

    /// Builds an ISO/IEC 7816-4 `UPDATE BINARY` Command APDU.
    pub fn update_binary(offset: u16, data: Vec<u8>) -> Result<CommandApdu, JsError> {
        libnfc::update_binary(offset, data).map_err(Into::into)
    }

    /// Parses an NFC Forum Type 4 Tag Capability Container (`CC`) byte buffer.
    pub fn parse_capability_container(bytes: Vec<u8>) -> Result<CapabilityContainer, JsError> {
        libnfc::parse_capability_container(&bytes).map_err(Into::into)
    }

    /// Parses an NFC Forum Type 4 Tag Capability Container (`CC`) from a hexadecimal string.
    pub fn parse_capability_container_hex(hex: String) -> Result<CapabilityContainer, JsError> {
        let bytes = libnfc::decode_hex(&hex)?;
        libnfc::parse_capability_container(&bytes).map_err(Into::into)
    }

    /// Parses an ISO/IEC 7816-3 Answer To Reset (ATR) byte buffer.
    pub fn parse_atr(bytes: Vec<u8>) -> Result<ParsedAtr, JsError> {
        libnfc::parse_atr(&bytes).map_err(Into::into)
    }

    /// Parses an ISO/IEC 7816-3 Answer To Reset (ATR) from a hexadecimal string.
    pub fn parse_atr_hex(hex: String) -> Result<ParsedAtr, JsError> {
        let bytes = libnfc::decode_hex(&hex)?;
        libnfc::parse_atr(&bytes).map_err(Into::into)
    }

    /// Encodes bytes as uppercase hexadecimal (optionally space-separated when `spaced === true`).
    pub fn to_hex(bytes: Vec<u8>, spaced: Option<bool>) -> String {
        if spaced.unwrap_or(false) {
            libnfc::encode_hex_spaced(&bytes)
        } else {
            libnfc::encode_hex(&bytes)
        }
    }

    /// Decodes a hexadecimal string (ignoring spaces, `:`, `-`, and `0x` prefix) into bytes.
    pub fn from_hex(hex: String) -> Result<Vec<u8>, JsError> {
        libnfc::decode_hex(&hex).map_err(Into::into)
    }

    /// Returns documented iOS (`CoreNFC`) and Android (`NfcAdapter`) mobile integration contracts.
    pub fn mobile_contracts() -> Vec<MobilePlatformContract> {
        libnfc::mobile_contracts()
    }

    /// Returns the documented iOS `CoreNFC` integration contract.
    pub fn ios_core_nfc_contract() -> MobilePlatformContract {
        libnfc::ios_corenfc_contract()
    }

    /// Returns the documented Android `NfcAdapter` / `IsoDep` integration contract.
    pub fn android_nfc_contract() -> MobilePlatformContract {
        libnfc::android_nfc_contract()
    }

    // ── Dynamic PC/SC Smart-Card Reader Bridge (requires `capabilities.application`) ────────

    /// Probes the host PC/SC smart-card runtime and discovers readers (requires `capabilities.application`).
    pub fn probe_pcsc(sys: System) -> Result<PcscProbeResult, JsError> {
        authorize_pcsc_access(&sys, "probePcsc")?;
        Ok(libnfc::probe_pcsc())
    }

    /// Lists connected PC/SC smart-card readers (requires `capabilities.application`).
    pub fn list_readers(sys: System) -> Result<Vec<String>, JsError> {
        authorize_pcsc_access(&sys, "listReaders")?;
        libnfc::list_readers().map_err(Into::into)
    }

    /// Connects to a smart card present in `reader` (requires `capabilities.application`).
    pub fn connect_card(
        reader: String,
        share_mode: Option<ShareMode>,
        protocol: Option<CardProtocol>,
        sys: System,
    ) -> Result<CardSession, JsError> {
        authorize_pcsc_access(&sys, "connectCard")?;
        let inner = libnfc::CardSession::connect(
            &reader,
            share_mode.unwrap_or_default(),
            protocol.unwrap_or_default(),
        )?;
        Ok(CardSession { inner })
    }

    /// Transmits a Command APDU over an open [`CardSession`] (requires `capabilities.application`).
    pub fn transmit_apdu(
        session: Instance<CardSession>,
        command: CommandApdu,
        sys: System,
    ) -> Result<ResponseApdu, JsError> {
        authorize_pcsc_access(&sys, "transmitApdu")?;
        if session.is_disposed() {
            return Err(NfcError::SessionClosed.into());
        }
        session
            .with(|s| s.inner.transmit_apdu(&command))
            .map_err(Into::into)
    }

    /// Disconnects an open [`CardSession`] (requires `capabilities.application`).
    pub fn disconnect_card(
        session: Instance<CardSession>,
        disposition: Option<Disposition>,
        sys: System,
    ) -> Result<(), JsError> {
        authorize_pcsc_access(&sys, "disconnectCard")?;
        if session.is_disposed() {
            return Ok(());
        }
        session
            .with(|s| s.inner.disconnect(disposition.unwrap_or_default()))
            .map_err(Into::into)
    }

    /// Reads an NDEF message from an NFC Forum Type 4 Tag on `reader` (requires `capabilities.application`).
    pub fn read_type4_ndef(reader: String, sys: System) -> Result<Vec<u8>, JsError> {
        authorize_pcsc_access(&sys, "readType4Ndef")?;
        libnfc::read_type4_ndef(&reader).map_err(Into::into)
    }

    /// Writes an NDEF message to an NFC Forum Type 4 Tag on `reader` (requires `capabilities.application`).
    pub fn write_type4_ndef(reader: String, ndef_bytes: Vec<u8>, sys: System) -> Result<u32, JsError> {
        authorize_pcsc_access(&sys, "writeType4Ndef")?;
        libnfc::write_type4_ndef(&reader, &ndef_bytes).map_err(Into::into)
    }
}
