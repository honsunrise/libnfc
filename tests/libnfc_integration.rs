//! Integration tests for `libnfc` using NFC Forum, WFA WSC, ISO/IEC 7816-4, ISO/IEC 7816-3,
//! and PC/SC Part 3 byte-exact specification vectors (zero mocks).

use libnfc::{
    ApduCase, AtrConvention, BluetoothOobRecord, CC_FILE_ID, CommandApdu, DEFAULT_NDEF_FILE_ID, NdefRecord,
    NfcError, ResponseApdu, SmartPosterAction, SmartPosterRecord, TextEncoding, TextRecord, Tnf,
    Type2TagModel, URI_PREFIXES, VCardRecord, WifiAuthType, WifiConfig, WifiEncryptionType,
    android_nfc_contract, build_aar_record, build_bluetooth_oob_record, build_empty_record,
    build_external_record, build_mime_record, build_smart_poster_record, build_text_record, build_uri_record,
    build_vcard_record, build_wifi_record, check_type2_capacity, decode_aar_record,
    decode_bluetooth_oob_record, decode_hex, decode_ndef_message, decode_smart_poster_record,
    decode_text_record, decode_type2_tlv, decode_uri_record, decode_vcard_record, decode_wifi_record,
    describe_status_word, encode_command_apdu, encode_hex, encode_ndef_chunked, encode_ndef_message,
    encode_type2_tlv, encode_type2_tlv_for_tag, inspect_record, ios_corenfc_contract, mobile_contracts,
    parse_atr, parse_capability_container, parse_command_apdu, parse_response_apdu, probe_pcsc, read_binary,
    read_type4_ndef_with, select_file, select_ndef_application, update_binary, write_type4_ndef_with,
};

#[test]
fn uri_record_spec_vector_and_all_36_prefixes() {
    // NFC Forum URI RTD byte-exact vector for "http://www.example.com"
    // Header 0xD1 (MB=1, ME=1, SR=1, TNF=0x01), TypeLen=1, PayloadLen=12, Type='U'(0x55), Prefix=0x01, "example.com"
    let rec = build_uri_record("http://www.example.com").expect("build URI");
    let wire = encode_ndef_message(&[rec]).expect("encode NDEF");
    assert_eq!(encode_hex(&wire), "D1010C55016578616D706C652E636F6D");

    let decoded = decode_ndef_message(&wire).expect("decode NDEF");
    assert_eq!(decoded.records.len(), 1);
    let uri = decode_uri_record(&decoded.records[0]).expect("decode URI");
    assert_eq!(uri.uri, "http://www.example.com");
    assert_eq!(uri.prefix_code, 0x01);
    assert_eq!(uri.prefix, "http://www.");

    // Verify longest-matching prefix compression across overlapping prefixes
    let https_www = build_uri_record("https://www.rust-lang.org").expect("https www");
    assert_eq!(https_www.payload[0], 0x02);
    let https_plain = build_uri_record("https://docs.rs").expect("https plain");
    assert_eq!(https_plain.payload[0], 0x04);
    let urn_epc_id = build_uri_record("urn:epc:id:sgtin:0614141.112345.400").expect("urn epc id");
    assert_eq!(urn_epc_id.payload[0], 0x1E);
    let urn_epc = build_uri_record("urn:epc:custom").expect("urn epc");
    assert_eq!(urn_epc.payload[0], 0x22);
    let urn_nfc = build_uri_record("urn:nfc:wkt:U").expect("urn nfc");
    assert_eq!(urn_nfc.payload[0], 0x23);
    let no_prefix = build_uri_record("custom://device/42").expect("no prefix");
    assert_eq!(no_prefix.payload[0], 0x00);

    // Exercise every single one of the 36 NFC Forum URI identifier codes (0x00..=0x23)
    assert_eq!(URI_PREFIXES.len(), 36);
    for (code, prefix) in URI_PREFIXES.iter().enumerate() {
        let full = if code == 0 {
            "scheme://host/path".to_owned()
        } else {
            format!("{prefix}node-{code}")
        };
        let r = build_uri_record(&full).expect("build prefix URI");
        assert_eq!(r.payload[0], code as u8, "expected prefix code 0x{code:02X} for {full}");
        let round = decode_uri_record(&r).expect("decode prefix URI");
        assert_eq!(round.uri, full);
        assert_eq!(round.prefix_code, code as u16);
    }

    // Reject out-of-range prefix code 0x24
    let bad = NdefRecord::new(Tnf::WellKnown, b"U".to_vec(), None, vec![0x24, b'a']);
    assert!(matches!(decode_uri_record(&bad), Err(NfcError::MalformedNdef(_))));
}

#[test]
fn text_record_utf8_and_utf16_vectors() {
    // NFC Forum Text RTD UTF-8 byte-exact vector: "Hello, World!" in "en"
    let rec = build_text_record("Hello, World!", "en", TextEncoding::Utf8).expect("build UTF-8 text");
    let wire = encode_ndef_message(&[rec]).expect("encode NDEF");
    assert_eq!(encode_hex(&wire), "D101105402656E48656C6C6F2C20576F726C6421");
    let msg = decode_ndef_message(&wire).expect("decode NDEF");
    let txt = decode_text_record(&msg.records[0]).expect("decode UTF-8 text");
    assert_eq!(txt.text, "Hello, World!");
    assert_eq!(txt.language, "en");
    assert_eq!(txt.encoding, TextEncoding::Utf8);

    // UTF-16 round-trip with multibyte CJK + emoji
    let utf16_rec =
        build_text_record("NFC 标签 🏷️", "zh-CN", TextEncoding::Utf16).expect("build UTF-16 text");
    assert_eq!(utf16_rec.payload[0], 0x85); // bit 7 = UTF-16, len("zh-CN") = 5
    let utf16_decoded = decode_text_record(&utf16_rec).expect("decode UTF-16 text");
    assert_eq!(utf16_decoded.text, "NFC 标签 🏷️");
    assert_eq!(utf16_decoded.language, "zh-CN");
    assert_eq!(utf16_decoded.encoding, TextEncoding::Utf16);

    // UTF-16LE with explicit BOM (0xFF, 0xFE)
    let mut le_payload = vec![0x82, b'e', b'n', 0xFF, 0xFE];
    for u in "Hi".encode_utf16() {
        le_payload.extend_from_slice(&u.to_le_bytes());
    }
    let le_rec = NdefRecord::new(Tnf::WellKnown, b"T".to_vec(), None, le_payload);
    let le_dec = decode_text_record(&le_rec).expect("decode UTF-16LE");
    assert_eq!(le_dec.text, "Hi");
    assert_eq!(le_dec.encoding, TextEncoding::Utf16);
}

#[test]
fn smart_poster_nested_ndef_round_trip() {
    let poster = SmartPosterRecord {
        uri: "https://www.example.org/nfc".to_owned(),
        titles: vec![
            TextRecord {
                text: "NFC Guide".to_owned(),
                language: "en".to_owned(),
                encoding: TextEncoding::Utf8,
            },
            TextRecord {
                text: "NFCガイド".to_owned(),
                language: "ja".to_owned(),
                encoding: TextEncoding::Utf8,
            },
        ],
        action: Some(SmartPosterAction::DoAction),
        size: Some(4096),
        mime_type: Some("text/html".to_owned()),
    };

    let rec = build_smart_poster_record(&poster).expect("build Smart Poster");
    let wire = encode_ndef_message(&[rec]).expect("encode Smart Poster NDEF");
    let decoded_msg = decode_ndef_message(&wire).expect("decode Smart Poster NDEF");
    let decoded = decode_smart_poster_record(&decoded_msg.records[0]).expect("decode Smart Poster");
    assert_eq!(decoded, poster);

    let summary = inspect_record(&decoded_msg.records[0]);
    assert_eq!(summary.kind, "smart-poster");
    assert!(summary.summary.contains("NFC Guide"));
}

#[test]
fn wifi_wsc_all_security_modes_and_byte_exact_tlvs() {
    let cases = [
        (WifiAuthType::Open, WifiEncryptionType::None, None),
        (WifiAuthType::WpaPersonal, WifiEncryptionType::Tkip, Some("legacy-pass")),
        (WifiAuthType::Wpa2Personal, WifiEncryptionType::Aes, Some("S3cur3P@ssphrase!")),
        (WifiAuthType::Wpa2Enterprise, WifiEncryptionType::Aes, Some("corp-secret")),
        (WifiAuthType::Wpa3Sae, WifiEncryptionType::Aes, Some("sae-strong-key-2026")),
    ];

    for (auth, enc, key) in cases {
        let cfg = WifiConfig {
            ssid: "Lab-NFC-5G".to_owned(),
            auth_type: auth,
            encryption_type: enc,
            network_key: key.map(str::to_owned),
            mac_address: Some("AA:BB:CC:DD:EE:FF".to_owned()),
            network_index: Some(1),
        };
        let rec = build_wifi_record(&cfg).expect("build Wi-Fi WSC");
        assert_eq!(rec.tnf, Tnf::Media);
        assert_eq!(rec.type_str(), Some("application/vnd.wfa.wsc"));
        // Starts with WSC Credential TLV 0x100E
        assert_eq!(&rec.payload[0..2], &[0x10, 0x0E]);

        let wire = encode_ndef_message(&[rec]).expect("encode Wi-Fi NDEF");
        let msg = decode_ndef_message(&wire).expect("decode Wi-Fi NDEF");
        let decoded = decode_wifi_record(&msg.records[0]).expect("decode Wi-Fi WSC");
        assert_eq!(decoded, cfg);

        let inspected = inspect_record(&msg.records[0]);
        assert_eq!(inspected.kind, "wifi");
        assert_eq!(inspected.wifi, Some(cfg));
    }
}

#[test]
fn bluetooth_oob_vcard_mime_aar_external_and_empty_records() {
    let bt = BluetoothOobRecord {
        mac_address: "01:23:45:67:89:AB".to_owned(),
        device_name: Some("NSH Speaker".to_owned()),
        class_of_device: Some("240414".to_owned()),
        simple_pairing_hash: Some("00112233445566778899AABBCCDDEEFF".to_owned()),
        simple_pairing_randomizer: Some("FFEEDDCCBBAA99887766554433221100".to_owned()),
    };
    let bt_rec = build_bluetooth_oob_record(&bt).expect("build BT OOB");
    // BD_ADDR on wire is little-endian: AB 89 67 45 23 01
    assert_eq!(&bt_rec.payload[2..8], &[0xAB, 0x89, 0x67, 0x45, 0x23, 0x01]);
    assert_eq!(decode_bluetooth_oob_record(&bt_rec).expect("decode BT OOB"), bt);

    let vcard = VCardRecord {
        full_name: "Ada Lovelace".to_owned(),
        organization: Some("Analytical Engine Labs".to_owned()),
        title: Some("Chief Architect".to_owned()),
        phone: Some("+1-555-0100".to_owned()),
        email: Some("ada@example.org".to_owned()),
        url: Some("https://example.org".to_owned()),
        raw_vcard: None,
    };
    let vc_rec = build_vcard_record(&vcard).expect("build vCard");
    let vc_dec = decode_vcard_record(&vc_rec).expect("decode vCard");
    assert_eq!(vc_dec.full_name, "Ada Lovelace");
    assert_eq!(vc_dec.organization.as_deref(), Some("Analytical Engine Labs"));
    assert_eq!(vc_dec.email.as_deref(), Some("ada@example.org"));

    let aar_rec = build_aar_record("dev.nsh.nfc.studio").expect("build AAR");
    assert_eq!(decode_aar_record(&aar_rec).expect("decode AAR"), "dev.nsh.nfc.studio");

    let mime_rec = build_mime_record("application/json", br#"{"ok":true}"#.to_vec()).expect("build MIME");
    let ext_rec =
        build_external_record("example.org", "sensor", vec![0xDE, 0xAD, 0xBE, 0xEF]).expect("build External");
    let mut id_rec = ext_rec.clone();
    id_rec.id = Some(b"rec-42".to_vec());

    // Multi-record message round-trip
    let multi = vec![bt_rec, vc_rec, aar_rec, mime_rec, id_rec];
    let wire = encode_ndef_message(&multi).expect("encode multi-record NDEF");
    let decoded = decode_ndef_message(&wire).expect("decode multi-record NDEF");
    assert_eq!(decoded.records, multi);

    // Empty record vector (0xD0 = MB|ME|SR|TNF=Empty, TypeLen=0, PayloadLen=0)
    let empty_wire = encode_ndef_message(&[build_empty_record()]).expect("encode Empty");
    assert_eq!(empty_wire, vec![0xD0, 0x00, 0x00]);
    let empty_dec = decode_ndef_message(&empty_wire).expect("decode Empty");
    assert_eq!(empty_dec.records.len(), 1);
    assert_eq!(empty_dec.records[0].tnf, Tnf::Empty);
}

#[test]
fn chunked_ndef_and_long_payload_and_malformed_validation() {
    // 400-byte payload (> 255 -> SR=0 long record in unchunked form)
    let large_payload: Vec<u8> = (0..400u16).map(|i| (i & 0xFF) as u8).collect();
    let rec = NdefRecord::new(
        Tnf::Media,
        b"application/octet-stream".to_vec(),
        Some(b"blob-1".to_vec()),
        large_payload.clone(),
    );

    // Unchunked long record round-trip
    let unchunked = encode_ndef_message(std::slice::from_ref(&rec)).expect("encode long record");
    assert_eq!(unchunked[0] & 0x10, 0); // SR flag cleared
    assert_eq!(decode_ndef_message(&unchunked).expect("decode long").records, vec![rec.clone()]);

    // Chunked into 64-byte chunks (7 frames: initial CF=1 + 5 middle CF=1 + final CF=0)
    let chunked = encode_ndef_chunked(&rec, 64).expect("encode chunked");
    assert_ne!(chunked[0] & 0x20, 0); // CF flag set on initial chunk
    let reassembled = decode_ndef_message(&chunked).expect("reassemble chunked");
    assert_eq!(reassembled.records.len(), 1);
    assert_eq!(reassembled.records[0], rec);

    // Malformed NDEF inputs must all be rejected cleanly
    assert!(decode_ndef_message(&[]).is_err());
    assert!(decode_ndef_message(&[0x50, 0x00, 0x00]).is_err()); // missing MB
    assert!(decode_ndef_message(&[0x90, 0x00, 0x00]).is_err()); // missing ME
    assert!(decode_ndef_message(&[0xD0, 0x00, 0x00, 0xFF]).is_err()); // trailing byte after ME
    assert!(decode_ndef_message(&[0xD7, 0x00, 0x00]).is_err()); // Reserved TNF 0x07
    assert!(decode_ndef_message(&[0xD6, 0x00, 0x00]).is_err()); // Unchanged without initial chunk
    assert!(decode_ndef_message(&[0xF1, 0x01, 0x01, b'U', 0x00]).is_err()); // CF + ME both set
    // Huge 32-bit payload length claiming 0x7FFFFFFF bytes in a tiny buffer
    assert!(decode_ndef_message(&[0xC2, 0x01, 0x7F, 0xFF, 0xFF, 0xFF, b'a']).is_err());
}

#[test]
fn type2_tlv_short_and_extended_framing_and_ntag_capacities() {
    // Short (< 255B) NDEF TLV
    let uri = build_uri_record("https://www.example.com").expect("URI");
    let ndef = encode_ndef_message(&[uri]).expect("NDEF");
    let tlv = encode_type2_tlv(&ndef).expect("short TLV");
    assert_eq!(tlv[0], 0x03);
    assert_eq!(tlv[1] as usize, ndef.len());
    assert_eq!(*tlv.last().expect("terminator"), 0xFE);
    assert_eq!(decode_type2_tlv(&tlv).expect("decode short TLV"), ndef);

    // Leading NULL (0x00) and Lock Control (0x01 len=3) TLVs skipped cleanly
    let mut with_prefix = vec![0x00, 0x01, 0x03, 0xA0, 0x0C, 0x34];
    with_prefix.extend_from_slice(&tlv);
    assert_eq!(decode_type2_tlv(&with_prefix).expect("decode prefixed TLV"), ndef);

    // Extended (>= 255B) 3-byte TLV length: 0x03 0xFF <hi> <lo> <payload> 0xFE
    let big_ndef = vec![0xAA; 300];
    let ext_tlv = encode_type2_tlv(&big_ndef).expect("extended TLV");
    assert_eq!(&ext_tlv[0..4], &[0x03, 0xFF, 0x01, 0x2C]);
    assert_eq!(ext_tlv.len(), 305);
    assert_eq!(decode_type2_tlv(&ext_tlv).expect("decode extended TLV"), big_ndef);

    // NTAG213 (144B), NTAG215 (504B), NTAG216 (888B) capacity verification
    let c213_ok = check_type2_capacity(Type2TagModel::Ntag213, 141).expect("NTAG213 exact fit");
    assert_eq!(c213_ok.user_memory_bytes, 144);
    assert_eq!(c213_ok.tlv_total_bytes, 144);
    assert!(c213_ok.fits);
    assert_eq!(c213_ok.remaining_bytes, 0);

    let c213_over = check_type2_capacity(Type2TagModel::Ntag213, 142).expect("NTAG213 overflow");
    assert!(!c213_over.fits);
    assert_eq!(c213_over.remaining_bytes, -1);
    assert!(matches!(
        encode_type2_tlv_for_tag(Type2TagModel::Ntag213, &[0u8; 142]),
        Err(NfcError::CapacityExceeded {
            capacity: 144,
            required: 145,
            ..
        })
    ));

    let c215 = check_type2_capacity(Type2TagModel::Ntag215, 499).expect("NTAG215 exact extended fit");
    assert_eq!(c215.user_memory_bytes, 504);
    assert_eq!(c215.tlv_total_bytes, 504); // 1 + 3 + 499 + 1
    assert!(c215.fits);

    let c216 = check_type2_capacity(Type2TagModel::Ntag216, 883).expect("NTAG216 exact extended fit");
    assert_eq!(c216.user_memory_bytes, 888);
    assert_eq!(c216.tlv_total_bytes, 888);
    assert!(c216.fits);
}

#[test]
fn iso7816_apdu_all_seven_cases_and_type4_tag_helpers() {
    // Case 1: no data, no Le
    let c1 = CommandApdu::new(0x00, 0xA4, 0x00, 0x00, vec![], None);
    assert_eq!(c1.apdu_case().expect("case1"), ApduCase::Case1);
    let b1 = encode_command_apdu(&c1).expect("enc1");
    assert_eq!(b1, vec![0x00, 0xA4, 0x00, 0x00]);
    assert_eq!(parse_command_apdu(&b1).expect("dec1"), c1);

    // Case 2S: short Le = 256 encodes as 0x00
    let c2s = CommandApdu::new(0x00, 0xB0, 0x00, 0x00, vec![], Some(256));
    assert_eq!(c2s.apdu_case().expect("case2s"), ApduCase::Case2Short);
    let b2s = encode_command_apdu(&c2s).expect("enc2s");
    assert_eq!(b2s, vec![0x00, 0xB0, 0x00, 0x00, 0x00]);
    assert_eq!(parse_command_apdu(&b2s).expect("dec2s"), c2s);

    // Case 2E: extended Le = 65536 encodes as 00 00 00
    let c2e = CommandApdu::new(0x00, 0xB0, 0x00, 0x00, vec![], Some(65_536));
    assert_eq!(c2e.apdu_case().expect("case2e"), ApduCase::Case2Extended);
    let b2e = encode_command_apdu(&c2e).expect("enc2e");
    assert_eq!(b2e, vec![0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00]);
    assert_eq!(parse_command_apdu(&b2e).expect("dec2e"), c2e);

    // Case 3S: short data (SELECT CC file 0xE103)
    let sel_cc = select_file(CC_FILE_ID);
    assert_eq!(sel_cc.apdu_case().expect("case3s"), ApduCase::Case3Short);
    let b3s = encode_command_apdu(&sel_cc).expect("enc3s");
    assert_eq!(encode_hex(&b3s), "00A4000C02E103");
    assert_eq!(parse_command_apdu(&b3s).expect("dec3s"), sel_cc);

    // Case 3E: extended data (300 bytes)
    let data_300 = vec![0x5A; 300];
    let c3e = update_binary(0x0002, data_300.clone()).expect("update_binary 300B");
    assert_eq!(c3e.apdu_case().expect("case3e"), ApduCase::Case3Extended);
    let b3e = encode_command_apdu(&c3e).expect("enc3e");
    assert_eq!(&b3e[0..7], &[0x00, 0xD6, 0x00, 0x02, 0x00, 0x01, 0x2C]);
    assert_eq!(b3e.len(), 307);
    assert_eq!(parse_command_apdu(&b3e).expect("dec3e"), c3e);

    // Case 4S: SELECT NDEF Tag Application AID D2760000850101 with Le=256 (0x00)
    let sel_aid = select_ndef_application();
    assert_eq!(sel_aid.apdu_case().expect("case4s"), ApduCase::Case4Short);
    let b4s = encode_command_apdu(&sel_aid).expect("enc4s");
    assert_eq!(encode_hex(&b4s), "00A4040007D276000085010100");
    assert_eq!(parse_command_apdu(&b4s).expect("dec4s"), sel_aid);

    // Case 4E: extended data (260 bytes) + extended Le (512)
    let c4e = CommandApdu::new(0x00, 0x82, 0x00, 0x00, vec![0x33; 260], Some(512));
    assert_eq!(c4e.apdu_case().expect("case4e"), ApduCase::Case4Extended);
    let b4e = encode_command_apdu(&c4e).expect("enc4e");
    assert_eq!(&b4e[0..7], &[0x00, 0x82, 0x00, 0x00, 0x00, 0x01, 0x04]);
    assert_eq!(&b4e[267..269], &[0x02, 0x00]);
    assert_eq!(parse_command_apdu(&b4e).expect("dec4e"), c4e);

    // READ BINARY helper
    let rb = read_binary(0x0000, 15).expect("read_binary");
    assert_eq!(encode_hex(&rb.to_bytes().expect("enc rb")), "00B000000F");

    // Response APDU & SW1/SW2 descriptions
    let ok_resp = parse_response_apdu(&[0xDE, 0xAD, 0x90, 0x00]).expect("ok resp");
    assert!(ok_resp.is_success);
    assert_eq!(ok_resp.status_word, 0x9000);
    assert_eq!(ok_resp.status_hex, "9000");
    assert_eq!(ok_resp.data, vec![0xDE, 0xAD]);
    assert!(ok_resp.status_description.contains("Success"));

    let not_found = parse_response_apdu(&[0x6A, 0x82]).expect("6A82");
    assert!(!not_found.is_success);
    assert!(not_found.status_description.contains("not found"));
    assert!(describe_status_word(0x63, 0xC3).contains("3 retry"));
    assert!(describe_status_word(0x61, 0x10).contains("16"));
    assert!(describe_status_word(0x6C, 0x0F).contains("15"));

    // Type 4 Tag Capability Container (CC) spec vector
    let cc_bytes = decode_hex("00 0F 20 00 3B 00 34 04 06 E1 04 00 FF 00 00").expect("CC hex");
    let cc = parse_capability_container(&cc_bytes).expect("parse CC");
    assert_eq!(cc.cc_length, 15);
    assert_eq!(cc.mapping_version, "2.0");
    assert_eq!(cc.mle, 0x003B);
    assert_eq!(cc.mlc, 0x0034);
    assert_eq!(cc.ndef_file_id, DEFAULT_NDEF_FILE_ID);
    assert_eq!(cc.ndef_file_id_hex, "E104");
    assert_eq!(cc.max_ndef_size, 255);
    assert!(cc.is_read_allowed);
    assert!(cc.is_write_allowed);
    assert_eq!(cc.write_access_label, "free");

    // Read-only CC (write_access = 0xFF)
    let ro_cc_bytes = decode_hex("00 0F 20 00 3B 00 34 04 06 E1 04 04 00 00 FF").expect("RO CC");
    let ro_cc = parse_capability_container(&ro_cc_bytes).expect("parse RO CC");
    assert!(ro_cc.is_read_allowed);
    assert!(!ro_cc.is_write_allowed);
    assert_eq!(ro_cc.write_access_label, "read-only");
    assert_eq!(ro_cc.max_ndef_size, 1024);

    // Reserved file ID 0xE103 in NDEF File Control TLV must fail
    let bad_cc = decode_hex("00 0F 20 00 3B 00 34 04 06 E1 03 00 FF 00 00").expect("bad CC");
    assert!(matches!(
        parse_capability_container(&bad_cc),
        Err(NfcError::MalformedCapabilityContainer(_))
    ));
}

#[test]
fn iso7816_atr_and_pcsc_contactless_card_identification() {
    // PC/SC Part 3 MIFARE Classic 1K ATR
    let mifare_1k =
        decode_hex("3B 8F 80 01 80 4F 0C A0 00 00 03 06 03 00 01 00 00 00 00 6A").expect("MIFARE 1K hex");
    let parsed_1k = parse_atr(&mifare_1k).expect("parse MIFARE 1K ATR");
    assert_eq!(parsed_1k.convention, AtrConvention::Direct);
    assert_eq!(parsed_1k.protocols, vec![0, 1]);
    assert_eq!(parsed_1k.tck_valid, Some(true));
    assert!(parsed_1k.is_pcsc_storage_card);
    assert_eq!(parsed_1k.card_standard.as_deref(), Some("ISO 14443A Part 3"));
    assert_eq!(parsed_1k.card_name.as_deref(), Some("MIFARE Classic 1K"));

    // PC/SC Part 3 MIFARE Ultralight / NTAG ATR
    let ultralight =
        decode_hex("3B 8F 80 01 80 4F 0C A0 00 00 03 06 03 00 03 00 00 00 00 68").expect("Ultralight hex");
    let parsed_ul = parse_atr(&ultralight).expect("parse Ultralight ATR");
    assert_eq!(parsed_ul.tck_valid, Some(true));
    assert_eq!(parsed_ul.card_name.as_deref(), Some("MIFARE Ultralight / NTAG"));

    // PC/SC Part 3 FeliCa ATR
    let felica =
        decode_hex("3B 8F 80 01 80 4F 0C A0 00 00 03 06 11 00 3B 00 00 00 00 42").expect("FeliCa hex");
    let parsed_felica = parse_atr(&felica).expect("parse FeliCa ATR");
    assert_eq!(parsed_felica.tck_valid, Some(true));
    assert_eq!(parsed_felica.card_standard.as_deref(), Some("FeliCa (212 kbps)"));
    assert_eq!(parsed_felica.card_name.as_deref(), Some("FeliCa"));

    // NXP MIFARE DESFire ISO 14443-4 ATR
    let desfire = decode_hex("3B 81 80 01 80 80").expect("DESFire hex");
    let parsed_df = parse_atr(&desfire).expect("parse DESFire ATR");
    assert_eq!(parsed_df.tck_valid, Some(true));
    assert_eq!(parsed_df.card_standard.as_deref(), Some("ISO 14443-4"));
    assert!(
        parsed_df
            .card_name
            .as_deref()
            .unwrap_or_default()
            .contains("DESFire")
    );

    // Bad TCK checksum is surfaced accurately (`tck_valid == Some(false)`)
    let mut bad_tck = mifare_1k.clone();
    *bad_tck.last_mut().expect("last") ^= 0xFF;
    let parsed_bad = parse_atr(&bad_tck).expect("parse bad TCK");
    assert_eq!(parsed_bad.tck_valid, Some(false));

    // Inverse convention T=0 card without TCK
    let inv = parse_atr(&[0x3F, 0x02, 0x4F, 0x4B]).expect("parse inverse ATR");
    assert_eq!(inv.convention, AtrConvention::Inverse);
    assert_eq!(inv.protocols, vec![0]);
    assert_eq!(inv.tck, None);
    assert_eq!(inv.historical_bytes, vec![0x4F, 0x4B]);
}

#[test]
fn mobile_contracts_and_live_non_fatal_pcsc_probe() {
    let ios = ios_corenfc_contract();
    assert_eq!(ios.platform, "ios");
    assert_eq!(ios.framework, "CoreNFC");
    assert!(
        ios.required_permissions
            .iter()
            .any(|p| p == "NFCReaderUsageDescription")
    );

    let android = android_nfc_contract();
    assert_eq!(android.platform, "android");
    assert!(
        android
            .required_permissions
            .iter()
            .any(|p| p == "android.permission.NFC")
    );
    assert_eq!(mobile_contracts().len(), 2);

    // Live non-fatal PC/SC probe on host OS
    let probe = probe_pcsc();
    assert!(!probe.platform.is_empty());
    if probe.available {
        assert!(probe.daemon_running);
        assert!(probe.library_path.is_some());
        assert_eq!(probe.reader_count as usize, probe.readers.len());
        assert!(probe.error_code.is_none());
    } else {
        assert_eq!(probe.error_code.as_deref(), Some("ERR_PCSC_UNAVAILABLE"));
        assert!(probe.error_message.is_some());
    }
}

#[test]
fn ndef_rejects_empty_type_on_typed_tnf_and_chunked_1byte_roundtrips() {
    for tnf in [Tnf::WellKnown, Tnf::Media, Tnf::AbsoluteUri, Tnf::External] {
        let bad = NdefRecord::new(tnf, Vec::new(), None, b"x".to_vec());
        assert!(
            matches!(encode_ndef_message(&[bad]), Err(NfcError::MalformedNdef(_))),
            "encode must reject empty type for {tnf:?}"
        );
        // Wire frame: MB|ME|SR|tnf, TYPE_LEN=0, PAYLOAD_LEN=1, payload='x'
        let wire = [0xD0 | tnf.as_u8(), 0x00, 0x01, b'x'];
        assert!(
            matches!(decode_ndef_message(&wire), Err(NfcError::MalformedNdef(_))),
            "decode must reject empty type for {tnf:?}"
        );
        // Chunked initial frame with TYPE_LEN=0: MB|CF|SR|tnf followed by ME|SR|Unchanged
        let chunked_wire = [0xB0 | tnf.as_u8(), 0x00, 0x01, b'x', 0x56, 0x00, 0x01, b'y'];
        assert!(
            matches!(decode_ndef_message(&chunked_wire), Err(NfcError::MalformedNdef(_))),
            "decode must reject chunked initial frame with empty type for {tnf:?}"
        );
    }

    // Valid adjacent control: TNF=Unknown with empty type still succeeds
    let unk = NdefRecord::new(Tnf::Unknown, Vec::new(), None, b"opaque".to_vec());
    let unk_wire = encode_ndef_message(std::slice::from_ref(&unk)).expect("encode Unknown");
    assert_eq!(decode_ndef_message(&unk_wire).expect("decode Unknown").records, vec![unk]);

    // 1-byte chunking round-trip without intermediate slice allocation
    let rec = build_mime_record("application/octet-stream", (0u8..=127).collect()).expect("mime");
    let chunked = encode_ndef_chunked(&rec, 1).expect("1-byte chunked");
    let decoded = decode_ndef_message(&chunked).expect("decode 1-byte chunked");
    assert_eq!(decoded.records, vec![rec]);
}

#[test]
fn smart_poster_rejects_duplicate_singleton_subrecords_and_wifi_enforces_decode_bounds() {
    let uri = build_uri_record("https://example.org").expect("uri");
    let act1 = NdefRecord::new(Tnf::WellKnown, b"act".to_vec(), None, vec![0x00]);
    let act2 = NdefRecord::new(Tnf::WellKnown, b"act".to_vec(), None, vec![0x01]);
    let dup_act_sp = NdefRecord::new(
        Tnf::WellKnown,
        b"Sp".to_vec(),
        None,
        encode_ndef_message(&[uri.clone(), act1, act2]).expect("nested"),
    );
    assert!(matches!(
        decode_smart_poster_record(&dup_act_sp),
        Err(NfcError::MalformedNdef(_))
    ));

    let s1 = NdefRecord::new(Tnf::WellKnown, b"s".to_vec(), None, 100u32.to_be_bytes().to_vec());
    let s2 = NdefRecord::new(Tnf::WellKnown, b"s".to_vec(), None, 200u32.to_be_bytes().to_vec());
    let dup_s_sp = NdefRecord::new(
        Tnf::WellKnown,
        b"Sp".to_vec(),
        None,
        encode_ndef_message(&[uri.clone(), s1, s2]).expect("nested"),
    );
    assert!(matches!(decode_smart_poster_record(&dup_s_sp), Err(NfcError::MalformedNdef(_))));

    let t1 = NdefRecord::new(Tnf::WellKnown, b"t".to_vec(), None, b"text/html".to_vec());
    let t2 = NdefRecord::new(Tnf::WellKnown, b"t".to_vec(), None, b"text/plain".to_vec());
    let dup_t_sp = NdefRecord::new(
        Tnf::WellKnown,
        b"Sp".to_vec(),
        None,
        encode_ndef_message(&[uri, t1, t2]).expect("nested"),
    );
    assert!(matches!(decode_smart_poster_record(&dup_t_sp), Err(NfcError::MalformedNdef(_))));

    // Wi-Fi WSC decode must reject >32B SSID, empty SSID, and >64B network key
    let build_raw_wsc = |ssid: &[u8], key: &[u8]| -> NdefRecord {
        let mut cred = Vec::new();
        cred.extend_from_slice(&[0x10, 0x45]);
        cred.extend_from_slice(&(ssid.len() as u16).to_be_bytes());
        cred.extend_from_slice(ssid);
        cred.extend_from_slice(&[0x10, 0x03, 0x00, 0x02, 0x00, 0x20]); // WPA2-Personal
        cred.extend_from_slice(&[0x10, 0x0F, 0x00, 0x02, 0x00, 0x08]); // AES
        cred.extend_from_slice(&[0x10, 0x27]);
        cred.extend_from_slice(&(key.len() as u16).to_be_bytes());
        cred.extend_from_slice(key);
        let mut payload = vec![0x10, 0x0E];
        payload.extend_from_slice(&(cred.len() as u16).to_be_bytes());
        payload.extend_from_slice(&cred);
        NdefRecord::new(Tnf::Media, b"application/vnd.wfa.wsc".to_vec(), None, payload)
    };

    assert!(matches!(
        decode_wifi_record(&build_raw_wsc(b"", b"secret123")),
        Err(NfcError::MalformedNdef(_))
    ));
    assert!(matches!(
        decode_wifi_record(&build_raw_wsc(&[b'A'; 33], b"secret123")),
        Err(NfcError::MalformedNdef(_))
    ));
    assert!(matches!(
        decode_wifi_record(&build_raw_wsc(b"ValidSSID", &[b'K'; 65])),
        Err(NfcError::MalformedNdef(_))
    ));

    // Exact boundary (32B SSID + 64B key) must succeed and round-trip cleanly
    let max_valid = decode_wifi_record(&build_raw_wsc(&[b'A'; 32], &[b'K'; 64])).expect("max valid WSC");
    assert_eq!(max_valid.ssid.len(), 32);
    assert_eq!(max_valid.network_key.as_deref().map(str::len), Some(64));
    assert!(build_wifi_record(&max_valid).is_ok());
}

#[test]
fn atr_t0_only_rejects_trailing_byte() {
    // Valid T=0 only ATR without TCK
    let valid_t0 = parse_atr(&[0x3B, 0x00]).expect("valid T=0 ATR");
    assert_eq!(valid_t0.protocols, vec![0]);
    assert_eq!(valid_t0.tck, None);
    assert_eq!(valid_t0.tck_valid, None);

    // Extra byte after T=0 only ATR must be rejected
    assert!(matches!(parse_atr(&[0x3B, 0x00, 0x00]), Err(NfcError::MalformedAtr(_))));
}

#[test]
fn type4_tag_long_cc_and_write_offset_preflight() {
    // 23-byte CC: 7-byte header + 8-byte Proprietary File Control TLV (0x05) + 8-byte NDEF TLV (0x04)
    let long_cc = decode_hex(
        "00 17 20 00 10 00 20 \
         05 06 E1 05 00 40 00 00 \
         04 06 E1 04 9C 40 00 00",
    )
    .expect("long CC hex");
    assert_eq!(long_cc.len(), 23);

    let initial_ndef = encode_ndef_message(&[build_uri_record("https://example.org/t4").expect("uri")])
        .expect("initial ndef");
    let mut ndef_file = vec![0u8; 40_000];
    ndef_file[0..2].copy_from_slice(&(initial_ndef.len() as u16).to_be_bytes());
    ndef_file[2..2 + initial_ndef.len()].copy_from_slice(&initial_ndef);

    // Simulated Type 4 Tag ISO 7816-4 state machine (pure data, zero mocks)
    #[derive(Clone, Copy)]
    enum SelectedFile {
        None,
        Cc,
        Ndef,
    }
    let mut selected = SelectedFile::None;
    let update_count = std::cell::Cell::new(0usize);

    let mut transceive = |cmd: &CommandApdu| -> libnfc::Result<ResponseApdu> {
        match cmd.ins {
            0xA4 => {
                if cmd.p1 == 0x04 {
                    selected = SelectedFile::None;
                    Ok(ResponseApdu::new(Vec::new(), 0x90, 0x00))
                } else if cmd.data == [0xE1, 0x03] {
                    selected = SelectedFile::Cc;
                    Ok(ResponseApdu::new(Vec::new(), 0x90, 0x00))
                } else if cmd.data == [0xE1, 0x04] {
                    selected = SelectedFile::Ndef;
                    Ok(ResponseApdu::new(Vec::new(), 0x90, 0x00))
                } else {
                    Ok(ResponseApdu::new(Vec::new(), 0x6A, 0x82))
                }
            },
            0xB0 => {
                let offset = u16::from_be_bytes([cmd.p1 as u8, cmd.p2 as u8]) as usize;
                let len = cmd.le.unwrap_or(0) as usize;
                let src = match selected {
                    SelectedFile::Cc => &long_cc[..],
                    SelectedFile::Ndef => &ndef_file[..],
                    SelectedFile::None => return Ok(ResponseApdu::new(Vec::new(), 0x69, 0x86)),
                };
                if offset + len > src.len() {
                    return Ok(ResponseApdu::new(Vec::new(), 0x6B, 0x00));
                }
                Ok(ResponseApdu::new(src[offset..offset + len].to_vec(), 0x90, 0x00))
            },
            0xD6 => {
                update_count.set(update_count.get() + 1);
                let offset = u16::from_be_bytes([cmd.p1 as u8, cmd.p2 as u8]) as usize;
                if matches!(selected, SelectedFile::Ndef) && offset + cmd.data.len() <= ndef_file.len() {
                    ndef_file[offset..offset + cmd.data.len()].copy_from_slice(&cmd.data);
                    Ok(ResponseApdu::new(Vec::new(), 0x90, 0x00))
                } else {
                    Ok(ResponseApdu::new(Vec::new(), 0x6A, 0x84))
                }
            },
            _ => Ok(ResponseApdu::new(Vec::new(), 0x6D, 0x00)),
        }
    };

    // 1. Read works with 23-byte CC (CCLEN > 15, chunked by MLe=16)
    let read_back = read_type4_ndef_with(&mut transceive).expect("read with 23-byte CC");
    assert_eq!(read_back, initial_ndef);

    // 2. Writing 33,000-byte NDEF (fits 40,000B max_ndef_size, exceeds 0x7FFF short UPDATE BINARY offset)
    //    must fail BEFORE resetting NLEN=0 on the tag!
    let huge_rec = build_mime_record("application/octet-stream", vec![0x55; 33_000]).expect("huge mime");
    let huge_ndef = encode_ndef_message(&[huge_rec]).expect("huge ndef");
    let err = write_type4_ndef_with(&huge_ndef, &mut transceive).expect_err("must reject >0x7FFF offset");
    assert!(matches!(err, NfcError::InvalidArgument(_)));
    assert_eq!(
        update_count.get(),
        0,
        "must not mutate card NLEN before validating write offsets"
    );
    // Original NDEF on the card must remain completely intact!
    assert_eq!(
        read_type4_ndef_with(&mut transceive).expect("original NDEF preserved"),
        initial_ndef
    );

    // 3. Valid write with 23-byte CC succeeds and commits new NDEF
    let new_ndef = encode_ndef_message(&[
        build_text_record("Updated Type 4 Tag", "en", TextEncoding::Utf8).expect("text")
    ])
    .expect("new ndef");
    let written = write_type4_ndef_with(&new_ndef, &mut transceive).expect("write with 23-byte CC");
    assert_eq!(written as usize, new_ndef.len());
    assert_eq!(read_type4_ndef_with(&mut transceive).expect("read updated"), new_ndef);
}

#[test]
fn type4_tag_caps_chunks_to_short_apdu_bounds_when_cc_advertises_larger_mle_mlc() {
    // CC advertising MLe=512 (0x0200), MLc=300 (0x012C), max NDEF size=1024 (0x0400)
    let cc = decode_hex("00 0F 20 02 00 01 2C 04 06 E1 04 04 00 00 00").expect("CC hex");
    let mut ndef_file = vec![0u8; 1024];

    #[derive(Clone, Copy)]
    enum SelectedFile {
        None,
        Cc,
        Ndef,
    }
    let mut selected = SelectedFile::None;

    // Short-APDU-only reader/tag rejecting any extended Command APDU (data.len() > 255 or le > 256)
    let mut short_apdu_transceive = |cmd: &CommandApdu| -> libnfc::Result<ResponseApdu> {
        let case = cmd.apdu_case()?;
        assert!(
            !matches!(
                case,
                ApduCase::Case2Extended | ApduCase::Case3Extended | ApduCase::Case4Extended
            ),
            "Type 4 read/write must not emit extended APDU ({case:?})"
        );
        match cmd.ins {
            0xA4 => {
                if cmd.p1 == 0x04 {
                    selected = SelectedFile::None;
                } else if cmd.data == [0xE1, 0x03] {
                    selected = SelectedFile::Cc;
                } else if cmd.data == [0xE1, 0x04] {
                    selected = SelectedFile::Ndef;
                } else {
                    return Ok(ResponseApdu::new(Vec::new(), 0x6A, 0x82));
                }
                Ok(ResponseApdu::new(Vec::new(), 0x90, 0x00))
            },
            0xB0 => {
                let offset = u16::from_be_bytes([cmd.p1 as u8, cmd.p2 as u8]) as usize;
                let len = cmd.le.unwrap_or(0) as usize;
                let src = match selected {
                    SelectedFile::Cc => &cc[..],
                    SelectedFile::Ndef => &ndef_file[..],
                    SelectedFile::None => return Ok(ResponseApdu::new(Vec::new(), 0x69, 0x86)),
                };
                Ok(ResponseApdu::new(src[offset..offset + len].to_vec(), 0x90, 0x00))
            },
            0xD6 => {
                let offset = u16::from_be_bytes([cmd.p1 as u8, cmd.p2 as u8]) as usize;
                ndef_file[offset..offset + cmd.data.len()].copy_from_slice(&cmd.data);
                Ok(ResponseApdu::new(Vec::new(), 0x90, 0x00))
            },
            _ => Ok(ResponseApdu::new(Vec::new(), 0x6D, 0x00)),
        }
    };

    // 300-byte NDEF payload (> 255B) must split into <=255B UPDATE BINARY and <=256B READ BINARY chunks
    let rec = build_mime_record("application/octet-stream", vec![0xAB; 300]).expect("300B mime");
    let ndef = encode_ndef_message(&[rec]).expect("encode 300B ndef");
    assert!(ndef.len() > 256);

    let written = write_type4_ndef_with(&ndef, &mut short_apdu_transceive).expect("short-APDU write");
    assert_eq!(written as usize, ndef.len());
    let read_back = read_type4_ndef_with(&mut short_apdu_transceive).expect("short-APDU read");
    assert_eq!(read_back, ndef);
}
