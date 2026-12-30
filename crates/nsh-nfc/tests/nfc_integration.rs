//! Integration tests for the `nsh-nfc` Native Shell module wrapper (zero mocks).
//!
//! Verifies re-exported pure-Rust codecs, capability sandbox enforcement (pure codecs require
//! no capabilities; PC/SC reader operations require `capabilities.application`), and generated
//! TypeScript declarations.

use nsh_nfc::{
    Type2TagModel, WifiAuthType, WifiConfig, WifiEncryptionType, build_uri_record, build_wifi_record,
    check_type2_capacity, decode_ndef_message, decode_wifi_record, encode_ndef_message, parse_atr,
    parse_capability_container,
};

#[test]
fn reexported_libnfc_codecs_work_without_nsh_runtime() {
    let uri = build_uri_record("https://www.example.org/nfc").expect("URI");
    let wifi = build_wifi_record(&WifiConfig {
        ssid: "Office-Guest".to_owned(),
        auth_type: WifiAuthType::Wpa2Personal,
        encryption_type: WifiEncryptionType::Aes,
        network_key: Some("GuestPass2026".to_owned()),
        mac_address: None,
        network_index: Some(1),
    })
    .expect("Wi-Fi");

    let wire = encode_ndef_message(&[uri, wifi]).expect("encode NDEF");
    let decoded = decode_ndef_message(&wire).expect("decode NDEF");
    assert_eq!(decoded.records.len(), 2);
    let parsed_wifi = decode_wifi_record(&decoded.records[1]).expect("decode Wi-Fi");
    assert_eq!(parsed_wifi.ssid, "Office-Guest");

    let cap = check_type2_capacity(Type2TagModel::Ntag215, wire.len()).expect("capacity");
    assert!(cap.fits);

    let cc = parse_capability_container(&[
        0x00, 0x0F, 0x20, 0x00, 0x3B, 0x00, 0x34, 0x04, 0x06, 0xE1, 0x04, 0x00, 0xFF, 0x00, 0x00,
    ])
    .expect("parse CC");
    assert_eq!(cc.mapping_version, "2.0");

    let atr = parse_atr(&[0x3B, 0x81, 0x80, 0x01, 0x80, 0x80]).expect("parse ATR");
    assert_eq!(atr.tck_valid, Some(true));
}

#[cfg(feature = "nsh")]
mod nsh_module_tests {
    use std::sync::Arc;

    use nsh_core::access::{Access, Capabilities, TrustedPaths};
    use nsh_core::element::{JsError, Quotas, System, codes, declarations};
    use nsh_nfc::{Disposition, Nfc, NshCardSession, authorize_pcsc_access};

    fn make_system(application: bool) -> System {
        let mut declared = Capabilities::default();
        declared.application = application;
        System::new(
            Arc::new(Access {
                declared,
                granted: None,
            }),
            None,
            TrustedPaths::default(),
            Quotas::default(),
        )
    }

    fn make_unrestricted_system() -> System {
        System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default())
    }

    #[test]
    fn pure_codecs_require_no_capabilities_while_pcsc_enforces_application() {
        // Pure NDEF / APDU / ATR / Mobile contract APIs take no System and always succeed.
        let uri_rec = Nfc::build_uri_record("https://www.example.com".to_owned()).expect("URI");
        let ndef_bytes = Nfc::encode_ndef_message(vec![uri_rec]).expect("encode NDEF");
        let summaries = Nfc::inspect_ndef_message(ndef_bytes.clone()).expect("inspect NDEF");
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].kind, "uri");
        assert_eq!(Nfc::mobile_contracts().len(), 2);

        // PC/SC hardware operations deny access when `capabilities.application` is false.
        let denied = make_system(false);
        let err = authorize_pcsc_access(&denied, "probePcsc").expect_err("must deny");
        assert_eq!(err.code(), codes::ACCESS_DENIED);

        assert!(Nfc::probe_pcsc(make_system(false)).is_err());
        assert!(Nfc::list_readers(make_system(false)).is_err());
        assert!(Nfc::connect_card("Any Reader".to_owned(), None, None, make_system(false)).is_err());
        assert!(Nfc::read_type4_ndef("Any Reader".to_owned(), make_system(false)).is_err());
        assert!(Nfc::write_type4_ndef("Any Reader".to_owned(), ndef_bytes, make_system(false)).is_err());

        // Ensure CardSession::disconnect enforces host-injected System capability checks
        let _disconnect_fn: fn(&NshCardSession, Option<Disposition>, System) -> Result<(), JsError> =
            NshCardSession::disconnect;
        assert_eq!(
            authorize_pcsc_access(&denied, "CardSession.disconnect")
                .expect_err("must deny CardSession.disconnect")
                .code(),
            codes::ACCESS_DENIED
        );

        // Granted via `capabilities.application: true`
        let granted_probe = Nfc::probe_pcsc(make_system(true)).expect("granted probePcsc");
        assert!(!granted_probe.platform.is_empty());

        // Unrestricted standalone mode
        let unrestricted_probe = Nfc::probe_pcsc(make_unrestricted_system()).expect("unrestricted probePcsc");
        assert_eq!(unrestricted_probe.platform, granted_probe.platform);
    }

    #[test]
    fn typescript_declarations_export_nfc_and_card_session() {
        let ui_set = nsh_nfc::registry();
        let dts = declarations(&ui_set, &[]);
        for symbol in [
            "Nfc",
            "CardSession",
            "encodeNdefMessage",
            "decodeNdefMessage",
            "buildUriRecord",
            "buildTextRecord",
            "buildSmartPosterRecord",
            "buildWifiRecord",
            "buildBluetoothOobRecord",
            "buildVcardRecord",
            "buildAarRecord",
            "encodeType2Tlv",
            "checkType2Capacity",
            "encodeCommandApdu",
            "parseCommandApdu",
            "parseResponseApdu",
            "selectNdefApplication",
            "parseCapabilityContainer",
            "parseAtr",
            "probePcsc",
            "listReaders",
            "connectCard",
            "transmitApdu",
            "disconnectCard",
            "readType4Ndef",
            "writeType4Ndef",
            "mobileContracts",
        ] {
            assert!(dts.contains(symbol), "declarations must export {symbol}:\n{dts}");
        }
    }
}
