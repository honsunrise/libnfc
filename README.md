# libnfc (`libnfc` + `nsh-nfc`)

Pure-Rust NFC Forum NDEF codec, Type 2/4 Tag framing, ISO/IEC 7816-4 APDU & ATR engine, and zero-link dynamic PC/SC smart-card reader bridge for Rust (`libnfc`) and Native Shell (`nsh-nfc`).

## Workspace Layout

| Crate | Path | Description |
| --- | --- | --- |
| `libnfc` | `.` | Pure-Rust NFC Forum NDEF codec, RTD/WSC/OOB/vCard/AAR builders, Type 2 Tag TLV framing, ISO/IEC 7816-4 APDU & Type 4 Tag Capability Container engine, ISO/IEC 7816-3 ATR parser, mobile contracts, and dynamic `libloading` PC/SC bridge (`default = []`, zero `nsh-core` dependency by default). |
| `nsh-nfc` | `crates/nsh-nfc` | Native Shell (`nshm`) module wrapper exporting `Nfc` and `CardSession` under `"nsh-nfc"` with capability enforcement (`#![forbid(unsafe_code)]`). |

## Capabilities

- **NFC Forum NDEF Binary Codec**: Full MB/ME/CF/SR/IL/TNF flag support, short and 32-bit payload lengths, optional record IDs, chunked record encoding & reassembly (`CF`), and strict bounds validation.
- **High-Level RTD & Media Builders / Decoders**:
  - **URI (`U`)**: All 36 NFC Forum URI identifier prefixes (`0x00..=0x23`) with longest-matching prefix compression.
  - **Text (`T`)**: UTF-8 and UTF-16 (BE/LE + BOM) with IANA language codes.
  - **Smart Poster (`Sp`)**: Nested NDEF message with URI, localized titles, action (`doAction`, `saveForLater`, `openForEditing`), target size, and MIME type.
  - **Wi-Fi Simple Configuration (`application/vnd.wfa.wsc`)**: Credential TLV (`0x100E`) encoder/decoder supporting Open, WPA-Personal, WPA2-Personal, WPA2-Enterprise, and WPA3-SAE with None/WEP/TKIP/AES.
  - **Bluetooth OOB (`application/vnd.bluetooth.ep.oob`)**, **vCard (`text/vcard`)**, **MIME Media**, **Android Application Record (`android.com:pkg`)**, **External Type**, and **Empty** records.
- **Type 2 Tag TLV Framing & Capacity**: `0x03 <1-or-3-byte len> <NDEF> 0xFE` framing and memory checks for NTAG213 (144 B), NTAG215 (504 B), NTAG216 (888 B), and MIFARE Ultralight variants.
- **ISO/IEC 7816-4 APDU, Type 4 Tag & ATR Engine**:
  - Command APDU wire encoder & parser across all 7 ISO 7816-4 cases (`Case1`, `Case2S`, `Case2E`, `Case3S`, `Case3E`, `Case4S`, `Case4E`).
  - Response APDU parser with comprehensive ISO/IEC 7816-4 `SW1`/`SW2` status descriptions.
  - Type 4 Tag helpers (`selectNdefApplication`, `selectFile`, `readBinary`, `updateBinary`) and Capability Container (`CC`) parser.
  - ISO/IEC 7816-3 Answer To Reset (`ATR`) parser with PC/SC Part 3 contactless card identification (MIFARE Classic/Ultralight, NTAG, DESFire, ISO 14443-4, FeliCa).
- **Dynamic PC/SC Smart-Card Reader Bridge**:
  - Lazily loads `libpcsclite.so.1` / `libpcsclite.so` (Linux), `PCSC.framework` (macOS), or `winscard.dll` (Windows) via `libloading` at runtime with zero compile-time C library linking.
  - Returns a structured `ERR_PCSC_UNAVAILABLE` error when the PC/SC library or daemon is absent.
- **Mobile Platform Contracts**: Documented iOS (`CoreNFC` / `NFCReaderUsageDescription`) and Android (`NfcAdapter` / `IsoDep` / `android.permission.NFC`) metadata contracts.

## NSH Capability Security Model

- Pure NDEF, RTD, Wi-Fi WSC, Bluetooth OOB, vCard, Type 2 TLV, APDU, Capability Container, ATR, and mobile contract APIs require **no** OS capabilities.
- Hardware PC/SC operations (`probePcsc`, `listReaders`, `connectCard`, `transmitApdu`, `disconnectCard`, `readType4Ndef`, `writeType4Ndef`) require `"application": true` in `nsh.json` (or unrestricted standalone mode).

## Rust Usage (`libnfc`)

```rust
use libnfc::{
    Type2TagModel, build_uri_record, check_type2_capacity, decode_ndef_message,
    decode_uri_record, encode_ndef_message, encode_type2_tlv,
};

let uri = build_uri_record("https://www.example.org/nfc")?;
let wire = encode_ndef_message(&[uri])?;
let tlv = encode_type2_tlv(&wire)?;
let check = check_type2_capacity(Type2TagModel::Ntag213, wire.len())?;
assert!(check.fits);

let decoded = decode_ndef_message(&wire)?;
let parsed = decode_uri_record(&decoded.records[0])?;
assert_eq!(parsed.uri, "https://www.example.org/nfc");
```

## Native Shell TSX Usage (`nsh-nfc`)

```tsx
import { Nfc } from "nsh-nfc";

const record = Nfc.buildWifiRecord({
  ssid: "Office-5G",
  authType: "wpa2Personal",
  encryptionType: "aes",
  networkKey: "TapToConnect2026",
});
const ndefBytes = Nfc.encodeNdefMessage([record]);
const capacity = Nfc.checkType2Capacity("ntag213", ndefBytes.length);
const probe = Nfc.probePcsc(); // requires capabilities.application
```

See [`crates/nsh-nfc/examples/nfc-studio/`](crates/nsh-nfc/examples/nfc-studio/) for a complete interactive NSH TSX application covering NDEF tag composition, Wi-Fi WSC & Bluetooth OOB tags, ISO/IEC 7816-4 APDU & Type 4 Tag inspection, and ATR / PC/SC reader diagnostics.

## License

Licensed under the [Apache License, Version 2.0](LICENSE-APACHE).
