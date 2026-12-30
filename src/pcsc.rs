//! Dynamic PC/SC smart-card reader bridge loaded at runtime via `libloading`.
//!
//! Zero compile-time C library linking is required. On Linux (`libpcsclite.so.1`,
//! `libpcsclite.so`), macOS (`/System/Library/Frameworks/PCSC.framework/PCSC`), and Windows
//! (`winscard.dll`), the system PC/SC library is loaded lazily on demand. When the library or
//! daemon is absent, operations return a structured [`NfcError::PcscUnavailable`]
//! (`ERR_PCSC_UNAVAILABLE`).

#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(feature = "nsh")]
use nsh_core::element::{JsObject, PropEnum};
use serde::{Deserialize, Serialize};

use crate::apdu::{
    CC_FILE_ID, CapabilityContainer, CommandApdu, ResponseApdu, parse_capability_container, read_binary,
    select_file, select_ndef_application, update_binary,
};
use crate::atr::ParsedAtr;
use crate::error::{NfcError, Result};
use crate::ndef::decode_ndef_message;

/// PC/SC card sharing mode passed to `SCardConnect`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum ShareMode {
    /// Allow other applications to share access to the card (`SCARD_SHARE_SHARED`).
    #[default]
    Shared,
    /// Acquire exclusive access to the card (`SCARD_SHARE_EXCLUSIVE`).
    Exclusive,
    /// Connect directly to the reader without resetting or negotiating card protocol (`SCARD_SHARE_DIRECT`).
    Direct,
}

/// Smart-card transmission protocol negotiated via `SCardConnect`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum CardProtocol {
    /// Negotiate either `T=0` or `T=1` (`SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1`).
    #[default]
    Any,
    /// Asynchronous half-duplex character transmission protocol (`T=0`).
    T0,
    /// Asynchronous half-duplex block transmission protocol (`T=1`).
    T1,
    /// Raw protocol mode (`SCARD_PROTOCOL_RAW`).
    Raw,
}

/// Card disposition applied when disconnecting a PC/SC card session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum Disposition {
    /// Leave the card in its current state (`SCARD_LEAVE_CARD`).
    #[default]
    Leave,
    /// Warm-reset the card (`SCARD_RESET_CARD`).
    Reset,
    /// Power down the card (`SCARD_UNPOWER_CARD`).
    Unpower,
    /// Eject the card if supported by the reader (`SCARD_EJECT_CARD`).
    Eject,
}

/// Result of probing the host PC/SC runtime and enumerating available smart-card readers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct PcscProbeResult {
    /// `true` when the PC/SC shared library loaded and a PC/SC context was established.
    pub available: bool,
    /// Target operating system identifier (`"linux"`, `"macos"`, `"windows"`, etc.).
    pub platform: String,
    /// Loaded PC/SC dynamic library path or name, when found.
    pub library_path: Option<String>,
    /// `true` when the host PC/SC daemon / smart-card service responded to `SCardEstablishContext`.
    pub daemon_running: bool,
    /// Number of discovered smart-card readers.
    pub reader_count: u32,
    /// Discovered PC/SC reader names.
    pub readers: Vec<String>,
    /// Machine-readable error code when `available == false` (for example `"ERR_PCSC_UNAVAILABLE"`).
    pub error_code: Option<String>,
    /// Human-readable diagnostic message when `available == false`.
    pub error_message: Option<String>,
}

/// Metadata describing an active PC/SC card connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct CardConnectionInfo {
    /// PC/SC reader name.
    pub reader: String,
    /// Negotiated smart-card transmission protocol.
    pub protocol: CardProtocol,
    /// Raw Answer To Reset (ATR) bytes returned by the card.
    pub atr: Vec<u8>,
    /// Uppercase hexadecimal ATR string.
    pub atr_hex: String,
    /// Decoded ISO/IEC 7816-3 ATR and contactless card metadata, when parseable.
    pub parsed_atr: Option<ParsedAtr>,
}

fn read_capability_container_with<F>(transceive: &mut F) -> Result<CapabilityContainer>
where
    F: FnMut(&CommandApdu) -> Result<ResponseApdu>,
{
    let initial = transceive(&read_binary(0, 15)?)?;
    initial.require_success()?;
    if initial.data.len() < 15 {
        return Err(NfcError::MalformedCapabilityContainer(format!(
            "Capability Container must be at least 15 bytes (got {})",
            initial.data.len()
        )));
    }

    let cc_len = usize::from(u16::from_be_bytes([initial.data[0], initial.data[1]]));
    if cc_len < 15 {
        return Err(NfcError::MalformedCapabilityContainer(format!(
            "invalid CCLEN {cc_len} (must be at least 15 bytes)"
        )));
    }
    if cc_len > 0x8000 {
        return Err(NfcError::MalformedCapabilityContainer(format!(
            "CCLEN {cc_len} exceeds READ BINARY addressable range (32768 bytes)"
        )));
    }

    let mle = usize::from(u16::from_be_bytes([initial.data[3], initial.data[4]]).clamp(15, 256));
    let mut cc_bytes = initial.data;
    while cc_bytes.len() < cc_len {
        let offset = u16::try_from(cc_bytes.len()).map_err(|_| {
            NfcError::MalformedCapabilityContainer(
                "Capability Container offset exceeds 16-bit range".to_owned(),
            )
        })?;
        let remaining = cc_len - cc_bytes.len();
        let req_len = remaining.min(mle);
        let chunk = transceive(&read_binary(offset, req_len as u32)?)?;
        chunk.require_success()?;
        if chunk.data.is_empty() {
            return Err(NfcError::MalformedCapabilityContainer(
                "Type 4 Tag returned empty READ BINARY response before reaching CCLEN".to_owned(),
            ));
        }
        let take = chunk.data.len().min(remaining);
        cc_bytes.extend_from_slice(&chunk.data[..take]);
    }
    cc_bytes.truncate(cc_len);
    parse_capability_container(&cc_bytes)
}

/// Computes the ISO/IEC 7816-4 interindustry `CLA` byte for `GET RESPONSE` preserving the
/// original command's logical channel (channels 0..=3 in bits 1..0; channels 4..=19 in bits 3..0).
#[cfg(any(test, target_os = "linux", target_os = "macos", target_os = "windows"))]
fn get_response_cla(origin_cla: u8) -> u8 {
    if origin_cla == 0xFF {
        0x00
    } else if (origin_cla & 0x40) != 0 {
        0x40 | (origin_cla & 0x0F)
    } else {
        origin_cla & 0x03
    }
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
fn parse_pcsc_multistring_bytes(buf: &[u8]) -> Vec<String> {
    let mut readers = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let rel_end = buf[pos..].iter().position(|&b| b == 0).unwrap_or(buf.len() - pos);
        if rel_end == 0 {
            break;
        }
        readers.push(String::from_utf8_lossy(&buf[pos..pos + rel_end]).into_owned());
        pos = pos.saturating_add(rel_end).saturating_add(1);
    }
    readers
}

#[cfg(any(test, target_os = "windows"))]
fn parse_pcsc_multistring_u16(buf: &[u16]) -> Vec<String> {
    let mut readers = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let rel_end = buf[pos..].iter().position(|&u| u == 0).unwrap_or(buf.len() - pos);
        if rel_end == 0 {
            break;
        }
        readers.push(String::from_utf16_lossy(&buf[pos..pos + rel_end]));
        pos = pos.saturating_add(rel_end).saturating_add(1);
    }
    readers
}

/// Reads an NDEF message from an NFC Forum Type 4 Tag using an arbitrary APDU transceive function.
pub fn read_type4_ndef_with<F>(mut transceive: F) -> Result<Vec<u8>>
where
    F: FnMut(&CommandApdu) -> Result<ResponseApdu>,
{
    transceive(&select_ndef_application())?.require_success()?;
    transceive(&select_file(CC_FILE_ID))?.require_success()?;

    let cc = read_capability_container_with(&mut transceive)?;
    if !cc.is_read_allowed {
        return Err(NfcError::CardStatus {
            sw1: 0x69,
            sw2: 0x82,
            description: format!(
                "Type 4 Tag NDEF read access denied by Capability Container (readAccess=0x{:02X})",
                cc.read_access
            ),
        });
    }

    transceive(&select_file(cc.ndef_file_id))?.require_success()?;
    let nlen_resp = transceive(&read_binary(0, 2)?)?;
    nlen_resp.require_success()?;
    if nlen_resp.data.len() < 2 {
        return Err(NfcError::MalformedApdu(
            "Type 4 Tag returned fewer than 2 bytes for NDEF NLEN".to_owned(),
        ));
    }
    let nlen = u16::from_be_bytes([nlen_resp.data[0], nlen_resp.data[1]]) as usize;
    if nlen == 0 {
        return Ok(Vec::new());
    }
    if nlen + 2 > cc.max_ndef_size as usize {
        return Err(NfcError::MalformedCapabilityContainer(format!(
            "NDEF NLEN ({nlen}) + 2 exceeds Capability Container max_ndef_size ({})",
            cc.max_ndef_size
        )));
    }

    let chunk_limit = usize::from(cc.mle.clamp(15, 256));
    let mut out = Vec::with_capacity(nlen);
    let mut offset: usize = 2;
    while out.len() < nlen {
        let offset_u16 = u16::try_from(offset).map_err(|_| {
            NfcError::InvalidArgument(format!("READ BINARY offset 0x{offset:X} exceeds 16-bit range"))
        })?;
        let remaining = nlen - out.len();
        let req_len = remaining.min(chunk_limit);
        let resp = transceive(&read_binary(offset_u16, req_len as u32)?)?;
        resp.require_success()?;
        if resp.data.is_empty() {
            return Err(NfcError::MalformedApdu(
                "Type 4 Tag returned empty READ BINARY response before reaching NLEN".to_owned(),
            ));
        }
        let take = resp.data.len().min(remaining);
        out.extend_from_slice(&resp.data[..take]);
        offset += take;
    }
    Ok(out)
}

/// Writes an NDEF message to an NFC Forum Type 4 Tag using an arbitrary APDU transceive function,
/// following the NFC Forum Type 4 Tag NLEN=0 -> write body -> commit NLEN procedure.
pub fn write_type4_ndef_with<F>(ndef_bytes: &[u8], mut transceive: F) -> Result<u32>
where
    F: FnMut(&CommandApdu) -> Result<ResponseApdu>,
{
    let _ = decode_ndef_message(ndef_bytes)?;
    let nlen = u16::try_from(ndef_bytes.len()).map_err(|_| {
        NfcError::InvalidArgument(format!(
            "NDEF payload length {} exceeds Type 4 Tag 16-bit NLEN limit",
            ndef_bytes.len()
        ))
    })?;

    transceive(&select_ndef_application())?.require_success()?;
    transceive(&select_file(CC_FILE_ID))?.require_success()?;
    let cc = read_capability_container_with(&mut transceive)?;
    if !cc.is_write_allowed {
        return Err(NfcError::CardStatus {
            sw1: 0x69,
            sw2: 0x82,
            description: format!(
                "Type 4 Tag is not writable (writeAccess=0x{:02X} {})",
                cc.write_access, cc.write_access_label
            ),
        });
    }
    let required = ndef_bytes.len() + 2;
    let capacity = usize::from(cc.max_ndef_size);
    if required > capacity {
        return Err(NfcError::CapacityExceeded {
            tag_type: "NFC Forum Type 4 Tag".to_owned(),
            required,
            capacity,
        });
    }

    // Preflight every planned chunk offset before mutating NLEN on the card.
    // Cap chunks at 255 bytes so UPDATE BINARY stays within universally supported short APDUs.
    let chunk_limit = usize::from(cc.mlc.clamp(1, 255));
    let mut plan_written = 0usize;
    while plan_written < ndef_bytes.len() {
        let offset = plan_written + 2;
        if offset > 0x7FFF {
            return Err(NfcError::InvalidArgument(format!(
                "Type 4 Tag UPDATE BINARY offset 0x{offset:X} exceeds short addressing limit (0x7FFF)"
            )));
        }
        plan_written = (plan_written + chunk_limit).min(ndef_bytes.len());
    }

    transceive(&select_file(cc.ndef_file_id))?.require_success()?;
    // Step 1: reset NLEN to 0x0000 before updating the NDEF file body.
    transceive(&update_binary(0, vec![0x00, 0x00])?)?.require_success()?;

    // Step 2: write NDEF payload in MLc-bounded chunks starting at offset 2.
    let mut written = 0usize;
    while written < ndef_bytes.len() {
        let end = (written + chunk_limit).min(ndef_bytes.len());
        let offset = (written + 2) as u16;
        transceive(&update_binary(offset, ndef_bytes[written..end].to_vec())?)?.require_success()?;
        written = end;
    }

    // Step 3: commit the final NLEN length at offset 0.
    transceive(&update_binary(0, nlen.to_be_bytes().to_vec())?)?.require_success()?;
    Ok(u32::from(nlen))
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod desktop {
    use std::ffi::c_void;
    #[cfg(not(target_os = "windows"))]
    use std::ffi::{CString, c_char};
    use std::ptr;
    use std::sync::{Arc, Mutex, OnceLock};

    use libloading::Library;

    #[cfg(not(target_os = "windows"))]
    use super::parse_pcsc_multistring_bytes;
    #[cfg(target_os = "windows")]
    use super::parse_pcsc_multistring_u16;
    use super::{
        CardConnectionInfo, CardProtocol, Disposition, PcscProbeResult, ShareMode, get_response_cla,
        read_type4_ndef_with, write_type4_ndef_with,
    };
    use crate::apdu::{CommandApdu, ResponseApdu, encode_command_apdu, get_response, parse_response_apdu};
    use crate::atr::parse_atr;
    use crate::error::{NfcError, Result};
    use crate::hex::encode_hex;

    #[cfg(target_os = "linux")]
    type PcscLong = std::ffi::c_long;
    #[cfg(target_os = "linux")]
    type PcscDword = std::ffi::c_ulong;
    #[cfg(target_os = "linux")]
    type SCardContext = std::ffi::c_long;
    #[cfg(target_os = "linux")]
    type SCardHandle = std::ffi::c_long;

    #[cfg(target_os = "macos")]
    type PcscLong = i32;
    #[cfg(target_os = "macos")]
    type PcscDword = u32;
    #[cfg(target_os = "macos")]
    type SCardContext = i32;
    #[cfg(target_os = "macos")]
    type SCardHandle = i32;

    #[cfg(target_os = "windows")]
    type PcscLong = i32;
    #[cfg(target_os = "windows")]
    type PcscDword = u32;
    #[cfg(target_os = "windows")]
    type SCardContext = usize;
    #[cfg(target_os = "windows")]
    type SCardHandle = usize;
    #[cfg(target_os = "windows")]
    type PcscChar = u16;
    #[cfg(not(target_os = "windows"))]
    type PcscChar = c_char;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SCardIoRequest {
        dw_protocol: PcscDword,
        cb_pci_length: PcscDword,
    }

    const SCARD_SCOPE_SYSTEM: PcscDword = 2;
    const SCARD_SHARE_EXCLUSIVE: PcscDword = 1;
    const SCARD_SHARE_SHARED: PcscDword = 2;
    const SCARD_SHARE_DIRECT: PcscDword = 3;
    const SCARD_PROTOCOL_T0: PcscDword = 1;
    const SCARD_PROTOCOL_T1: PcscDword = 2;
    #[cfg(target_os = "windows")]
    const SCARD_PROTOCOL_RAW: PcscDword = 0x0001_0000;
    #[cfg(not(target_os = "windows"))]
    const SCARD_PROTOCOL_RAW: PcscDword = 0x0000_0004;
    const SCARD_LEAVE_CARD: PcscDword = 0;
    const SCARD_RESET_CARD: PcscDword = 1;
    const SCARD_UNPOWER_CARD: PcscDword = 2;
    const SCARD_EJECT_CARD: PcscDword = 3;

    const SCARD_S_SUCCESS: u32 = 0x0000_0000;
    const SCARD_E_INSUFFICIENT_BUFFER: u32 = 0x8010_0008;
    const SCARD_E_NO_SMARTCARD: u32 = 0x8010_000C;
    const SCARD_E_UNKNOWN_READER: u32 = 0x8010_0009;
    const SCARD_E_NO_SERVICE: u32 = 0x8010_001D;
    const SCARD_E_SERVICE_STOPPED: u32 = 0x8010_001E;
    const SCARD_E_NO_READERS_AVAILABLE: u32 = 0x8010_002E;
    const SCARD_W_UNRESPONSIVE_CARD: u32 = 0x8010_0066;
    const SCARD_W_REMOVED_CARD: u32 = 0x8010_0069;

    type FnEstablishContext = unsafe extern "system" fn(
        dw_scope: PcscDword,
        pv_reserved1: *const c_void,
        pv_reserved2: *const c_void,
        ph_context: *mut SCardContext,
    ) -> PcscLong;
    type FnReleaseContext = unsafe extern "system" fn(h_context: SCardContext) -> PcscLong;
    type FnListReaders = unsafe extern "system" fn(
        h_context: SCardContext,
        msz_groups: *const PcscChar,
        msz_readers: *mut PcscChar,
        pcch_readers: *mut PcscDword,
    ) -> PcscLong;
    type FnConnect = unsafe extern "system" fn(
        h_context: SCardContext,
        sz_reader: *const PcscChar,
        dw_share_mode: PcscDword,
        dw_preferred_protocols: PcscDword,
        ph_card: *mut SCardHandle,
        pdw_active_protocol: *mut PcscDword,
    ) -> PcscLong;
    type FnDisconnect = unsafe extern "system" fn(h_card: SCardHandle, dw_disposition: PcscDword) -> PcscLong;
    type FnBeginTransaction = unsafe extern "system" fn(h_card: SCardHandle) -> PcscLong;
    type FnEndTransaction =
        unsafe extern "system" fn(h_card: SCardHandle, dw_disposition: PcscDword) -> PcscLong;
    type FnStatus = unsafe extern "system" fn(
        h_card: SCardHandle,
        msz_reader_names: *mut PcscChar,
        pcch_reader_len: *mut PcscDword,
        pdw_state: *mut PcscDword,
        pdw_protocol: *mut PcscDword,
        pb_atr: *mut u8,
        pcb_atr_len: *mut PcscDword,
    ) -> PcscLong;
    type FnTransmit = unsafe extern "system" fn(
        h_card: SCardHandle,
        pio_send_pci: *const SCardIoRequest,
        pb_send_buffer: *const u8,
        cb_send_length: PcscDword,
        pio_recv_pci: *mut SCardIoRequest,
        pb_recv_buffer: *mut u8,
        pcb_recv_length: *mut PcscDword,
    ) -> PcscLong;

    struct PcscApi {
        _library: Library,
        library_path: String,
        establish_context: FnEstablishContext,
        release_context: FnReleaseContext,
        list_readers: FnListReaders,
        connect: FnConnect,
        disconnect: FnDisconnect,
        begin_transaction: FnBeginTransaction,
        end_transaction: FnEndTransaction,
        status: FnStatus,
        transmit: FnTransmit,
    }

    // SAFETY: `PcscApi` stores an immutable `libloading::Library` handle and plain function
    // pointers loaded from the process-wide system PC/SC shared library; all functions are
    // thread-safe per the PC/SC Workgroup API contract.
    unsafe impl Send for PcscApi {}
    // SAFETY: See `Send` justification above.
    unsafe impl Sync for PcscApi {}

    static PCSC_API: OnceLock<std::result::Result<Arc<PcscApi>, String>> = OnceLock::new();

    fn candidate_library_names() -> &'static [&'static str] {
        #[cfg(target_os = "linux")]
        {
            &["libpcsclite.so.1", "libpcsclite.so"]
        }
        #[cfg(target_os = "macos")]
        {
            &["/System/Library/Frameworks/PCSC.framework/PCSC"]
        }
        #[cfg(target_os = "windows")]
        {
            &["winscard.dll"]
        }
    }

    fn load_pcsc_api() -> Result<Arc<PcscApi>> {
        let cached = PCSC_API.get_or_init(|| {
            let mut errors = Vec::new();
            for &candidate in candidate_library_names() {
                // SAFETY: Dynamically loading the platform's documented system PC/SC library
                // (libpcsclite / PCSC.framework / winscard.dll) by well-known soname/path.
                let lib = match unsafe { Library::new(candidate) } {
                    Ok(lib) => lib,
                    Err(err) => {
                        errors.push(format!("{candidate}: {err}"));
                        continue;
                    },
                };

                #[cfg(target_os = "windows")]
                let (sym_list, sym_connect, sym_status) = (
                    b"SCardListReadersW\0".as_slice(),
                    b"SCardConnectW\0".as_slice(),
                    b"SCardStatusW\0".as_slice(),
                );
                #[cfg(not(target_os = "windows"))]
                let (sym_list, sym_connect, sym_status) = (
                    b"SCardListReaders\0".as_slice(),
                    b"SCardConnect\0".as_slice(),
                    b"SCardStatus\0".as_slice(),
                );

                // SAFETY: Each resolved symbol matches the official PC/SC C ABI for the active
                // target OS (`PcscLong`, `PcscDword`, `SCardContext`, `SCardHandle`, and
                // `extern "system"`). The returned function pointers are stored alongside `lib`,
                // which stays alive for the lifetime of `PcscApi` inside `OnceLock`.
                let loaded = unsafe {
                    let establish = lib
                        .get::<FnEstablishContext>(b"SCardEstablishContext\0")
                        .map(|s| *s);
                    let release = lib.get::<FnReleaseContext>(b"SCardReleaseContext\0").map(|s| *s);
                    let list = lib.get::<FnListReaders>(sym_list).map(|s| *s);
                    let connect = lib.get::<FnConnect>(sym_connect).map(|s| *s);
                    let disconnect = lib.get::<FnDisconnect>(b"SCardDisconnect\0").map(|s| *s);
                    let begin_tx = lib
                        .get::<FnBeginTransaction>(b"SCardBeginTransaction\0")
                        .map(|s| *s);
                    let end_tx = lib.get::<FnEndTransaction>(b"SCardEndTransaction\0").map(|s| *s);
                    let status = lib.get::<FnStatus>(sym_status).map(|s| *s);
                    let transmit = lib.get::<FnTransmit>(b"SCardTransmit\0").map(|s| *s);
                    match (
                        establish, release, list, connect, disconnect, begin_tx, end_tx, status, transmit,
                    ) {
                        (
                            Ok(establish_context),
                            Ok(release_context),
                            Ok(list_readers),
                            Ok(connect),
                            Ok(disconnect),
                            Ok(begin_transaction),
                            Ok(end_transaction),
                            Ok(status),
                            Ok(transmit),
                        ) => Ok(PcscApi {
                            _library: lib,
                            library_path: candidate.to_owned(),
                            establish_context,
                            release_context,
                            list_readers,
                            connect,
                            disconnect,
                            begin_transaction,
                            end_transaction,
                            status,
                            transmit,
                        }),
                        _ => Err(format!("{candidate}: missing required PC/SC symbol(s)")),
                    }
                };

                match loaded {
                    Ok(api) => return Ok(Arc::new(api)),
                    Err(msg) => errors.push(msg),
                }
            }
            Err(format!("PC/SC smart-card library could not be loaded ({})", errors.join("; ")))
        });

        match cached {
            Ok(api) => Ok(Arc::clone(api)),
            Err(msg) => Err(NfcError::PcscUnavailable(msg.clone())),
        }
    }

    fn pcsc_status_u32(rc: PcscLong) -> u32 {
        rc as u32
    }

    fn map_pcsc_error(rc: PcscLong, context: &str) -> NfcError {
        let code = pcsc_status_u32(rc);
        match code {
            SCARD_E_NO_SERVICE | SCARD_E_SERVICE_STOPPED => NfcError::PcscUnavailable(format!(
                "{context}: PC/SC smart-card daemon is not running (0x{code:08X})"
            )),
            SCARD_E_NO_SMARTCARD => NfcError::PcscError {
                code,
                message: format!("{context}: no smart card present in reader"),
            },
            SCARD_E_UNKNOWN_READER => NfcError::PcscError {
                code,
                message: format!("{context}: unknown smart-card reader"),
            },
            SCARD_W_REMOVED_CARD => NfcError::PcscError {
                code,
                message: format!("{context}: smart card was removed from reader"),
            },
            SCARD_W_UNRESPONSIVE_CARD => NfcError::PcscError {
                code,
                message: format!("{context}: smart card is unresponsive"),
            },
            _ => NfcError::PcscError {
                code,
                message: format!("{context} failed"),
            },
        }
    }

    fn establish_context(api: &PcscApi) -> Result<SCardContext> {
        let mut ctx: SCardContext = 0;
        // SAFETY: `ctx` is a valid aligned out-pointer; reserved arguments are null per PC/SC spec.
        let rc = unsafe { (api.establish_context)(SCARD_SCOPE_SYSTEM, ptr::null(), ptr::null(), &mut ctx) };
        if pcsc_status_u32(rc) != SCARD_S_SUCCESS {
            return Err(map_pcsc_error(rc, "SCardEstablishContext"));
        }
        Ok(ctx)
    }

    fn release_context(api: &PcscApi, ctx: SCardContext) {
        // SAFETY: `ctx` was returned by `SCardEstablishContext` and is released at most once.
        let _ = unsafe { (api.release_context)(ctx) };
    }

    fn list_readers_in_context(api: &PcscApi, ctx: SCardContext) -> Result<Vec<String>> {
        for _attempt in 0..4 {
            let mut buf_len: PcscDword = 0;
            // SAFETY: Passing null buffer queries the required multi-string length into `buf_len`.
            let rc = unsafe { (api.list_readers)(ctx, ptr::null(), ptr::null_mut(), &mut buf_len) };
            let code = pcsc_status_u32(rc);
            if code == SCARD_E_NO_READERS_AVAILABLE {
                return Ok(Vec::new());
            }
            if code != SCARD_S_SUCCESS {
                return Err(map_pcsc_error(rc, "SCardListReaders(size)"));
            }
            let count = buf_len as usize;
            if count == 0 {
                return Ok(Vec::new());
            }

            #[cfg(target_os = "windows")]
            {
                let mut buf = vec![0u16; count];
                // SAFETY: `buf` has capacity `buf_len` UTF-16 code units, matching `SCardListReadersW`.
                let rc = unsafe { (api.list_readers)(ctx, ptr::null(), buf.as_mut_ptr(), &mut buf_len) };
                let code = pcsc_status_u32(rc);
                if code == SCARD_E_NO_READERS_AVAILABLE {
                    return Ok(Vec::new());
                }
                if code == SCARD_E_INSUFFICIENT_BUFFER {
                    continue;
                }
                if code != SCARD_S_SUCCESS {
                    return Err(map_pcsc_error(rc, "SCardListReadersW"));
                }
                let actual = (buf_len as usize).min(buf.len());
                return Ok(parse_pcsc_multistring_u16(&buf[..actual]));
            }

            #[cfg(not(target_os = "windows"))]
            {
                let mut buf = vec![0u8; count];
                // SAFETY: `buf` has capacity `buf_len` bytes, which is passed as an in/out length pointer.
                let rc = unsafe {
                    (api.list_readers)(ctx, ptr::null(), buf.as_mut_ptr().cast::<c_char>(), &mut buf_len)
                };
                let code = pcsc_status_u32(rc);
                if code == SCARD_E_NO_READERS_AVAILABLE {
                    return Ok(Vec::new());
                }
                if code == SCARD_E_INSUFFICIENT_BUFFER {
                    continue;
                }
                if code != SCARD_S_SUCCESS {
                    return Err(map_pcsc_error(rc, "SCardListReaders"));
                }
                let actual = (buf_len as usize).min(buf.len());
                return Ok(parse_pcsc_multistring_bytes(&buf[..actual]));
            }
        }

        Err(NfcError::PcscError {
            code: SCARD_E_INSUFFICIENT_BUFFER,
            message: "SCardListReaders buffer grew repeatedly during reader enumeration".to_owned(),
        })
    }

    fn share_mode_to_pcsc(mode: ShareMode) -> PcscDword {
        match mode {
            ShareMode::Shared => SCARD_SHARE_SHARED,
            ShareMode::Exclusive => SCARD_SHARE_EXCLUSIVE,
            ShareMode::Direct => SCARD_SHARE_DIRECT,
        }
    }

    fn protocol_to_pcsc(protocol: CardProtocol) -> PcscDword {
        match protocol {
            CardProtocol::Any => SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1,
            CardProtocol::T0 => SCARD_PROTOCOL_T0,
            CardProtocol::T1 => SCARD_PROTOCOL_T1,
            CardProtocol::Raw => SCARD_PROTOCOL_RAW,
        }
    }

    fn pcsc_to_protocol(raw: PcscDword) -> CardProtocol {
        if raw == SCARD_PROTOCOL_T0 {
            CardProtocol::T0
        } else if raw == SCARD_PROTOCOL_T1 {
            CardProtocol::T1
        } else if raw == SCARD_PROTOCOL_RAW {
            CardProtocol::Raw
        } else {
            CardProtocol::Any
        }
    }

    fn disposition_to_pcsc(disposition: Disposition) -> PcscDword {
        match disposition {
            Disposition::Leave => SCARD_LEAVE_CARD,
            Disposition::Reset => SCARD_RESET_CARD,
            Disposition::Unpower => SCARD_UNPOWER_CARD,
            Disposition::Eject => SCARD_EJECT_CARD,
        }
    }

    /// Probes the host PC/SC smart-card runtime without throwing when unavailable.
    pub fn probe_pcsc() -> PcscProbeResult {
        let platform = std::env::consts::OS.to_owned();
        let api = match load_pcsc_api() {
            Ok(api) => api,
            Err(err) => {
                return PcscProbeResult {
                    available: false,
                    platform,
                    library_path: None,
                    daemon_running: false,
                    reader_count: 0,
                    readers: Vec::new(),
                    error_code: Some(err.code().to_owned()),
                    error_message: Some(err.to_string()),
                };
            },
        };

        let ctx = match establish_context(&api) {
            Ok(ctx) => ctx,
            Err(err) => {
                return PcscProbeResult {
                    available: false,
                    platform,
                    library_path: Some(api.library_path.clone()),
                    daemon_running: false,
                    reader_count: 0,
                    readers: Vec::new(),
                    error_code: Some(err.code().to_owned()),
                    error_message: Some(err.to_string()),
                };
            },
        };

        let result = list_readers_in_context(&api, ctx);
        release_context(&api, ctx);

        match result {
            Ok(readers) => PcscProbeResult {
                available: true,
                platform,
                library_path: Some(api.library_path.clone()),
                daemon_running: true,
                reader_count: readers.len() as u32,
                readers,
                error_code: None,
                error_message: None,
            },
            Err(err) => PcscProbeResult {
                available: false,
                platform,
                library_path: Some(api.library_path.clone()),
                daemon_running: true,
                reader_count: 0,
                readers: Vec::new(),
                error_code: Some(err.code().to_owned()),
                error_message: Some(err.to_string()),
            },
        }
    }

    /// Lists connected PC/SC smart-card reader names.
    pub fn list_readers() -> Result<Vec<String>> {
        let api = load_pcsc_api()?;
        let ctx = establish_context(&api)?;
        let res = list_readers_in_context(&api, ctx);
        release_context(&api, ctx);
        res
    }

    struct ActiveHandle {
        api: Arc<PcscApi>,
        context: SCardContext,
        card: SCardHandle,
        protocol: PcscDword,
        released: bool,
    }

    impl ActiveHandle {
        fn disconnect_and_release(&mut self, disposition: Disposition) -> Result<()> {
            if self.released {
                return Ok(());
            }
            self.released = true;
            // SAFETY: `self.card` and `self.context` are exclusively owned by `ActiveHandle`
            // and released at most once guarded by `self.released`.
            let rc = unsafe { (self.api.disconnect)(self.card, disposition_to_pcsc(disposition)) };
            // SAFETY: Always release the PC/SC context even if `SCardDisconnect` reported removal.
            unsafe {
                let _ = (self.api.release_context)(self.context);
            }
            if pcsc_status_u32(rc) != SCARD_S_SUCCESS {
                return Err(map_pcsc_error(rc, "SCardDisconnect"));
            }
            Ok(())
        }
    }

    impl Drop for ActiveHandle {
        fn drop(&mut self) {
            let _ = self.disconnect_and_release(Disposition::Leave);
        }
    }

    struct TransactionGuard<'a> {
        handle: &'a ActiveHandle,
    }

    impl Drop for TransactionGuard<'_> {
        fn drop(&mut self) {
            // SAFETY: `handle.card` is valid while the session mutex is held and
            // `SCardBeginTransaction` succeeded prior to creating this guard.
            let _ = unsafe { (self.handle.api.end_transaction)(self.handle.card, SCARD_LEAVE_CARD) };
        }
    }

    fn transmit_raw_handle(handle: &ActiveHandle, command_bytes: &[u8]) -> Result<ResponseApdu> {
        if command_bytes.len() < 4 {
            return Err(NfcError::MalformedApdu(format!(
                "APDU transmit buffer must be at least 4 bytes (got {})",
                command_bytes.len()
            )));
        }
        let send_len = PcscDword::try_from(command_bytes.len()).map_err(|_| {
            NfcError::MalformedApdu(format!(
                "APDU transmit length {} exceeds PC/SC DWORD limit",
                command_bytes.len()
            ))
        })?;

        let send_pci = SCardIoRequest {
            dw_protocol: handle.protocol,
            cb_pci_length: std::mem::size_of::<SCardIoRequest>() as PcscDword,
        };
        let mut recv_buf = vec![0u8; 65_538];
        let mut recv_len: PcscDword = recv_buf.len() as PcscDword;

        // SAFETY: `send_pci`, `command_bytes`, and `recv_buf` are valid for their respective
        // lengths and live for the entire duration of the synchronous `SCardTransmit` call.
        let rc = unsafe {
            (handle.api.transmit)(
                handle.card,
                &send_pci,
                command_bytes.as_ptr(),
                send_len,
                ptr::null_mut(),
                recv_buf.as_mut_ptr(),
                &mut recv_len,
            )
        };
        if pcsc_status_u32(rc) != SCARD_S_SUCCESS {
            return Err(map_pcsc_error(rc, "SCardTransmit"));
        }

        let actual = (recv_len as usize).min(recv_buf.len());
        parse_response_apdu(&recv_buf[..actual])
    }

    fn transmit_apdu_handle(handle: &ActiveHandle, command: &CommandApdu) -> Result<ResponseApdu> {
        let wire = encode_command_apdu(command)?;
        let mut response = transmit_raw_handle(handle, &wire)?;

        // Handle SW1 = 0x6C (wrong Le -> retry with exact length SW2).
        if response.sw1 == 0x6C {
            let exact_le = if response.sw2 == 0 {
                256
            } else {
                u32::from(response.sw2)
            };
            let mut retried = command.clone();
            retried.le = Some(exact_le);
            let retry_wire = encode_command_apdu(&retried)?;
            response = transmit_raw_handle(handle, &retry_wire)?;
        }

        // Handle SW1 = 0x61 (more response bytes available via GET RESPONSE on same logical channel).
        let resp_cla = get_response_cla(command.cla as u8);
        let mut full_data = response.data.clone();
        let mut final_sw1 = response.sw1 as u8;
        let mut final_sw2 = response.sw2 as u8;
        let mut hops = 0u8;
        while final_sw1 == 0x61 && hops < 32 {
            let next_len = if final_sw2 == 0 { 256 } else { u32::from(final_sw2) };
            let mut get_resp = get_response(next_len)?;
            get_resp.cla = u16::from(resp_cla);
            let get_resp_wire = encode_command_apdu(&get_resp)?;
            let chunk = transmit_raw_handle(handle, &get_resp_wire)?;
            full_data.extend_from_slice(&chunk.data);
            final_sw1 = chunk.sw1 as u8;
            final_sw2 = chunk.sw2 as u8;
            hops += 1;
        }

        Ok(ResponseApdu::new(full_data, final_sw1, final_sw2))
    }

    /// Active PC/SC smart-card session supporting ISO/IEC 7816-4 APDU transmission.
    pub struct CardSession {
        reader: String,
        protocol: CardProtocol,
        atr: Vec<u8>,
        state: Mutex<Option<ActiveHandle>>,
    }

    impl CardSession {
        /// Connects to a smart card present in `reader`.
        pub fn connect(reader: &str, share_mode: ShareMode, protocol: CardProtocol) -> Result<Self> {
            if reader.trim().is_empty() {
                return Err(NfcError::InvalidArgument("PC/SC reader name must not be empty".to_owned()));
            }
            if reader.contains('\0') {
                return Err(NfcError::InvalidArgument(
                    "PC/SC reader name contains interior NUL byte".to_owned(),
                ));
            }

            #[cfg(target_os = "windows")]
            let encoded_reader: Vec<u16> = reader.encode_utf16().chain(std::iter::once(0)).collect();
            #[cfg(not(target_os = "windows"))]
            let encoded_reader = CString::new(reader).map_err(|_| {
                NfcError::InvalidArgument("PC/SC reader name contains interior NUL byte".to_owned())
            })?;

            let api = load_pcsc_api()?;
            let ctx = establish_context(&api)?;

            let mut card: SCardHandle = 0;
            let mut active_proto: PcscDword = 0;
            // SAFETY: `encoded_reader` is a valid NUL-terminated platform string and out-pointers are aligned.
            let rc = unsafe {
                (api.connect)(
                    ctx,
                    encoded_reader.as_ptr(),
                    share_mode_to_pcsc(share_mode),
                    protocol_to_pcsc(protocol),
                    &mut card,
                    &mut active_proto,
                )
            };
            if pcsc_status_u32(rc) != SCARD_S_SUCCESS {
                release_context(&api, ctx);
                return Err(map_pcsc_error(rc, "SCardConnect"));
            }

            // Query ATR via SCardStatus (best-effort; empty ATR is allowed for direct mode).
            let mut atr_buf = [0u8; 64];
            let mut atr_len: PcscDword = atr_buf.len() as PcscDword;
            let mut reader_len: PcscDword = 0;
            let mut card_state: PcscDword = 0;
            let mut status_proto: PcscDword = active_proto;
            // SAFETY: All pointers are valid; passing null for `msz_reader_names` with 0 length
            // queries ATR and protocol without writing reader names.
            let status_rc = unsafe {
                (api.status)(
                    card,
                    ptr::null_mut(),
                    &mut reader_len,
                    &mut card_state,
                    &mut status_proto,
                    atr_buf.as_mut_ptr(),
                    &mut atr_len,
                )
            };
            let atr = if pcsc_status_u32(status_rc) == SCARD_S_SUCCESS {
                atr_buf[..(atr_len as usize).min(atr_buf.len())].to_vec()
            } else {
                Vec::new()
            };

            let negotiated = pcsc_to_protocol(active_proto);
            Ok(Self {
                reader: reader.to_owned(),
                protocol: negotiated,
                atr,
                state: Mutex::new(Some(ActiveHandle {
                    api,
                    context: ctx,
                    card,
                    protocol: active_proto,
                    released: false,
                })),
            })
        }

        /// Returns `true` if the card session has not been disconnected.
        pub fn is_connected(&self) -> bool {
            self.state.lock().map(|guard| guard.is_some()).unwrap_or(false)
        }

        /// Returns the PC/SC reader name for this session.
        pub fn reader(&self) -> &str {
            &self.reader
        }

        /// Returns connection metadata including the card's raw and parsed ATR.
        pub fn info(&self) -> CardConnectionInfo {
            let parsed_atr = if self.atr.is_empty() {
                None
            } else {
                parse_atr(&self.atr).ok()
            };
            CardConnectionInfo {
                reader: self.reader.clone(),
                protocol: self.protocol,
                atr_hex: encode_hex(&self.atr),
                atr: self.atr.clone(),
                parsed_atr,
            }
        }

        /// Transmits raw APDU bytes to the card and returns the parsed [`ResponseApdu`].
        pub fn transmit_raw(&self, command_bytes: &[u8]) -> Result<ResponseApdu> {
            let guard = self.state.lock().map_err(|_| NfcError::SessionClosed)?;
            let handle = guard.as_ref().ok_or(NfcError::SessionClosed)?;
            transmit_raw_handle(handle, command_bytes)
        }

        /// Encodes and transmits a [`CommandApdu`] inside a PC/SC transaction, automatically
        /// handling ISO/IEC 7816-4 `61 XX` (`GET RESPONSE`) chaining and `6C XX` (`Le` retry)
        /// without interleaving from other shared sessions.
        pub fn transmit_apdu(&self, command: &CommandApdu) -> Result<ResponseApdu> {
            self.with_transaction(|handle| transmit_apdu_handle(handle, command))
        }

        fn with_transaction<T, F>(&self, op: F) -> Result<T>
        where
            F: FnOnce(&ActiveHandle) -> Result<T>,
        {
            let guard = self.state.lock().map_err(|_| NfcError::SessionClosed)?;
            let handle = guard.as_ref().ok_or(NfcError::SessionClosed)?;
            // SAFETY: `handle.card` is active and exclusively locked by `guard`.
            let rc = unsafe { (handle.api.begin_transaction)(handle.card) };
            if pcsc_status_u32(rc) != SCARD_S_SUCCESS {
                return Err(map_pcsc_error(rc, "SCardBeginTransaction"));
            }
            let _tx_guard = TransactionGuard { handle };
            op(handle)
        }

        /// Disconnects from the card using `disposition` and releases the PC/SC context.
        pub fn disconnect(&self, disposition: Disposition) -> Result<()> {
            let mut guard = self.state.lock().map_err(|_| NfcError::SessionClosed)?;
            let Some(mut handle) = guard.take() else {
                return Ok(());
            };
            handle.disconnect_and_release(disposition)
        }
    }

    /// Connects to `reader` and reads the NDEF message stored on an NFC Forum Type 4 Tag
    /// inside an exclusive PC/SC card transaction.
    pub fn read_type4_ndef(reader: &str) -> Result<Vec<u8>> {
        let session = CardSession::connect(reader, ShareMode::Shared, CardProtocol::Any)?;
        let res =
            session.with_transaction(|handle| read_type4_ndef_with(|cmd| transmit_apdu_handle(handle, cmd)));
        let _ = session.disconnect(Disposition::Leave);
        res
    }

    /// Connects to `reader` and writes an NDEF message to an NFC Forum Type 4 Tag
    /// inside an exclusive PC/SC card transaction.
    pub fn write_type4_ndef(reader: &str, ndef_bytes: &[u8]) -> Result<u32> {
        let session = CardSession::connect(reader, ShareMode::Shared, CardProtocol::Any)?;
        let res = session.with_transaction(|handle| {
            write_type4_ndef_with(ndef_bytes, |cmd| transmit_apdu_handle(handle, cmd))
        });
        let _ = session.disconnect(Disposition::Leave);
        res
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod fallback {
    use super::{CardConnectionInfo, CardProtocol, Disposition, PcscProbeResult, ShareMode};
    use crate::apdu::{CommandApdu, ResponseApdu};
    use crate::error::{NfcError, Result};

    fn unsupported_pcsc() -> NfcError {
        NfcError::PcscUnavailable(format!(
            "PC/SC smart-card bridge is not available on target OS '{}'; use platform CoreNFC/NfcAdapter APIs",
            std::env::consts::OS
        ))
    }

    /// Probes the host PC/SC smart-card runtime without throwing when unavailable.
    pub fn probe_pcsc() -> PcscProbeResult {
        let err = unsupported_pcsc();
        PcscProbeResult {
            available: false,
            platform: std::env::consts::OS.to_owned(),
            library_path: None,
            daemon_running: false,
            reader_count: 0,
            readers: Vec::new(),
            error_code: Some(err.code().to_owned()),
            error_message: Some(err.to_string()),
        }
    }

    /// Lists connected PC/SC smart-card reader names.
    pub fn list_readers() -> Result<Vec<String>> {
        Err(unsupported_pcsc())
    }

    /// Placeholder card session on targets without desktop PC/SC support.
    pub struct CardSession {
        reader: String,
    }

    impl CardSession {
        /// Connects to a smart card present in `reader`.
        pub fn connect(_reader: &str, _share_mode: ShareMode, _protocol: CardProtocol) -> Result<Self> {
            Err(unsupported_pcsc())
        }

        /// Returns `false` on non-PC/SC targets.
        pub fn is_connected(&self) -> bool {
            false
        }

        /// Returns the reader name.
        pub fn reader(&self) -> &str {
            &self.reader
        }

        /// Returns empty connection info.
        pub fn info(&self) -> CardConnectionInfo {
            CardConnectionInfo {
                reader: self.reader.clone(),
                protocol: CardProtocol::Any,
                atr: Vec::new(),
                atr_hex: String::new(),
                parsed_atr: None,
            }
        }

        /// Transmits raw APDU bytes.
        pub fn transmit_raw(&self, _command_bytes: &[u8]) -> Result<ResponseApdu> {
            Err(unsupported_pcsc())
        }

        /// Transmits a structured Command APDU.
        pub fn transmit_apdu(&self, _command: &CommandApdu) -> Result<ResponseApdu> {
            Err(unsupported_pcsc())
        }

        /// Disconnects the session.
        pub fn disconnect(&self, _disposition: Disposition) -> Result<()> {
            Err(unsupported_pcsc())
        }
    }

    /// Reads an NDEF message from a Type 4 Tag over PC/SC.
    pub fn read_type4_ndef(_reader: &str) -> Result<Vec<u8>> {
        Err(unsupported_pcsc())
    }

    /// Writes an NDEF message to a Type 4 Tag over PC/SC.
    pub fn write_type4_ndef(_reader: &str, _ndef_bytes: &[u8]) -> Result<u32> {
        Err(unsupported_pcsc())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub use desktop::{CardSession, list_readers, probe_pcsc, read_type4_ndef, write_type4_ndef};
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub use fallback::{CardSession, list_readers, probe_pcsc, read_type4_ndef, write_type4_ndef};

#[cfg(test)]
mod tests {
    use super::{get_response_cla, parse_pcsc_multistring_bytes, parse_pcsc_multistring_u16};

    #[test]
    fn multistring_bytes_handles_normal_and_unterminated_buffers() {
        assert_eq!(
            parse_pcsc_multistring_bytes(b"ACR122U 00 00\0YubiKey CCID\0\0"),
            vec!["ACR122U 00 00".to_owned(), "YubiKey CCID".to_owned()]
        );
        // Unterminated buffer (missing trailing NUL) must not panic
        assert_eq!(parse_pcsc_multistring_bytes(b"ACR122U 00 00"), vec!["ACR122U 00 00".to_owned()]);
        assert!(parse_pcsc_multistring_bytes(b"\0").is_empty());
        assert!(parse_pcsc_multistring_bytes(b"").is_empty());
    }

    #[test]
    fn multistring_u16_preserves_unicode_and_handles_unterminated_buffers() {
        let mut units: Vec<u16> = "Lecteur NFC café".encode_utf16().collect();
        units.push(0);
        units.extend("读卡器 01".encode_utf16());
        units.push(0);
        units.push(0);
        assert_eq!(
            parse_pcsc_multistring_u16(&units),
            vec!["Lecteur NFC café".to_owned(), "读卡器 01".to_owned()]
        );
        // Unterminated UTF-16 buffer must not panic
        let unterminated: Vec<u16> = "ACS ACR1252U".encode_utf16().collect();
        assert_eq!(parse_pcsc_multistring_u16(&unterminated), vec!["ACS ACR1252U".to_owned()]);
    }

    #[test]
    fn get_response_cla_preserves_iso7816_logical_channel() {
        assert_eq!(get_response_cla(0x00), 0x00);
        assert_eq!(get_response_cla(0x80), 0x00);
        assert_eq!(get_response_cla(0x01), 0x01);
        assert_eq!(get_response_cla(0x81), 0x01);
        assert_eq!(get_response_cla(0x03), 0x03);
        assert_eq!(get_response_cla(0x45), 0x45);
        assert_eq!(get_response_cla(0xC5), 0x45);
        assert_eq!(get_response_cla(0xFF), 0x00);
    }
}
