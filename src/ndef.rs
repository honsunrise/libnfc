//! Pure-Rust NFC Forum Data Exchange Format (NDEF 1.0) binary encoder and decoder.
//!
//! Supports Message Begin (`MB`), Message End (`ME`), Chunk Flag (`CF`), Short Record (`SR`),
//! ID Length (`IL`), and Type Name Format (`TNF`) flags, short (1-byte) and long (4-byte) payload
//! lengths, optional record IDs, chunked record reassembly, and strict structural bounds validation.

#![forbid(unsafe_code)]

#[cfg(feature = "nsh")]
use nsh_core::element::{JsObject, PropEnum};
use serde::{Deserialize, Serialize};

use crate::error::{NfcError, Result};

/// Message Begin (`MB`) flag bit (`0x80`).
pub const FLAG_MB: u8 = 0x80;
/// Message End (`ME`) flag bit (`0x40`).
pub const FLAG_ME: u8 = 0x40;
/// Chunk Flag (`CF`) bit (`0x20`).
pub const FLAG_CF: u8 = 0x20;
/// Short Record (`SR`) flag bit (`0x10`).
pub const FLAG_SR: u8 = 0x10;
/// ID Length (`IL`) flag bit (`0x08`).
pub const FLAG_IL: u8 = 0x08;
/// Type Name Format (`TNF`) 3-bit mask (`0x07`).
pub const MASK_TNF: u8 = 0x07;

/// NFC Forum Type Name Format (`TNF`) field values (3-bit header code).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum Tnf {
    /// `0x00` — Empty record (type, ID, and payload lengths must all be zero).
    Empty,
    /// `0x01` — NFC Forum well-known type (RTD, for example `U`, `T`, `Sp`).
    WellKnown,
    /// `0x02` — Media-type as defined in RFC 2046 (for example `application/vnd.wfa.wsc`).
    Media,
    /// `0x03` — Absolute URI as defined in RFC 3986.
    AbsoluteUri,
    /// `0x04` — NFC Forum external type (for example `android.com:pkg`).
    External,
    /// `0x05` — Unknown type (type length must be zero).
    Unknown,
    /// `0x06` — Unchanged (used only for middle and terminating chunks of a chunked record).
    Unchanged,
    /// `0x07` — Reserved by NFC Forum (invalid in conformant NDEF messages).
    Reserved,
}

impl Tnf {
    /// Decodes a 3-bit wire TNF value (`0..=7`).
    pub fn from_u8(value: u8) -> Result<Self> {
        match value & MASK_TNF {
            0x00 => Ok(Self::Empty),
            0x01 => Ok(Self::WellKnown),
            0x02 => Ok(Self::Media),
            0x03 => Ok(Self::AbsoluteUri),
            0x04 => Ok(Self::External),
            0x05 => Ok(Self::Unknown),
            0x06 => Ok(Self::Unchanged),
            0x07 => Ok(Self::Reserved),
            _ => unreachable!(),
        }
    }

    /// Returns the 3-bit wire TNF value (`0..=7`).
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Empty => 0x00,
            Self::WellKnown => 0x01,
            Self::Media => 0x02,
            Self::AbsoluteUri => 0x03,
            Self::External => 0x04,
            Self::Unknown => 0x05,
            Self::Unchanged => 0x06,
            Self::Reserved => 0x07,
        }
    }
}

/// Logical NFC Forum NDEF record (after any wire-level chunk reassembly).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct NdefRecord {
    /// Type Name Format classification.
    pub tnf: Tnf,
    /// Raw record type bytes (up to 255 bytes).
    pub record_type: Vec<u8>,
    /// Optional record identifier bytes (up to 255 bytes; sets `IL` flag when present).
    pub id: Option<Vec<u8>>,
    /// Raw record payload bytes.
    pub payload: Vec<u8>,
}

impl NdefRecord {
    /// Constructs a new [`NdefRecord`].
    pub fn new(tnf: Tnf, record_type: Vec<u8>, id: Option<Vec<u8>>, payload: Vec<u8>) -> Self {
        Self {
            tnf,
            record_type,
            id,
            payload,
        }
    }

    /// Returns the record type decoded as UTF-8, if valid.
    pub fn type_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.record_type).ok()
    }

    /// Returns `true` when the payload fits in a Short Record (`SR`, `payload.len() <= 255`).
    pub fn is_short_record(&self) -> bool {
        self.payload.len() <= u8::MAX as usize
    }

    /// Returns the encoded byte length of this single record in unchunked form.
    pub fn encoded_len(&self) -> usize {
        let len_field = if self.is_short_record() { 1 } else { 4 };
        let id_overhead = match &self.id {
            Some(id) => 1 + id.len(),
            None => 0,
        };
        2 + len_field + id_overhead + self.record_type.len() + self.payload.len()
    }
}

/// Decoded NFC Forum NDEF message containing one or more logical records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct NdefMessage {
    /// Ordered logical records contained in this message.
    pub records: Vec<NdefRecord>,
}

impl NdefMessage {
    /// Constructs a message from a list of records.
    pub fn new(records: Vec<NdefRecord>) -> Self {
        Self { records }
    }

    /// Encodes this message into NFC Forum NDEF binary wire format.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode_ndef_message(&self.records)
    }

    /// Decodes an [`NdefMessage`] from NFC Forum NDEF binary wire format.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        decode_ndef_message(bytes)
    }
}

fn validate_record_for_encode(record: &NdefRecord, index: usize) -> Result<()> {
    if record.record_type.len() > u8::MAX as usize {
        return Err(NfcError::MalformedNdef(format!(
            "record {index}: type length {} exceeds 255 bytes",
            record.record_type.len()
        )));
    }
    if let Some(id) = &record.id
        && id.len() > u8::MAX as usize
    {
        return Err(NfcError::MalformedNdef(format!(
            "record {index}: ID length {} exceeds 255 bytes",
            id.len()
        )));
    }
    if record.payload.len() > u32::MAX as usize {
        return Err(NfcError::MalformedNdef(format!(
            "record {index}: payload length {} exceeds u32::MAX",
            record.payload.len()
        )));
    }

    match record.tnf {
        Tnf::Empty => {
            if !record.record_type.is_empty() || record.id.is_some() || !record.payload.is_empty() {
                return Err(NfcError::MalformedNdef(format!(
                    "record {index}: Empty (TNF=0x00) record must have empty type, no ID, and empty payload"
                )));
            }
        },
        Tnf::Unknown => {
            if !record.record_type.is_empty() {
                return Err(NfcError::MalformedNdef(format!(
                    "record {index}: Unknown (TNF=0x05) record must have empty type"
                )));
            }
        },
        Tnf::Unchanged => {
            return Err(NfcError::MalformedNdef(format!(
                "record {index}: Unchanged (TNF=0x06) is only valid in chunked frames"
            )));
        },
        Tnf::Reserved => {
            return Err(NfcError::MalformedNdef(format!(
                "record {index}: Reserved (TNF=0x07) is invalid in NDEF messages"
            )));
        },
        Tnf::WellKnown | Tnf::Media | Tnf::AbsoluteUri | Tnf::External => {
            if record.record_type.is_empty() {
                return Err(NfcError::MalformedNdef(format!(
                    "record {index}: {:?} record must have a non-empty type field",
                    record.tnf
                )));
            }
        },
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct FrameFlags {
    mb: bool,
    me: bool,
    cf: bool,
}

fn write_raw_frame(
    out: &mut Vec<u8>,
    flags: FrameFlags,
    tnf: Tnf,
    record_type: &[u8],
    id: Option<&[u8]>,
    payload: &[u8],
) {
    let sr = payload.len() <= u8::MAX as usize;
    let mut header = tnf.as_u8() & MASK_TNF;
    if flags.mb {
        header |= FLAG_MB;
    }
    if flags.me {
        header |= FLAG_ME;
    }
    if flags.cf {
        header |= FLAG_CF;
    }
    if sr {
        header |= FLAG_SR;
    }
    if id.is_some() {
        header |= FLAG_IL;
    }

    out.push(header);
    out.push(record_type.len() as u8);
    if sr {
        out.push(payload.len() as u8);
    } else {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    }
    if let Some(id_bytes) = id {
        out.push(id_bytes.len() as u8);
    }
    out.extend_from_slice(record_type);
    if let Some(id_bytes) = id {
        out.extend_from_slice(id_bytes);
    }
    out.extend_from_slice(payload);
}

/// Encodes one or more [`NdefRecord`] values into a complete NFC Forum NDEF binary message.
pub fn encode_ndef_message(records: &[NdefRecord]) -> Result<Vec<u8>> {
    if records.is_empty() {
        return Err(NfcError::MalformedNdef(
            "NDEF message must contain at least one record".to_owned(),
        ));
    }

    let mut total_len = 0usize;
    for (idx, record) in records.iter().enumerate() {
        validate_record_for_encode(record, idx)?;
        total_len = total_len.saturating_add(record.encoded_len());
    }

    let mut out = Vec::with_capacity(total_len);
    let last_idx = records.len() - 1;
    for (idx, record) in records.iter().enumerate() {
        write_raw_frame(
            &mut out,
            FrameFlags {
                mb: idx == 0,
                me: idx == last_idx,
                cf: false,
            },
            record.tnf,
            &record.record_type,
            record.id.as_deref(),
            &record.payload,
        );
    }
    Ok(out)
}

/// Encodes a single logical [`NdefRecord`] as a chunked NDEF message whose chunks carry at most
/// `chunk_size` payload bytes each (`CF=1` initial/middle chunks and `TNF=Unchanged` continuations).
pub fn encode_ndef_chunked(record: &NdefRecord, chunk_size: usize) -> Result<Vec<u8>> {
    if chunk_size == 0 {
        return Err(NfcError::InvalidArgument("chunk_size must be greater than zero".to_owned()));
    }
    validate_record_for_encode(record, 0)?;
    if record.tnf == Tnf::Empty {
        return Err(NfcError::MalformedNdef("Empty (TNF=0x00) records cannot be chunked".to_owned()));
    }

    if record.payload.len() <= chunk_size {
        return encode_ndef_message(std::slice::from_ref(record));
    }

    let chunk_count = record.payload.len().div_ceil(chunk_size);
    let cont_count = chunk_count.saturating_sub(1);
    let cont_len_field = if chunk_size <= u8::MAX as usize {
        1usize
    } else {
        4usize
    };
    let cont_header_bytes = cont_count
        .checked_mul(2 + cont_len_field)
        .ok_or_else(|| NfcError::MalformedNdef("chunked NDEF encoded length overflow".to_owned()))?;
    let initial_header_bytes =
        2 + cont_len_field + record.record_type.len() + record.id.as_ref().map_or(0, |id| 1 + id.len());
    let estimated_len = initial_header_bytes
        .checked_add(record.payload.len())
        .and_then(|v| v.checked_add(cont_header_bytes))
        .ok_or_else(|| NfcError::MalformedNdef("chunked NDEF encoded length overflow".to_owned()))?;

    let mut out = Vec::new();
    out.try_reserve(estimated_len).map_err(|_| {
        NfcError::MalformedNdef(format!("cannot allocate {estimated_len} bytes for chunked NDEF message"))
    })?;
    let last_idx = chunk_count - 1;

    for (idx, slice) in record.payload.chunks(chunk_size).enumerate() {
        if idx == 0 {
            write_raw_frame(
                &mut out,
                FrameFlags {
                    mb: true,
                    me: false,
                    cf: true,
                },
                record.tnf,
                &record.record_type,
                record.id.as_deref(),
                slice,
            );
        } else {
            let is_last = idx == last_idx;
            write_raw_frame(
                &mut out,
                FrameFlags {
                    mb: false,
                    me: is_last,
                    cf: !is_last,
                },
                Tnf::Unchanged,
                &[],
                None,
                slice,
            );
        }
    }
    Ok(out)
}

struct ChunkAccumulator {
    tnf: Tnf,
    record_type: Vec<u8>,
    id: Option<Vec<u8>>,
    payload: Vec<u8>,
}

/// Decodes an NFC Forum NDEF binary message, reassembling chunked records (`CF`) and enforcing
/// strict structural and bounds validation.
pub fn decode_ndef_message(bytes: &[u8]) -> Result<NdefMessage> {
    if bytes.is_empty() {
        return Err(NfcError::MalformedNdef("NDEF message is empty".to_owned()));
    }

    let mut cursor = 0usize;
    let mut records = Vec::new();
    let mut pending_chunk: Option<ChunkAccumulator> = None;
    let mut frame_index = 0usize;
    let mut saw_me = false;

    while cursor < bytes.len() {
        if saw_me {
            return Err(NfcError::MalformedNdef(format!(
                "unexpected {} trailing byte(s) after Message End (ME) record",
                bytes.len() - cursor
            )));
        }

        if bytes.len() - cursor < 2 {
            return Err(NfcError::MalformedNdef(format!(
                "frame {frame_index}: truncated NDEF record header at offset {cursor}"
            )));
        }

        let flags = bytes[cursor];
        let type_len = bytes[cursor + 1] as usize;
        cursor += 2;

        let mb = (flags & FLAG_MB) != 0;
        let me = (flags & FLAG_ME) != 0;
        let cf = (flags & FLAG_CF) != 0;
        let sr = (flags & FLAG_SR) != 0;
        let il = (flags & FLAG_IL) != 0;
        let tnf = Tnf::from_u8(flags & MASK_TNF)?;

        if frame_index == 0 && !mb {
            return Err(NfcError::MalformedNdef(
                "first NDEF record must set the Message Begin (MB) flag".to_owned(),
            ));
        }
        if frame_index > 0 && mb {
            return Err(NfcError::MalformedNdef(format!(
                "frame {frame_index}: unexpected Message Begin (MB) flag after first record"
            )));
        }
        if tnf == Tnf::Reserved {
            return Err(NfcError::MalformedNdef(format!(
                "frame {frame_index}: Reserved TNF (0x07) is not permitted"
            )));
        }
        if cf && me {
            return Err(NfcError::MalformedNdef(format!(
                "frame {frame_index}: Chunk Flag (CF) and Message End (ME) cannot both be set"
            )));
        }

        let payload_len = if sr {
            if bytes.len() - cursor < 1 {
                return Err(NfcError::MalformedNdef(format!(
                    "frame {frame_index}: truncated 1-byte SR payload length at offset {cursor}"
                )));
            }
            let len = bytes[cursor] as usize;
            cursor += 1;
            len
        } else {
            if bytes.len() - cursor < 4 {
                return Err(NfcError::MalformedNdef(format!(
                    "frame {frame_index}: truncated 4-byte payload length at offset {cursor}"
                )));
            }
            let len = u32::from_be_bytes([
                bytes[cursor],
                bytes[cursor + 1],
                bytes[cursor + 2],
                bytes[cursor + 3],
            ]) as usize;
            cursor += 4;
            len
        };

        let id_len = if il {
            if bytes.len() - cursor < 1 {
                return Err(NfcError::MalformedNdef(format!(
                    "frame {frame_index}: truncated ID length byte at offset {cursor}"
                )));
            }
            let len = bytes[cursor] as usize;
            cursor += 1;
            Some(len)
        } else {
            None
        };

        let id_size = id_len.unwrap_or(0);
        let body_len = type_len
            .checked_add(id_size)
            .and_then(|v| v.checked_add(payload_len))
            .ok_or_else(|| NfcError::MalformedNdef(format!("frame {frame_index}: record length overflow")))?;
        if bytes.len() - cursor < body_len {
            return Err(NfcError::MalformedNdef(format!(
                "frame {frame_index}: record requires {body_len} body bytes but only {} remain",
                bytes.len() - cursor
            )));
        }

        let record_type = bytes[cursor..cursor + type_len].to_vec();
        cursor += type_len;
        let id = id_len.map(|len| {
            let slice = bytes[cursor..cursor + len].to_vec();
            cursor += len;
            slice
        });
        let payload = bytes[cursor..cursor + payload_len].to_vec();
        cursor += payload_len;

        match (&mut pending_chunk, tnf, cf) {
            (None, Tnf::Unchanged, _) => {
                return Err(NfcError::MalformedNdef(format!(
                    "frame {frame_index}: Unchanged TNF (0x06) without preceding initial chunk"
                )));
            },
            (None, Tnf::Empty, _) => {
                if cf || type_len != 0 || il || payload_len != 0 {
                    return Err(NfcError::MalformedNdef(format!(
                        "frame {frame_index}: Empty TNF (0x00) must have CF=0, IL=0, TYPE_LENGTH=0, PAYLOAD_LENGTH=0"
                    )));
                }
                records.push(NdefRecord::new(Tnf::Empty, Vec::new(), None, Vec::new()));
            },
            (None, Tnf::Unknown, is_cf) => {
                if type_len != 0 {
                    return Err(NfcError::MalformedNdef(format!(
                        "frame {frame_index}: Unknown TNF (0x05) must have TYPE_LENGTH=0"
                    )));
                }
                if is_cf {
                    pending_chunk = Some(ChunkAccumulator {
                        tnf,
                        record_type,
                        id,
                        payload,
                    });
                } else {
                    records.push(NdefRecord::new(tnf, record_type, id, payload));
                }
            },
            (None, _, true) => {
                if type_len == 0 {
                    return Err(NfcError::MalformedNdef(format!(
                        "frame {frame_index}: {tnf:?} initial chunk must have TYPE_LENGTH > 0"
                    )));
                }
                pending_chunk = Some(ChunkAccumulator {
                    tnf,
                    record_type,
                    id,
                    payload,
                });
            },
            (None, _, false) => {
                if type_len == 0 {
                    return Err(NfcError::MalformedNdef(format!(
                        "frame {frame_index}: {tnf:?} record must have TYPE_LENGTH > 0"
                    )));
                }
                records.push(NdefRecord::new(tnf, record_type, id, payload));
            },
            (Some(acc), Tnf::Unchanged, is_cf) => {
                if type_len != 0 || il {
                    return Err(NfcError::MalformedNdef(format!(
                        "frame {frame_index}: chunk continuation must have TYPE_LENGTH=0 and IL=0"
                    )));
                }
                acc.payload.extend_from_slice(&payload);
                if !is_cf {
                    let completed = pending_chunk.take().expect("chunk accumulator present");
                    records.push(NdefRecord::new(
                        completed.tnf,
                        completed.record_type,
                        completed.id,
                        completed.payload,
                    ));
                }
            },
            (Some(_), other_tnf, _) => {
                return Err(NfcError::MalformedNdef(format!(
                    "frame {frame_index}: expected Unchanged TNF (0x06) inside chunked record, got {other_tnf:?}"
                )));
            },
        }

        saw_me = me;
        frame_index += 1;
    }

    if pending_chunk.is_some() {
        return Err(NfcError::MalformedNdef(
            "unterminated chunked NDEF record at end of message".to_owned(),
        ));
    }
    if !saw_me {
        return Err(NfcError::MalformedNdef(
            "final NDEF record is missing the Message End (ME) flag".to_owned(),
        ));
    }

    Ok(NdefMessage { records })
}
