use core::sync::atomic::Ordering;
use g_0s_abi::{CapId, CapRights, RingHeader, CAP_NONE};

pub const BINDER_MAGIC: u32 = 0x444E_4247; // "GBND"
pub const BINDER_TX_HDR_SIZE: usize = 40;
pub const FLAT_OBJ_WIRE_SIZE: usize = 32;

pub const BINDER_TYPE_BINDER: u32 = 0x7362_2A85;
pub const BINDER_TYPE_HANDLE: u32 = 0x7368_2A85;
pub const BINDER_TYPE_FD: u32 = 0x6664_2A85;

pub const TF_ONE_WAY: u32 = 0x01;
pub const MAX_BINDER_OBJECTS: usize = 16;

pub use crate::service_manager::{
    ServiceManager, ServiceName, MAX_SERVICE_NAME, MAX_TREBLE_SERVICES,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinderError {
    Truncated,
    BufferFull,
    RingFull,
    InvalidRing,
    InvalidHeader,
    InvalidObjectType,
    InvalidCap,
    InvalidRights,
    AmbientFdForbidden,
    OffsetOutOfBounds,
    UnalignedOffset,
    TooManyObjects,
    NameTooLong,
    PermissionDenied,
    DuplicateService,
    ServiceNotFound,
    CapacityExceeded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlatObjectKind {
    Binder,
    Handle,
    FdCap,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlatBinderObject {
    pub obj_type: u32,
    pub flags: u32,
    pub binder_id: u64,
    pub cookie: u64,
    pub cap: CapId,
    pub rights: CapRights,
}

impl FlatBinderObject {
    pub fn kind(&self) -> Result<FlatObjectKind, BinderError> {
        match self.obj_type {
            BINDER_TYPE_BINDER => Ok(FlatObjectKind::Binder),
            BINDER_TYPE_HANDLE => Ok(FlatObjectKind::Handle),
            BINDER_TYPE_FD => Ok(FlatObjectKind::FdCap),
            _ => Err(BinderError::InvalidObjectType),
        }
    }

    pub fn validate(&self) -> Result<FlatObjectKind, BinderError> {
        let kind = self.kind()?;
        if self.rights.violates_wx() {
            return Err(BinderError::InvalidRights);
        }
        match kind {
            FlatObjectKind::FdCap => {
                // Reject any ambient integer FD lacking an explicit g-0s capability transfer.
                if self.cap == CAP_NONE {
                    return Err(BinderError::AmbientFdForbidden);
                }
                if self.rights == CapRights::NONE {
                    return Err(BinderError::InvalidRights);
                }
            }
            FlatObjectKind::Handle => {
                if self.cap == CAP_NONE {
                    return Err(BinderError::InvalidCap);
                }
            }
            FlatObjectKind::Binder => {
                if self.binder_id == 0 && self.cap == CAP_NONE {
                    return Err(BinderError::InvalidCap);
                }
            }
        }
        Ok(kind)
    }

    pub fn write_to(&self, dst: &mut [u8]) -> Result<(), BinderError> {
        if dst.len() < FLAT_OBJ_WIRE_SIZE {
            return Err(BinderError::BufferFull);
        }
        let _ = self.validate()?;
        dst[0..4].copy_from_slice(&self.obj_type.to_le_bytes());
        dst[4..8].copy_from_slice(&self.flags.to_le_bytes());
        dst[8..16].copy_from_slice(&self.binder_id.to_le_bytes());
        dst[16..24].copy_from_slice(&self.cookie.to_le_bytes());
        dst[24..28].copy_from_slice(&self.cap.0.to_le_bytes());
        dst[28..32].copy_from_slice(&self.rights.0.to_le_bytes());
        Ok(())
    }

    pub fn read_from(src: &[u8]) -> Result<Self, BinderError> {
        if src.len() < FLAT_OBJ_WIRE_SIZE {
            return Err(BinderError::Truncated);
        }
        let obj = Self {
            obj_type: r_u32(src, 0)?,
            flags: r_u32(src, 4)?,
            binder_id: r_u64(src, 8)?,
            cookie: r_u64(src, 16)?,
            cap: CapId(r_u32(src, 24)?),
            rights: CapRights(r_u32(src, 28)?),
        };
        let _ = obj.validate()?;
        Ok(obj)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BinderTransactionData {
    pub target_handle: u32,
    pub target_cap: CapId,
    pub code: u32,
    pub flags: u32,
    pub sender_pid: u32,
    pub sender_uid: u32,
    pub data_size: u32,
    pub offsets_size: u32,
}

fn r_u32(b: &[u8], off: usize) -> Result<u32, BinderError> {
    let end = off.checked_add(4).ok_or(BinderError::Truncated)?;
    let s = b.get(off..end).ok_or(BinderError::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn r_u64(b: &[u8], off: usize) -> Result<u64, BinderError> {
    let end = off.checked_add(8).ok_or(BinderError::Truncated)?;
    let s = b.get(off..end).ok_or(BinderError::Truncated)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn align4(v: usize) -> Result<usize, BinderError> {
    v.checked_add(3)
        .map(|x| x & !3)
        .ok_or(BinderError::BufferFull)
}

/// Zero-copy Parcel serializer writing directly into a caller-provided slice (or SPSC ring slot).
pub struct ParcelWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> ParcelWriter<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub const fn len(&self) -> usize {
        self.pos
    }

    pub const fn is_empty(&self) -> bool {
        self.pos == 0
    }

    pub fn written(&self) -> &[u8] {
        &self.buf[..self.pos]
    }

    pub fn write_u32(&mut self, v: u32) -> Result<(), BinderError> {
        let end = self.pos.checked_add(4).ok_or(BinderError::BufferFull)?;
        if end > self.buf.len() {
            return Err(BinderError::BufferFull);
        }
        self.buf[self.pos..end].copy_from_slice(&v.to_le_bytes());
        self.pos = end;
        Ok(())
    }

    pub fn write_i32(&mut self, v: i32) -> Result<(), BinderError> {
        self.write_u32(v as u32)
    }

    pub fn write_u64(&mut self, v: u64) -> Result<(), BinderError> {
        let end = self.pos.checked_add(8).ok_or(BinderError::BufferFull)?;
        if end > self.buf.len() {
            return Err(BinderError::BufferFull);
        }
        self.buf[self.pos..end].copy_from_slice(&v.to_le_bytes());
        self.pos = end;
        Ok(())
    }

    pub fn write_bytes(&mut self, data: &[u8]) -> Result<(), BinderError> {
        let len_u32 = u32::try_from(data.len()).map_err(|_| BinderError::BufferFull)?;
        let padded = align4(data.len())?;
        let need = 4usize.checked_add(padded).ok_or(BinderError::BufferFull)?;
        if self.pos.checked_add(need).is_none_or(|e| e > self.buf.len()) {
            return Err(BinderError::BufferFull);
        }
        self.write_u32(len_u32)?;
        self.buf[self.pos..self.pos + data.len()].copy_from_slice(data);
        if padded > data.len() {
            self.buf[self.pos + data.len()..self.pos + padded].fill(0);
        }
        self.pos += padded;
        Ok(())
    }

    pub fn write_flat_object(
        &mut self,
        obj: &FlatBinderObject,
        offsets: &mut [u32],
        offset_count: &mut usize,
    ) -> Result<(), BinderError> {
        if *offset_count >= offsets.len() || *offset_count >= MAX_BINDER_OBJECTS {
            return Err(BinderError::TooManyObjects);
        }
        let aligned = align4(self.pos)?;
        let end = aligned
            .checked_add(FLAT_OBJ_WIRE_SIZE)
            .ok_or(BinderError::BufferFull)?;
        if end > self.buf.len() {
            return Err(BinderError::BufferFull);
        }
        if aligned > self.pos {
            self.buf[self.pos..aligned].fill(0);
        }
        obj.write_to(&mut self.buf[aligned..end])?;
        offsets[*offset_count] = aligned as u32;
        *offset_count += 1;
        self.pos = end;
        Ok(())
    }
}

/// Zero-copy Parcel deserializer borrowing directly from an immutable wire buffer.
pub struct ParcelReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ParcelReader<'a> {
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn read_u32(&mut self) -> Result<u32, BinderError> {
        let v = r_u32(self.buf, self.pos)?;
        self.pos += 4;
        Ok(v)
    }

    pub fn read_i32(&mut self) -> Result<i32, BinderError> {
        self.read_u32().map(|v| v as i32)
    }

    pub fn read_u64(&mut self) -> Result<u64, BinderError> {
        let v = r_u64(self.buf, self.pos)?;
        self.pos += 8;
        Ok(v)
    }

    pub fn read_bytes(&mut self) -> Result<&'a [u8], BinderError> {
        let len = self.read_u32()? as usize;
        let padded = align4(len)?;
        let end = self.pos.checked_add(padded).ok_or(BinderError::Truncated)?;
        if end > self.buf.len() {
            return Err(BinderError::Truncated);
        }
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos = end;
        Ok(slice)
    }

    pub fn read_flat_object(&mut self) -> Result<FlatBinderObject, BinderError> {
        let aligned = align4(self.pos)?;
        let end = aligned
            .checked_add(FLAT_OBJ_WIRE_SIZE)
            .ok_or(BinderError::Truncated)?;
        if end > self.buf.len() {
            return Err(BinderError::Truncated);
        }
        let obj = FlatBinderObject::read_from(&self.buf[aligned..end])?;
        self.pos = end;
        Ok(obj)
    }
}

/// Zero-copy decoded view of a Binder transaction inside an SPSC slot or byte slice.
pub struct DecodedTransaction<'a> {
    pub header: BinderTransactionData,
    pub payload: &'a [u8],
    offsets: &'a [u8],
}

impl<'a> DecodedTransaction<'a> {
    pub fn parcel(&self) -> ParcelReader<'a> {
        ParcelReader::new(self.payload)
    }

    pub fn object_count(&self) -> usize {
        self.offsets.len() / 4
    }

    pub fn object_at(&self, idx: usize) -> Result<FlatBinderObject, BinderError> {
        if idx >= self.object_count() {
            return Err(BinderError::OffsetOutOfBounds);
        }
        let off = r_u32(self.offsets, idx * 4)? as usize;
        FlatBinderObject::read_from(&self.payload[off..])
    }
}

pub fn encode_transaction(
    dst: &mut [u8],
    tx: &BinderTransactionData,
    payload: &[u8],
    offsets: &[u32],
) -> Result<usize, BinderError> {
    if tx.target_cap == CAP_NONE {
        return Err(BinderError::InvalidCap);
    }
    if offsets.len() > MAX_BINDER_OBJECTS {
        return Err(BinderError::TooManyObjects);
    }
    let data_len = payload.len();
    let offsets_len = offsets.len() * 4;
    if tx.data_size as usize != data_len || tx.offsets_size as usize != offsets_len {
        return Err(BinderError::InvalidHeader);
    }
    validate_offsets(payload, offsets)?;

    let total = BINDER_TX_HDR_SIZE
        .checked_add(data_len)
        .and_then(|x| x.checked_add(offsets_len))
        .ok_or(BinderError::BufferFull)?;
    if dst.len() < total {
        return Err(BinderError::BufferFull);
    }

    dst[0..4].copy_from_slice(&BINDER_MAGIC.to_le_bytes());
    dst[4..8].copy_from_slice(&tx.target_handle.to_le_bytes());
    dst[8..12].copy_from_slice(&tx.target_cap.0.to_le_bytes());
    dst[12..16].copy_from_slice(&tx.code.to_le_bytes());
    dst[16..20].copy_from_slice(&tx.flags.to_le_bytes());
    dst[20..24].copy_from_slice(&tx.sender_pid.to_le_bytes());
    dst[24..28].copy_from_slice(&tx.sender_uid.to_le_bytes());
    dst[28..32].copy_from_slice(&tx.data_size.to_le_bytes());
    dst[32..36].copy_from_slice(&tx.offsets_size.to_le_bytes());
    dst[36..40].copy_from_slice(&0u32.to_le_bytes());

    let data_end = BINDER_TX_HDR_SIZE + data_len;
    dst[BINDER_TX_HDR_SIZE..data_end].copy_from_slice(payload);
    for (i, &off) in offsets.iter().enumerate() {
        let p = data_end + i * 4;
        dst[p..p + 4].copy_from_slice(&off.to_le_bytes());
    }
    Ok(total)
}

pub fn decode_transaction<'a>(src: &'a [u8]) -> Result<DecodedTransaction<'a>, BinderError> {
    if src.len() < BINDER_TX_HDR_SIZE || r_u32(src, 0)? != BINDER_MAGIC {
        return Err(BinderError::InvalidHeader);
    }
    let target_cap = CapId(r_u32(src, 8)?);
    if target_cap == CAP_NONE {
        return Err(BinderError::InvalidCap);
    }
    let data_size = r_u32(src, 28)?;
    let offsets_size = r_u32(src, 32)?;
    if (offsets_size & 3) != 0 || (offsets_size as usize) / 4 > MAX_BINDER_OBJECTS {
        return Err(BinderError::TooManyObjects);
    }
    let data_end = BINDER_TX_HDR_SIZE
        .checked_add(data_size as usize)
        .ok_or(BinderError::Truncated)?;
    let total = data_end
        .checked_add(offsets_size as usize)
        .ok_or(BinderError::Truncated)?;
    if total > src.len() {
        return Err(BinderError::Truncated);
    }

    let payload = &src[BINDER_TX_HDR_SIZE..data_end];
    let offsets_bytes = &src[data_end..total];
    let obj_count = offsets_bytes.len() / 4;
    let mut prev_end = 0usize;
    let mut i = 0usize;
    while i < obj_count {
        let off = r_u32(offsets_bytes, i * 4)? as usize;
        if (off & 3) != 0 {
            return Err(BinderError::UnalignedOffset);
        }
        let obj_end = off
            .checked_add(FLAT_OBJ_WIRE_SIZE)
            .ok_or(BinderError::OffsetOutOfBounds)?;
        if obj_end > payload.len() || off < prev_end {
            return Err(BinderError::OffsetOutOfBounds);
        }
        let _ = FlatBinderObject::read_from(&payload[off..obj_end])?;
        prev_end = obj_end;
        i += 1;
    }

    Ok(DecodedTransaction {
        header: BinderTransactionData {
            target_handle: r_u32(src, 4)?,
            target_cap,
            code: r_u32(src, 12)?,
            flags: r_u32(src, 16)?,
            sender_pid: r_u32(src, 20)?,
            sender_uid: r_u32(src, 24)?,
            data_size,
            offsets_size,
        },
        payload,
        offsets: offsets_bytes,
    })
}

fn validate_offsets(payload: &[u8], offsets: &[u32]) -> Result<(), BinderError> {
    let mut prev_end = 0usize;
    for &raw_off in offsets {
        let off = raw_off as usize;
        if (off & 3) != 0 {
            return Err(BinderError::UnalignedOffset);
        }
        let end = off
            .checked_add(FLAT_OBJ_WIRE_SIZE)
            .ok_or(BinderError::OffsetOutOfBounds)?;
        if end > payload.len() || off < prev_end {
            return Err(BinderError::OffsetOutOfBounds);
        }
        let _ = FlatBinderObject::read_from(&payload[off..end])?;
        prev_end = end;
    }
    Ok(())
}

/// Zero-copy SPSC slot reservation for direct in-ring Binder encoding/decoding.
pub fn spsc_acquire_write_slot<'a>(
    header: &RingHeader,
    slots: &'a mut [u8],
) -> Result<&'a mut [u8], BinderError> {
    if !header.is_valid() {
        return Err(BinderError::InvalidRing);
    }
    let slot_sz = header.slot_size as usize;
    let needed = (header.capacity as usize)
        .checked_mul(slot_sz)
        .ok_or(BinderError::InvalidRing)?;
    if slots.len() < needed {
        return Err(BinderError::InvalidRing);
    }
    let head = header.head.load(Ordering::Relaxed);
    let tail = header.tail.load(Ordering::Acquire);
    if head.wrapping_sub(tail) >= header.capacity {
        return Err(BinderError::RingFull);
    }
    let start = ((head & (header.capacity - 1)) as usize) * slot_sz;
    Ok(&mut slots[start..start + slot_sz])
}

pub fn spsc_commit_write_slot(header: &RingHeader) {
    let head = header.head.load(Ordering::Relaxed);
    header.head.store(head.wrapping_add(1), Ordering::Release);
}

pub fn spsc_peek_read_slot<'a>(
    header: &RingHeader,
    slots: &'a [u8],
) -> Result<Option<&'a [u8]>, BinderError> {
    if !header.is_valid() {
        return Err(BinderError::InvalidRing);
    }
    let slot_sz = header.slot_size as usize;
    let needed = (header.capacity as usize)
        .checked_mul(slot_sz)
        .ok_or(BinderError::InvalidRing)?;
    if slots.len() < needed {
        return Err(BinderError::InvalidRing);
    }
    let tail = header.tail.load(Ordering::Relaxed);
    let head = header.head.load(Ordering::Acquire);
    if head.wrapping_sub(tail) == 0 {
        return Ok(None);
    }
    let start = ((tail & (header.capacity - 1)) as usize) * slot_sz;
    Ok(Some(&slots[start..start + slot_sz]))
}

pub fn spsc_release_read_slot(header: &RingHeader) {
    let tail = header.tail.load(Ordering::Relaxed);
    header.tail.store(tail.wrapping_add(1), Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_copy_spsc_binder_parcel_and_cap_transfer_roundtrip() {
        let mut hdr = RingHeader {
            magic: 0,
            capacity: 0,
            slot_size: 0,
            flags: 0,
            head: core::sync::atomic::AtomicU32::new(0),
            _pad0: [0; 11],
            tail: core::sync::atomic::AtomicU32::new(0),
            _pad1: [0; 15],
        };
        assert!(hdr.init(4, 256));
        let mut slots = [0u8; 4 * 256];

        let mut payload_buf = [0u8; 160];
        let mut offsets = [0u32; 4];
        let mut obj_count = 0usize;
        let mut pw = ParcelWriter::new(&mut payload_buf);
        pw.write_u32(1).expect("interface token");
        pw.write_bytes(b"android.hardware.graphics.allocator").expect("iface");
        pw.write_flat_object(
            &FlatBinderObject {
                obj_type: BINDER_TYPE_FD,
                flags: 0,
                binder_id: 0,
                cookie: 0xABCD,
                cap: CapId(99),
                rights: CapRights::READ.union(CapRights::WRITE),
            },
            &mut offsets,
            &mut obj_count,
        )
        .expect("write fd cap");
        pw.write_flat_object(
            &FlatBinderObject {
                obj_type: BINDER_TYPE_HANDLE,
                flags: 0,
                binder_id: 7,
                cookie: 0,
                cap: CapId(42),
                rights: CapRights::SEND,
            },
            &mut offsets,
            &mut obj_count,
        )
        .expect("write handle");
        let payload_len = pw.len();

        let tx = BinderTransactionData {
            target_handle: 5,
            target_cap: CapId(10),
            code: 3,
            flags: TF_ONE_WAY,
            sender_pid: 1001,
            sender_uid: 1000,
            data_size: payload_len as u32,
            offsets_size: (obj_count * 4) as u32,
        };

        let wr_slot = spsc_acquire_write_slot(&hdr, &mut slots).expect("acquire slot");
        let frame_len =
            encode_transaction(wr_slot, &tx, &payload_buf[..payload_len], &offsets[..obj_count])
                .expect("encode into slot");
        assert!(frame_len <= 256);
        spsc_commit_write_slot(&hdr);

        let rd_slot = spsc_peek_read_slot(&hdr, &slots)
            .expect("peek ok")
            .expect("slot present");
        let dec = decode_transaction(rd_slot).expect("decode zero-copy");
        assert_eq!(dec.header, tx);
        assert_eq!(dec.object_count(), 2);
        let obj0 = dec.object_at(0).expect("obj0");
        assert_eq!(obj0.obj_type, BINDER_TYPE_FD);
        assert_eq!(obj0.cap, CapId(99));

        let mut pr = dec.parcel();
        assert_eq!(pr.read_u32(), Ok(1));
        assert_eq!(pr.read_bytes(), Ok(&b"android.hardware.graphics.allocator"[..]));
        assert_eq!(pr.read_flat_object().expect("read fd obj").cap, CapId(99));
        assert_eq!(pr.read_flat_object().expect("read handle obj").cap, CapId(42));
        spsc_release_read_slot(&hdr);
    }

    #[test]
    fn rejects_ambient_fd_without_capability() {
        let mut buf = [0u8; 128];
        let mut offsets = [0u32; 2];
        let mut count = 0usize;
        let mut pw = ParcelWriter::new(&mut buf);
        assert_eq!(
            pw.write_flat_object(
                &FlatBinderObject {
                    obj_type: BINDER_TYPE_FD,
                    flags: 0,
                    binder_id: 3,
                    cookie: 0,
                    cap: CAP_NONE,
                    rights: CapRights::READ,
                },
                &mut offsets,
                &mut count,
            ),
            Err(BinderError::AmbientFdForbidden)
        );
    }
}
