use crate::pe::{read_u32_le, read_u64_le, PeError, PeImage, IMAGE_DIR_IMPORT};

pub const MAX_IMPORT_DLLS: usize = 16;
pub const MAX_IMPORT_THUNKS: usize = 128;
pub const IMAGE_ORDINAL_FLAG64: u64 = 1u64 << 63;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShimFamily {
    WdfUmdf,
    Ndis,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportError {
    Pe(PeError),
    InvalidDescriptor,
    InvalidThunkRva,
    OrdinalImportForbidden,
    UnapprovedDll,
    UnapprovedSymbol,
    TooManyImports,
}

impl From<PeError> for ImportError {
    fn from(e: PeError) -> Self {
        Self::Pe(e)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub dll_count: usize,
    pub symbol_count: usize,
    pub uses_wdf: bool,
    pub uses_ndis: bool,
}

const APPROVED_WDF_SYMBOLS: &[&[u8]] = &[
    b"WdfDriverCreate",
    b"WdfDeviceCreate",
    b"WdfDeviceCreateDeviceInterface",
    b"WdfIoQueueCreate",
    b"WdfIoQueueRetrieveNextRequest",
    b"WdfRequestRetrieveInputBuffer",
    b"WdfRequestRetrieveOutputBuffer",
    b"WdfRequestComplete",
    b"WdfRequestCompleteWithInformation",
    b"WdfDmaEnablerCreate",
    b"WdfDmaTransactionCreate",
    b"WdfDmaTransactionInitializeUsingRequest",
    b"WdfDmaTransactionExecute",
    b"WdfDmaTransactionDmaCompleted",
    b"WdfCommonBufferCreate",
    b"WdfInterruptCreate",
    b"WdfMemoryCreate",
    b"WdfMemoryCopyFromBuffer",
    b"WdfMemoryCopyToBuffer",
    b"WdfSpinLockCreate",
    b"WdfWaitLockCreate",
];

const APPROVED_NDIS_SYMBOLS: &[&[u8]] = &[
    b"NdisMRegisterMiniportDriver",
    b"NdisMDeregisterMiniportDriver",
    b"NdisMSetMiniportAttributes",
    b"NdisMAllocateNetBufferSGList",
    b"NdisMFreeNetBufferSGList",
    b"NdisMIndicateReceiveNetBufferLists",
    b"NdisMSendNetBufferListsComplete",
    b"NdisAllocateMemoryWithTagPriority",
    b"NdisFreeMemory",
];

pub fn eq_ascii_nocase(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

pub fn classify_shim_dll(dll_name: &[u8]) -> Option<ShimFamily> {
    if dll_name.eq_ignore_ascii_case(b"wdf01000.sys")
        || dll_name.eq_ignore_ascii_case(b"wdfldr.sys")
        || dll_name.eq_ignore_ascii_case(b"wdf_shim.dll")
        || dll_name.eq_ignore_ascii_case(b"umdf_shim.dll")
        || dll_name.eq_ignore_ascii_case(b"umdf2_shim.dll")
    {
        return Some(ShimFamily::WdfUmdf);
    }
    if dll_name.eq_ignore_ascii_case(b"ndis.sys")
        || dll_name.eq_ignore_ascii_case(b"ndis_shim.dll")
    {
        return Some(ShimFamily::Ndis);
    }
    None
}

pub fn is_approved_symbol(family: ShimFamily, sym: &[u8]) -> bool {
    let list = match family {
        ShimFamily::WdfUmdf => APPROVED_WDF_SYMBOLS,
        ShimFamily::Ndis => APPROVED_NDIS_SYMBOLS,
    };
    list.contains(&sym)
}

/// Strictly verifies every PE32+ import descriptor & ILT thunk against the UMDF 2.0 / WDF / NDIS allowlist.
/// Fails closed on `ntoskrnl.exe`, `hal.dll`, ordinal imports, or any unapproved symbol.
pub fn verify_imports(pe: &PeImage, bytes: &[u8]) -> Result<ImportReport, ImportError> {
    let mut report = ImportReport::default();
    let Some(dir) = pe.data_dir(IMAGE_DIR_IMPORT) else {
        return Ok(report);
    };
    let desc_base = pe
        .rva_to_offset(dir.virtual_address)
        .ok_or(ImportError::InvalidDescriptor)?;
    let desc_end = desc_base
        .checked_add(dir.size as usize)
        .ok_or(ImportError::InvalidDescriptor)?;
    if desc_end > bytes.len() {
        return Err(ImportError::Pe(PeError::Truncated));
    }

    let mut idx = 0usize;
    while idx < MAX_IMPORT_DLLS {
        let off = desc_base + idx * 20;
        if off + 20 > desc_end {
            break;
        }
        let orig_first_thunk = read_u32_le(bytes, off)?;
        let name_rva = read_u32_le(bytes, off + 12)?;
        let first_thunk = read_u32_le(bytes, off + 16)?;
        if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            return Ok(report);
        }
        if name_rva == 0 || first_thunk == 0 {
            return Err(ImportError::InvalidDescriptor);
        }

        let dll_name = pe
            .read_cstr_at_rva(bytes, name_rva, 64)
            .ok_or(ImportError::InvalidDescriptor)?;
        let family = classify_shim_dll(dll_name).ok_or(ImportError::UnapprovedDll)?;
        match family {
            ShimFamily::WdfUmdf => report.uses_wdf = true,
            ShimFamily::Ndis => report.uses_ndis = true,
        }

        let ilt_rva = if orig_first_thunk != 0 {
            orig_first_thunk
        } else {
            first_thunk
        };
        let mut ilt_off = pe
            .rva_to_offset(ilt_rva)
            .ok_or(ImportError::InvalidThunkRva)?;
        let mut iat_off = pe
            .rva_to_offset(first_thunk)
            .ok_or(ImportError::InvalidThunkRva)?;

        loop {
            if ilt_off + 8 > bytes.len() || iat_off + 8 > bytes.len() {
                return Err(ImportError::Pe(PeError::Truncated));
            }
            let thunk = read_u64_le(bytes, ilt_off)?;
            if thunk == 0 {
                break;
            }
            if report.symbol_count >= MAX_IMPORT_THUNKS {
                return Err(ImportError::TooManyImports);
            }
            if (thunk & IMAGE_ORDINAL_FLAG64) != 0 {
                return Err(ImportError::OrdinalImportForbidden);
            }
            let hint_name_rva = u32::try_from(thunk).map_err(|_| ImportError::InvalidThunkRva)?;
            let name_field_rva = hint_name_rva
                .checked_add(2)
                .ok_or(ImportError::InvalidThunkRva)?;
            let sym = pe
                .read_cstr_at_rva(bytes, name_field_rva, 128)
                .ok_or(ImportError::InvalidThunkRva)?;
            if sym.is_empty() || !is_approved_symbol(family, sym) {
                return Err(ImportError::UnapprovedSymbol);
            }
            report.symbol_count += 1;
            ilt_off += 8;
            iat_off += 8;
        }

        report.dll_count += 1;
        idx += 1;
    }

    if desc_base + MAX_IMPORT_DLLS * 20 < desc_end {
        return Err(ImportError::TooManyImports);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe::{
        DOS_MAGIC, IMAGE_FILE_MACHINE_AMD64, IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_SCN_MEM_EXECUTE,
        IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE, PE_SIGNATURE,
    };

    fn put_u16(b: &mut [u8], off: usize, v: u16) {
        b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn build_pe_with_imports(dll: &[u8], symbols: &[&[u8]], ordinal: bool) -> [u8; 0x1000] {
        let mut buf = [0u8; 0x1000];
        put_u16(&mut buf, 0, DOS_MAGIC);
        put_u32(&mut buf, 0x3C, 0x80);
        put_u32(&mut buf, 0x80, PE_SIGNATURE);
        put_u16(&mut buf, 0x84, IMAGE_FILE_MACHINE_AMD64);
        put_u16(&mut buf, 0x86, 2);
        put_u16(&mut buf, 0x94, 240);
        let opt = 0x98;
        put_u16(&mut buf, opt, IMAGE_NT_OPTIONAL_HDR64_MAGIC);
        put_u32(&mut buf, opt + 16, 0x1000);
        put_u64(&mut buf, opt + 24, 0x14000_0000);
        put_u32(&mut buf, opt + 32, 0x1000);
        put_u32(&mut buf, opt + 36, 0x200);
        put_u32(&mut buf, opt + 56, 0x3000);
        put_u32(&mut buf, opt + 60, 0x400);
        put_u32(&mut buf, opt + 108, 16);
        // Import dir at RVA 0x2000, size 40
        put_u32(&mut buf, opt + 112 + IMAGE_DIR_IMPORT * 8, 0x2000);
        put_u32(&mut buf, opt + 112 + IMAGE_DIR_IMPORT * 8 + 4, 40);

        let sec = opt + 240;
        buf[sec..sec + 5].copy_from_slice(b".text");
        put_u32(&mut buf, sec + 8, 0x200);
        put_u32(&mut buf, sec + 12, 0x1000);
        put_u32(&mut buf, sec + 16, 0x200);
        put_u32(&mut buf, sec + 20, 0x400);
        put_u32(&mut buf, sec + 36, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE);

        let s1 = sec + 40;
        buf[s1..s1 + 6].copy_from_slice(b".idata");
        put_u32(&mut buf, s1 + 8, 0x400);
        put_u32(&mut buf, s1 + 12, 0x2000);
        put_u32(&mut buf, s1 + 16, 0x400);
        put_u32(&mut buf, s1 + 20, 0x600);
        put_u32(&mut buf, s1 + 36, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE);

        // .idata raw=0x600, rva=0x2000: descriptor at +0, ILT at +0x40, IAT at +0x100, strings at +0x200
        put_u32(&mut buf, 0x600, 0x2040); // OriginalFirstThunk
        put_u32(&mut buf, 0x600 + 12, 0x2200); // Name RVA
        put_u32(&mut buf, 0x600 + 16, 0x2100); // FirstThunk
        buf[0x800..0x800 + dll.len()].copy_from_slice(dll);

        let mut str_cursor = 0x840usize;
        for (i, sym) in symbols.iter().enumerate() {
            if ordinal {
                put_u64(&mut buf, 0x640 + i * 8, IMAGE_ORDINAL_FLAG64 | 1);
            } else {
                let sym_rva = 0x2000u64 + (str_cursor - 0x600) as u64;
                put_u64(&mut buf, 0x640 + i * 8, sym_rva);
                buf[str_cursor + 2..str_cursor + 2 + sym.len()].copy_from_slice(sym);
                str_cursor += 2 + sym.len() + 2;
            }
        }
        buf
    }

    #[test]
    fn allows_approved_wdf_and_ndis_shim_imports() {
        let raw_wdf = build_pe_with_imports(
            b"Wdf01000.sys",
            &[
                b"WdfDriverCreate",
                b"WdfDeviceCreate",
                b"WdfIoQueueCreate",
                b"WdfDmaEnablerCreate",
            ],
            false,
        );
        let pe = PeImage::parse(&raw_wdf).expect("parse PE");
        let rep = verify_imports(&pe, &raw_wdf).expect("verify WDF imports");
        assert_eq!(rep.dll_count, 1);
        assert_eq!(rep.symbol_count, 4);
        assert!(rep.uses_wdf && !rep.uses_ndis);

        let raw_ndis = build_pe_with_imports(
            b"ndis_shim.dll",
            &[b"NdisMRegisterMiniportDriver", b"NdisMSetMiniportAttributes"],
            false,
        );
        let pe2 = PeImage::parse(&raw_ndis).expect("parse NDIS PE");
        let rep2 = verify_imports(&pe2, &raw_ndis).expect("verify NDIS imports");
        assert_eq!(rep2.symbol_count, 2);
        assert!(rep2.uses_ndis && !rep2.uses_wdf);
    }

    #[test]
    fn rejects_ntoskrnl_unapproved_symbols_and_ordinals() {
        let ntos = build_pe_with_imports(b"ntoskrnl.exe", &[b"KeBugCheckEx"], false);
        let pe = PeImage::parse(&ntos).expect("parse");
        assert_eq!(verify_imports(&pe, &ntos), Err(ImportError::UnapprovedDll));

        let bad_sym = build_pe_with_imports(b"wdf_shim.dll", &[b"MmMapIoSpace"], false);
        let pe2 = PeImage::parse(&bad_sym).expect("parse");
        assert_eq!(
            verify_imports(&pe2, &bad_sym),
            Err(ImportError::UnapprovedSymbol)
        );

        let ord = build_pe_with_imports(b"wdf_shim.dll", &[b"WdfDriverCreate"], true);
        let pe3 = PeImage::parse(&ord).expect("parse");
        assert_eq!(
            verify_imports(&pe3, &ord),
            Err(ImportError::OrdinalImportForbidden)
        );
    }
}
