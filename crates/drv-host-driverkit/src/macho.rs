use g_0s_abi::CapRights;

pub const MH_MAGIC_64: u32 = 0xFEED_FACF;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000C;

pub const MH_EXECUTE: u32 = 0x2;
pub const MH_DYLIB: u32 = 0x6;
pub const MH_BUNDLE: u32 = 0x8;

pub const LC_SYMTAB: u32 = 0x02;
pub const LC_SEGMENT_64: u32 = 0x19;

pub const VM_PROT_READ: u32 = 0x1;
pub const VM_PROT_WRITE: u32 = 0x2;
pub const VM_PROT_EXECUTE: u32 = 0x4;
pub const VM_PROT_ALL: u32 = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE;

pub const MACHO_HEADER64_SIZE: usize = 32;
pub const LC_SEGMENT_64_SIZE: usize = 72;
pub const SECTION_64_SIZE: usize = 80;
pub const NLIST_64_SIZE: usize = 16;

const N_STAB: u8 = 0xE0;
const N_TYPE_MASK: u8 = 0x0E;
const N_UNDF: u8 = 0x00;
const N_EXT: u8 = 0x01;

pub const MAX_MACHO_SEGMENTS: usize = 16;
pub const MAX_MACHO_LOAD_CMDS: usize = 64;
pub const MAX_MACHO_SYMBOLS: usize = 128;

pub const ENTITLEMENT_DRIVERKIT_BASE: &[u8] = b"com.apple.developer.driverkit";

const APPROVED_DRIVERKIT_SYMBOLS: &[&[u8]] = &[
    b"IOService::Init",
    b"IOService::Start",
    b"IOService::Stop",
    b"IOService::RegisterService",
    b"IOService::NewUserClient",
    b"IOUserClient::ExternalMethod",
    b"IOUserClient::CopyClientMemoryForType",
    b"IOUserClient::Stop",
    b"IOBufferMemoryDescriptor::Create",
    b"IOBufferMemoryDescriptor::SetLength",
    b"IOBufferMemoryDescriptor::GetAddressRange",
    b"IOMemoryDescriptor::CreateMapping",
    b"IOMemoryDescriptor::Map",
    b"IODMACommand::Create",
    b"IODMACommand::PrepareForDMA",
    b"IODMACommand::CompleteDMA",
    b"IODispatchQueue::Create",
    b"IODispatchQueue::DispatchSync",
    b"IODispatchQueue::DispatchAsync",
    b"IOInterruptDispatchSource::Create",
    b"IOTimerDispatchSource::Create",
    b"OSObject::retain",
    b"OSObject::release",
];

const APPROVED_DRIVERKIT_ENTITLEMENTS: &[&[u8]] = &[
    ENTITLEMENT_DRIVERKIT_BASE,
    b"com.apple.developer.driverkit.transport.pci",
    b"com.apple.developer.driverkit.transport.usb",
    b"com.apple.developer.driverkit.transport.hid",
    b"com.apple.developer.driverkit.family.networking",
    b"com.apple.developer.driverkit.family.block-storage-device",
    b"com.apple.developer.driverkit.family.audio",
    b"com.apple.developer.driverkit.userclient-access",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MachoCpuType {
    Arm64,
    X86_64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MachoError {
    Truncated,
    InvalidMagic,
    UnsupportedCpuType,
    InvalidFileType,
    TooManyLoadCommands,
    InvalidLoadCommand,
    SegmentCountExceeded,
    WxViolation,
    InvalidProtection,
    InvalidSegmentRange,
    OverlappingSegments,
    InvalidSymtab,
    TooManySymbols,
    UnapprovedSymbol,
    MissingBaseEntitlement,
    UnapprovedEntitlement,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MachoHeader {
    pub cpu_type: MachoCpuType,
    pub cpu_subtype: u32,
    pub file_type: u32,
    pub ncmds: u32,
    pub sizeofcmds: u32,
    pub flags: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MachoSegment64 {
    pub segname: [u8; 16],
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: u32,
    pub initprot: u32,
    pub nsects: u32,
    pub flags: u32,
}

impl MachoSegment64 {
    pub fn rights(&self) -> Result<CapRights, MachoError> {
        let wx = VM_PROT_WRITE | VM_PROT_EXECUTE;
        if (self.initprot & wx) == wx || (self.maxprot & wx) == wx {
            return Err(MachoError::WxViolation);
        }
        if (self.initprot & !VM_PROT_ALL) != 0
            || (self.maxprot & !VM_PROT_ALL) != 0
            || (self.initprot & !self.maxprot) != 0
        {
            return Err(MachoError::InvalidProtection);
        }
        let mut r = CapRights::NONE;
        if (self.initprot & VM_PROT_READ) != 0 {
            r = r.union(CapRights::READ);
        }
        if (self.initprot & VM_PROT_WRITE) != 0 {
            r = r.union(CapRights::WRITE);
        }
        if (self.initprot & VM_PROT_EXECUTE) != 0 {
            r = r.union(CapRights::EXEC);
        }
        Ok(r)
    }

    pub fn name_bytes(&self) -> &[u8] {
        let len = self
            .segname
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.segname.len());
        &self.segname[..len]
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MachoSymtab {
    pub symoff: u32,
    pub nsyms: u32,
    pub stroff: u32,
    pub strsize: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SymbolReport {
    pub entitlement_count: usize,
    pub symbol_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MachoImage {
    pub header: MachoHeader,
    pub segments: [MachoSegment64; MAX_MACHO_SEGMENTS],
    pub num_segments: usize,
    pub symtab: Option<MachoSymtab>,
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, MachoError> {
    let end = off.checked_add(4).ok_or(MachoError::Truncated)?;
    let s = bytes.get(off..end).ok_or(MachoError::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, MachoError> {
    let end = off.checked_add(8).ok_or(MachoError::Truncated)?;
    let s = bytes.get(off..end).ok_or(MachoError::Truncated)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

pub fn is_approved_symbol(sym: &[u8]) -> bool {
    if sym.is_empty() {
        return false;
    }
    let normalized = if sym[0] == b'_' { &sym[1..] } else { sym };
    APPROVED_DRIVERKIT_SYMBOLS.contains(&normalized)
}

pub fn is_approved_entitlement(ent: &[u8]) -> bool {
    APPROVED_DRIVERKIT_ENTITLEMENTS.contains(&ent)
}

pub fn verify_entitlements(entitlements: &[&[u8]]) -> Result<usize, MachoError> {
    let mut has_base = false;
    for &ent in entitlements {
        if !is_approved_entitlement(ent) {
            return Err(MachoError::UnapprovedEntitlement);
        }
        if ent == ENTITLEMENT_DRIVERKIT_BASE {
            has_base = true;
        }
    }
    if !has_base {
        return Err(MachoError::MissingBaseEntitlement);
    }
    Ok(entitlements.len())
}

pub fn verify_symbols(symbols: &[&[u8]]) -> Result<usize, MachoError> {
    if symbols.len() > MAX_MACHO_SYMBOLS {
        return Err(MachoError::TooManySymbols);
    }
    for &sym in symbols {
        if !is_approved_symbol(sym) {
            return Err(MachoError::UnapprovedSymbol);
        }
    }
    Ok(symbols.len())
}

pub fn verify_entitlements_and_symbols(
    entitlements: &[&[u8]],
    symbols: &[&[u8]],
) -> Result<SymbolReport, MachoError> {
    let entitlement_count = verify_entitlements(entitlements)?;
    let symbol_count = verify_symbols(symbols)?;
    Ok(SymbolReport {
        entitlement_count,
        symbol_count,
    })
}

impl MachoImage {
    pub fn parse(bytes: &[u8]) -> Result<Self, MachoError> {
        if bytes.len() < MACHO_HEADER64_SIZE {
            return Err(MachoError::Truncated);
        }
        if read_u32_le(bytes, 0)? != MH_MAGIC_64 {
            return Err(MachoError::InvalidMagic);
        }
        let cpu_type = match read_u32_le(bytes, 4)? {
            CPU_TYPE_ARM64 => MachoCpuType::Arm64,
            CPU_TYPE_X86_64 => MachoCpuType::X86_64,
            _ => return Err(MachoError::UnsupportedCpuType),
        };
        let cpu_subtype = read_u32_le(bytes, 8)?;
        let file_type = read_u32_le(bytes, 12)?;
        if !matches!(file_type, MH_EXECUTE | MH_DYLIB | MH_BUNDLE) {
            return Err(MachoError::InvalidFileType);
        }
        let ncmds = read_u32_le(bytes, 16)?;
        let sizeofcmds = read_u32_le(bytes, 20)?;
        let flags = read_u32_le(bytes, 24)?;
        if ncmds == 0 || (ncmds as usize) > MAX_MACHO_LOAD_CMDS {
            return Err(MachoError::TooManyLoadCommands);
        }
        let cmds_end = MACHO_HEADER64_SIZE
            .checked_add(sizeofcmds as usize)
            .ok_or(MachoError::Truncated)?;
        if cmds_end > bytes.len() {
            return Err(MachoError::Truncated);
        }

        let mut segments = [MachoSegment64::default(); MAX_MACHO_SEGMENTS];
        let mut num_segments = 0usize;
        let mut symtab = None;
        let mut cursor = MACHO_HEADER64_SIZE;
        let mut cmd_idx = 0u32;

        while cmd_idx < ncmds {
            if cursor.checked_add(8).is_none_or(|e| e > cmds_end) {
                return Err(MachoError::Truncated);
            }
            let cmd = read_u32_le(bytes, cursor)?;
            let cmdsize = read_u32_le(bytes, cursor + 4)? as usize;
            if cmdsize < 8 || (cmdsize & 3) != 0 {
                return Err(MachoError::InvalidLoadCommand);
            }
            let next_cursor = cursor
                .checked_add(cmdsize)
                .ok_or(MachoError::InvalidLoadCommand)?;
            if next_cursor > cmds_end {
                return Err(MachoError::Truncated);
            }

            if cmd == LC_SEGMENT_64 {
                if num_segments >= MAX_MACHO_SEGMENTS {
                    return Err(MachoError::SegmentCountExceeded);
                }
                if cmdsize < LC_SEGMENT_64_SIZE {
                    return Err(MachoError::InvalidLoadCommand);
                }
                let mut segname = [0u8; 16];
                segname.copy_from_slice(&bytes[cursor + 8..cursor + 24]);
                let seg = MachoSegment64 {
                    segname,
                    vmaddr: read_u64_le(bytes, cursor + 24)?,
                    vmsize: read_u64_le(bytes, cursor + 32)?,
                    fileoff: read_u64_le(bytes, cursor + 40)?,
                    filesize: read_u64_le(bytes, cursor + 48)?,
                    maxprot: read_u32_le(bytes, cursor + 56)?,
                    initprot: read_u32_le(bytes, cursor + 60)?,
                    nsects: read_u32_le(bytes, cursor + 64)?,
                    flags: read_u32_le(bytes, cursor + 68)?,
                };
                let sect_bytes = (seg.nsects as usize)
                    .checked_mul(SECTION_64_SIZE)
                    .and_then(|n| LC_SEGMENT_64_SIZE.checked_add(n))
                    .ok_or(MachoError::InvalidLoadCommand)?;
                if sect_bytes > cmdsize {
                    return Err(MachoError::InvalidLoadCommand);
                }
                let _ = seg.rights()?;
                if seg.filesize > seg.vmsize {
                    return Err(MachoError::InvalidSegmentRange);
                }
                let file_end = seg
                    .fileoff
                    .checked_add(seg.filesize)
                    .ok_or(MachoError::InvalidSegmentRange)?;
                if file_end > bytes.len() as u64 {
                    return Err(MachoError::InvalidSegmentRange);
                }
                let vm_end = seg
                    .vmaddr
                    .checked_add(seg.vmsize)
                    .ok_or(MachoError::InvalidSegmentRange)?;
                if seg.vmsize > 0 {
                    let mut prev_i = 0usize;
                    while prev_i < num_segments {
                        let prev = &segments[prev_i];
                        if prev.vmsize > 0 {
                            let prev_end = prev.vmaddr + prev.vmsize;
                            if seg.vmaddr < prev_end && prev.vmaddr < vm_end {
                                return Err(MachoError::OverlappingSegments);
                            }
                        }
                        prev_i += 1;
                    }
                }
                segments[num_segments] = seg;
                num_segments += 1;
            } else if cmd == LC_SYMTAB {
                if cmdsize < 24 || symtab.is_some() {
                    return Err(MachoError::InvalidSymtab);
                }
                let tab = MachoSymtab {
                    symoff: read_u32_le(bytes, cursor + 8)?,
                    nsyms: read_u32_le(bytes, cursor + 12)?,
                    stroff: read_u32_le(bytes, cursor + 16)?,
                    strsize: read_u32_le(bytes, cursor + 20)?,
                };
                let sym_end = (tab.symoff as usize)
                    .checked_add(
                        (tab.nsyms as usize)
                            .checked_mul(NLIST_64_SIZE)
                            .ok_or(MachoError::InvalidSymtab)?,
                    )
                    .ok_or(MachoError::InvalidSymtab)?;
                let str_end = (tab.stroff as usize)
                    .checked_add(tab.strsize as usize)
                    .ok_or(MachoError::InvalidSymtab)?;
                if sym_end > bytes.len() || str_end > bytes.len() {
                    return Err(MachoError::InvalidSymtab);
                }
                symtab = Some(tab);
            }

            cursor = next_cursor;
            cmd_idx += 1;
        }

        if num_segments == 0 {
            return Err(MachoError::InvalidLoadCommand);
        }

        Ok(Self {
            header: MachoHeader {
                cpu_type,
                cpu_subtype,
                file_type,
                ncmds,
                sizeofcmds,
                flags,
            },
            segments,
            num_segments,
            symtab,
        })
    }

    pub fn segments(&self) -> &[MachoSegment64] {
        &self.segments[..self.num_segments]
    }

    pub fn verify_symtab_imports(&self, bytes: &[u8]) -> Result<usize, MachoError> {
        let Some(tab) = self.symtab else {
            return Ok(0);
        };
        if (tab.nsyms as usize) > MAX_MACHO_SYMBOLS {
            return Err(MachoError::TooManySymbols);
        }
        let str_base = tab.stroff as usize;
        let str_end = str_base
            .checked_add(tab.strsize as usize)
            .ok_or(MachoError::InvalidSymtab)?;
        if str_end > bytes.len() {
            return Err(MachoError::InvalidSymtab);
        }
        let strtab = &bytes[str_base..str_end];
        let mut verified = 0usize;
        let mut i = 0usize;
        while i < tab.nsyms as usize {
            let off = (tab.symoff as usize) + i * NLIST_64_SIZE;
            if off + NLIST_64_SIZE > bytes.len() {
                return Err(MachoError::InvalidSymtab);
            }
            let n_strx = read_u32_le(bytes, off)? as usize;
            let n_type = bytes[off + 4];
            let is_undef_ext =
                (n_type & N_STAB) == 0 && (n_type & N_TYPE_MASK) == N_UNDF && (n_type & N_EXT) != 0;
            if is_undef_ext {
                if n_strx >= strtab.len() {
                    return Err(MachoError::InvalidSymtab);
                }
                let tail = &strtab[n_strx..];
                let nul = tail.iter().position(|&b| b == 0).ok_or(MachoError::InvalidSymtab)?;
                let sym = &tail[..nul];
                if !is_approved_symbol(sym) {
                    return Err(MachoError::UnapprovedSymbol);
                }
                verified += 1;
            }
            i += 1;
        }
        Ok(verified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    #[allow(clippy::too_many_arguments)]
    fn write_seg64(
        buf: &mut [u8],
        off: usize,
        name: &[u8],
        vmaddr: u64,
        vmsize: u64,
        fileoff: u64,
        filesize: u64,
        maxprot: u32,
        initprot: u32,
    ) {
        put_u32(buf, off, LC_SEGMENT_64);
        put_u32(buf, off + 4, LC_SEGMENT_64_SIZE as u32);
        let n = name.len().min(16);
        buf[off + 8..off + 8 + n].copy_from_slice(&name[..n]);
        put_u64(buf, off + 24, vmaddr);
        put_u64(buf, off + 32, vmsize);
        put_u64(buf, off + 40, fileoff);
        put_u64(buf, off + 48, filesize);
        put_u32(buf, off + 56, maxprot);
        put_u32(buf, off + 60, initprot);
        put_u32(buf, off + 64, 0);
        put_u32(buf, off + 68, 0);
    }

    fn build_macho_image(
        cpu_type: u32,
        data_maxprot: u32,
        data_initprot: u32,
        data_vmaddr: u64,
        import_syms: &[&[u8]],
    ) -> [u8; 0x2000] {
        let mut buf = [0u8; 0x2000];
        let ncmds = if import_syms.is_empty() { 2 } else { 3 };
        let sizeofcmds = (2 * LC_SEGMENT_64_SIZE + if import_syms.is_empty() { 0 } else { 24 }) as u32;
        put_u32(&mut buf, 0, MH_MAGIC_64);
        put_u32(&mut buf, 4, cpu_type);
        put_u32(&mut buf, 8, 0);
        put_u32(&mut buf, 12, MH_EXECUTE);
        put_u32(&mut buf, 16, ncmds);
        put_u32(&mut buf, 20, sizeofcmds);
        put_u32(&mut buf, 24, 0);
        put_u32(&mut buf, 28, 0);

        // __TEXT RX at 0x1_0000_0000
        write_seg64(
            &mut buf,
            MACHO_HEADER64_SIZE,
            b"__TEXT",
            0x1_0000_0000,
            0x1000,
            0x0400,
            0x0400,
            VM_PROT_READ | VM_PROT_EXECUTE,
            VM_PROT_READ | VM_PROT_EXECUTE,
        );
        // __DATA RW at data_vmaddr
        write_seg64(
            &mut buf,
            MACHO_HEADER64_SIZE + LC_SEGMENT_64_SIZE,
            b"__DATA",
            data_vmaddr,
            0x1000,
            0x0800,
            0x0400,
            data_maxprot,
            data_initprot,
        );

        if !import_syms.is_empty() {
            let cmd_off = MACHO_HEADER64_SIZE + 2 * LC_SEGMENT_64_SIZE;
            let symoff = 0x1000usize;
            let stroff = 0x1400usize;
            let mut str_cursor = 1usize; // byte 0 is NUL
            for (i, sym) in import_syms.iter().enumerate() {
                let nlist_off = symoff + i * NLIST_64_SIZE;
                put_u32(&mut buf, nlist_off, str_cursor as u32);
                buf[nlist_off + 4] = N_UNDF | N_EXT;
                buf[stroff + str_cursor..stroff + str_cursor + sym.len()].copy_from_slice(sym);
                str_cursor += sym.len() + 1;
            }
            put_u32(&mut buf, cmd_off, LC_SYMTAB);
            put_u32(&mut buf, cmd_off + 4, 24);
            put_u32(&mut buf, cmd_off + 8, symoff as u32);
            put_u32(&mut buf, cmd_off + 12, import_syms.len() as u32);
            put_u32(&mut buf, cmd_off + 16, stroff as u32);
            put_u32(&mut buf, cmd_off + 20, str_cursor as u32);
        }
        buf
    }

    #[test]
    fn parses_valid_arm64_and_x86_64_macho_images_with_wx_rights() {
        for (raw_cpu, expected) in [
            (CPU_TYPE_ARM64, MachoCpuType::Arm64),
            (CPU_TYPE_X86_64, MachoCpuType::X86_64),
        ] {
            let img_bytes = build_macho_image(
                raw_cpu,
                VM_PROT_READ | VM_PROT_WRITE,
                VM_PROT_READ | VM_PROT_WRITE,
                0x1_0000_1000,
                &[
                    b"_IOService::Start",
                    b"_IOUserClient::ExternalMethod",
                    b"IOBufferMemoryDescriptor::Create",
                    b"IOMemoryDescriptor::CreateMapping",
                ],
            );
            let img = MachoImage::parse(&img_bytes).expect("parse valid Mach-O 64");
            assert_eq!(img.header.cpu_type, expected);
            assert_eq!(img.num_segments, 2);
            assert_eq!(img.segments()[0].name_bytes(), b"__TEXT");
            assert_eq!(
                img.segments()[0].rights(),
                Ok(CapRights::READ.union(CapRights::EXEC))
            );
            assert_eq!(img.segments()[1].name_bytes(), b"__DATA");
            assert_eq!(
                img.segments()[1].rights(),
                Ok(CapRights::READ.union(CapRights::WRITE))
            );
            assert_eq!(img.verify_symtab_imports(&img_bytes), Ok(4));
        }
    }

    #[test]
    fn rejects_wx_in_initprot_or_maxprot_and_invalid_protections() {
        let wx_init = build_macho_image(
            CPU_TYPE_ARM64,
            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
            0x1_0000_1000,
            &[],
        );
        assert_eq!(MachoImage::parse(&wx_init), Err(MachoError::WxViolation));

        // Even if initprot is only RW, maxprot with W+X MUST be rejected (strict W^X).
        let wx_max_only = build_macho_image(
            CPU_TYPE_X86_64,
            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
            VM_PROT_READ | VM_PROT_WRITE,
            0x1_0000_1000,
            &[],
        );
        assert_eq!(
            MachoImage::parse(&wx_max_only),
            Err(MachoError::WxViolation)
        );

        // initprot exceeding maxprot rejected.
        let bad_prot = build_macho_image(
            CPU_TYPE_ARM64,
            VM_PROT_READ,
            VM_PROT_READ | VM_PROT_WRITE,
            0x1_0000_1000,
            &[],
        );
        assert_eq!(
            MachoImage::parse(&bad_prot),
            Err(MachoError::InvalidProtection)
        );
    }

    #[test]
    fn rejects_truncated_overlapping_and_out_of_bounds_segments() {
        assert_eq!(MachoImage::parse(&[0u8; 16]), Err(MachoError::Truncated));

        let mut bad_magic = build_macho_image(
            CPU_TYPE_ARM64,
            VM_PROT_READ | VM_PROT_WRITE,
            VM_PROT_READ | VM_PROT_WRITE,
            0x1_0000_1000,
            &[],
        );
        bad_magic[0] = 0;
        assert_eq!(MachoImage::parse(&bad_magic), Err(MachoError::InvalidMagic));

        // Overlapping VM range with __TEXT (0x1_0000_0000..0x1_0000_1000)
        let overlap = build_macho_image(
            CPU_TYPE_ARM64,
            VM_PROT_READ | VM_PROT_WRITE,
            VM_PROT_READ | VM_PROT_WRITE,
            0x1_0000_0800,
            &[],
        );
        assert_eq!(
            MachoImage::parse(&overlap),
            Err(MachoError::OverlappingSegments)
        );

        // Out-of-bounds fileoff + filesize
        let mut oob = build_macho_image(
            CPU_TYPE_X86_64,
            VM_PROT_READ | VM_PROT_WRITE,
            VM_PROT_READ | VM_PROT_WRITE,
            0x1_0000_1000,
            &[],
        );
        put_u64(&mut oob, MACHO_HEADER64_SIZE + LC_SEGMENT_64_SIZE + 40, 0x1E00);
        put_u64(&mut oob, MACHO_HEADER64_SIZE + LC_SEGMENT_64_SIZE + 48, 0x0800);
        assert_eq!(
            MachoImage::parse(&oob),
            Err(MachoError::InvalidSegmentRange)
        );

        // Truncated inside load command table
        let valid = build_macho_image(
            CPU_TYPE_ARM64,
            VM_PROT_READ | VM_PROT_WRITE,
            VM_PROT_READ | VM_PROT_WRITE,
            0x1_0000_1000,
            &[],
        );
        assert_eq!(MachoImage::parse(&valid[..64]), Err(MachoError::Truncated));
    }

    #[test]
    fn verifies_driverkit_entitlement_and_symbol_allowlist_and_fails_closed() {
        let ok_ents: &[&[u8]] = &[
            b"com.apple.developer.driverkit",
            b"com.apple.developer.driverkit.transport.pci",
            b"com.apple.developer.driverkit.userclient-access",
        ];
        let ok_syms: &[&[u8]] = &[
            b"IOService::Start",
            b"IOUserClient::ExternalMethod",
            b"IOBufferMemoryDescriptor::Create",
            b"IOMemoryDescriptor::CreateMapping",
        ];
        assert_eq!(
            verify_entitlements_and_symbols(ok_ents, ok_syms),
            Ok(SymbolReport {
                entitlement_count: 3,
                symbol_count: 4,
            })
        );

        // Fail closed on kernel/ambient symbols
        for forbidden in [b"IOMalloc".as_slice(), b"kauth_cred_get", b"task_for_pid"] {
            assert_eq!(
                verify_symbols(&[b"IOService::Start", forbidden]),
                Err(MachoError::UnapprovedSymbol)
            );
            let bad_img = build_macho_image(
                CPU_TYPE_ARM64,
                VM_PROT_READ | VM_PROT_WRITE,
                VM_PROT_READ | VM_PROT_WRITE,
                0x1_0000_1000,
                &[b"IOService::Start", forbidden],
            );
            let parsed = MachoImage::parse(&bad_img).expect("parse header");
            assert_eq!(
                parsed.verify_symtab_imports(&bad_img),
                Err(MachoError::UnapprovedSymbol)
            );
        }

        // Fail closed on missing base entitlement or unapproved entitlement
        assert_eq!(
            verify_entitlements(&[b"com.apple.developer.driverkit.transport.pci"]),
            Err(MachoError::MissingBaseEntitlement)
        );
        assert_eq!(
            verify_entitlements(&[
                b"com.apple.developer.driverkit",
                b"com.apple.private.security.no-sandbox",
            ]),
            Err(MachoError::UnapprovedEntitlement)
        );
    }
}
