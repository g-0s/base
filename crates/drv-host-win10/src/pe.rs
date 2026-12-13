use g_0s_abi::CapRights;

pub const DOS_MAGIC: u16 = 0x5A4D;
pub const PE_SIGNATURE: u32 = 0x0000_4550;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;
pub const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020B;

pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

pub const IMAGE_DIR_EXPORT: usize = 0;
pub const IMAGE_DIR_IMPORT: usize = 1;
pub const IMAGE_DIR_BASERELOC: usize = 5;

pub const IMAGE_REL_BASED_ABSOLUTE: u16 = 0;
pub const IMAGE_REL_BASED_DIR64: u16 = 10;

pub const MAX_PE_SECTIONS: usize = 32;
pub const MAX_DATA_DIRS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeMachine {
    Amd64,
    Arm64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeSection {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
}

impl PeSection {
    pub fn rights(&self) -> Result<CapRights, PeError> {
        let wx = IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE;
        if (self.characteristics & wx) == wx {
            return Err(PeError::WxViolation);
        }
        let mut r = CapRights::NONE;
        if (self.characteristics & IMAGE_SCN_MEM_READ) != 0 {
            r = r.union(CapRights::READ);
        }
        if (self.characteristics & IMAGE_SCN_MEM_WRITE) != 0 {
            r = r.union(CapRights::WRITE);
        }
        if (self.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 {
            r = r.union(CapRights::EXEC);
        }
        Ok(r)
    }

    pub fn span(&self) -> u32 {
        self.virtual_size.max(self.size_of_raw_data)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeError {
    Truncated,
    InvalidDosMagic,
    InvalidLfanew,
    InvalidPeSignature,
    UnsupportedMachine,
    InvalidOptionalHeader,
    SectionCountExceeded,
    WxViolation,
    InvalidSectionRange,
    InvalidRva,
    InvalidRelocation,
    ImageBufferTooSmall,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeImage {
    pub machine: PeMachine,
    pub image_base: u64,
    pub entry_rva: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub data_dirs: [DataDirectory; MAX_DATA_DIRS],
    pub num_data_dirs: usize,
    pub sections: [PeSection; MAX_PE_SECTIONS],
    pub num_sections: usize,
}

pub(crate) fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, PeError> {
    let end = off.checked_add(2).ok_or(PeError::Truncated)?;
    let s = bytes.get(off..end).ok_or(PeError::Truncated)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

pub(crate) fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, PeError> {
    let end = off.checked_add(4).ok_or(PeError::Truncated)?;
    let s = bytes.get(off..end).ok_or(PeError::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub(crate) fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, PeError> {
    let end = off.checked_add(8).ok_or(PeError::Truncated)?;
    let s = bytes.get(off..end).ok_or(PeError::Truncated)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

impl PeImage {
    pub fn parse(bytes: &[u8]) -> Result<Self, PeError> {
        if bytes.len() < 64 {
            return Err(PeError::Truncated);
        }
        if read_u16_le(bytes, 0)? != DOS_MAGIC {
            return Err(PeError::InvalidDosMagic);
        }
        let lfanew = read_u32_le(bytes, 0x3C)? as usize;
        if lfanew < 64 || lfanew.checked_add(24).is_none_or(|e| e > bytes.len()) {
            return Err(PeError::InvalidLfanew);
        }
        if read_u32_le(bytes, lfanew)? != PE_SIGNATURE {
            return Err(PeError::InvalidPeSignature);
        }

        let coff_off = lfanew + 4;
        let machine = match read_u16_le(bytes, coff_off)? {
            IMAGE_FILE_MACHINE_AMD64 => PeMachine::Amd64,
            IMAGE_FILE_MACHINE_ARM64 => PeMachine::Arm64,
            _ => return Err(PeError::UnsupportedMachine),
        };
        let num_sections = read_u16_le(bytes, coff_off + 2)? as usize;
        if num_sections == 0 || num_sections > MAX_PE_SECTIONS {
            return Err(PeError::SectionCountExceeded);
        }
        let opt_size = read_u16_le(bytes, coff_off + 16)? as usize;
        if opt_size < 112 {
            return Err(PeError::InvalidOptionalHeader);
        }
        let opt_off = coff_off + 20;
        let sec_off = opt_off
            .checked_add(opt_size)
            .ok_or(PeError::InvalidOptionalHeader)?;
        if sec_off > bytes.len() {
            return Err(PeError::Truncated);
        }
        if read_u16_le(bytes, opt_off)? != IMAGE_NT_OPTIONAL_HDR64_MAGIC {
            return Err(PeError::InvalidOptionalHeader);
        }

        let entry_rva = read_u32_le(bytes, opt_off + 16)?;
        let image_base = read_u64_le(bytes, opt_off + 24)?;
        let section_alignment = read_u32_le(bytes, opt_off + 32)?;
        let file_alignment = read_u32_le(bytes, opt_off + 36)?;
        let size_of_image = read_u32_le(bytes, opt_off + 56)?;
        let size_of_headers = read_u32_le(bytes, opt_off + 60)?;
        let num_rva_and_sizes = read_u32_le(bytes, opt_off + 108)? as usize;
        if section_alignment == 0 || file_alignment == 0 || size_of_image < size_of_headers {
            return Err(PeError::InvalidOptionalHeader);
        }
        let num_data_dirs = num_rva_and_sizes.min(MAX_DATA_DIRS);
        let dir_bytes = num_data_dirs * 8;
        if 112 + dir_bytes > opt_size {
            return Err(PeError::InvalidOptionalHeader);
        }
        let mut data_dirs = [DataDirectory::default(); MAX_DATA_DIRS];
        let mut d = 0usize;
        while d < num_data_dirs {
            let base = opt_off + 112 + d * 8;
            data_dirs[d] = DataDirectory {
                virtual_address: read_u32_le(bytes, base)?,
                size: read_u32_le(bytes, base + 4)?,
            };
            d += 1;
        }

        let sec_table_bytes = num_sections
            .checked_mul(40)
            .ok_or(PeError::SectionCountExceeded)?;
        if sec_off
            .checked_add(sec_table_bytes)
            .is_none_or(|e| e > bytes.len())
        {
            return Err(PeError::Truncated);
        }

        let mut sections = [PeSection::default(); MAX_PE_SECTIONS];
        let mut i = 0usize;
        while i < num_sections {
            let off = sec_off + i * 40;
            let mut name = [0u8; 8];
            name.copy_from_slice(&bytes[off..off + 8]);
            let sec = PeSection {
                name,
                virtual_size: read_u32_le(bytes, off + 8)?,
                virtual_address: read_u32_le(bytes, off + 12)?,
                size_of_raw_data: read_u32_le(bytes, off + 16)?,
                pointer_to_raw_data: read_u32_le(bytes, off + 20)?,
                characteristics: read_u32_le(bytes, off + 36)?,
            };
            let _ = sec.rights()?;
            if sec.size_of_raw_data > 0 {
                let raw_end = (sec.pointer_to_raw_data as u64)
                    .checked_add(sec.size_of_raw_data as u64)
                    .ok_or(PeError::InvalidSectionRange)?;
                if raw_end > bytes.len() as u64 {
                    return Err(PeError::InvalidSectionRange);
                }
            }
            let va_end = sec
                .virtual_address
                .checked_add(sec.span())
                .ok_or(PeError::InvalidSectionRange)?;
            if sec.virtual_address < size_of_headers || va_end > size_of_image {
                return Err(PeError::InvalidSectionRange);
            }
            sections[i] = sec;
            i += 1;
        }

        Ok(Self {
            machine,
            image_base,
            entry_rva,
            size_of_image,
            size_of_headers,
            section_alignment,
            file_alignment,
            data_dirs,
            num_data_dirs,
            sections,
            num_sections,
        })
    }

    pub fn data_dir(&self, idx: usize) -> Option<DataDirectory> {
        if idx < self.num_data_dirs {
            let d = self.data_dirs[idx];
            if d.virtual_address != 0 && d.size != 0 {
                return Some(d);
            }
        }
        None
    }

    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        if rva < self.size_of_headers {
            return Some(rva as usize);
        }
        let mut i = 0usize;
        while i < self.num_sections {
            let sec = &self.sections[i];
            if rva >= sec.virtual_address {
                let delta = rva - sec.virtual_address;
                if delta < sec.span() && delta < sec.size_of_raw_data {
                    return sec
                        .pointer_to_raw_data
                        .checked_add(delta)
                        .map(|o| o as usize);
                }
            }
            i += 1;
        }
        None
    }

    pub fn read_cstr_at_rva<'a>(
        &self,
        bytes: &'a [u8],
        rva: u32,
        max_len: usize,
    ) -> Option<&'a [u8]> {
        let start = self.rva_to_offset(rva)?;
        if start >= bytes.len() {
            return None;
        }
        let avail = (bytes.len() - start).min(max_len);
        let slice = &bytes[start..start + avail];
        let end = slice.iter().position(|&b| b == 0)?;
        Some(&slice[..end])
    }

    pub fn load_into(&self, raw_pe: &[u8], image_buf: &mut [u8]) -> Result<(), PeError> {
        let img_len = self.size_of_image as usize;
        if image_buf.len() < img_len || (self.size_of_headers as usize) > raw_pe.len() {
            return Err(PeError::ImageBufferTooSmall);
        }
        image_buf[..img_len].fill(0);
        let hdr_len = self.size_of_headers as usize;
        image_buf[..hdr_len].copy_from_slice(&raw_pe[..hdr_len]);
        let mut i = 0usize;
        while i < self.num_sections {
            let sec = &self.sections[i];
            if sec.size_of_raw_data > 0 {
                let raw_start = sec.pointer_to_raw_data as usize;
                let copy_len = sec.size_of_raw_data.min(sec.span()) as usize;
                let dst_start = sec.virtual_address as usize;
                let dst_end = dst_start
                    .checked_add(copy_len)
                    .ok_or(PeError::InvalidSectionRange)?;
                let raw_end = raw_start
                    .checked_add(copy_len)
                    .ok_or(PeError::InvalidSectionRange)?;
                if dst_end > img_len || raw_end > raw_pe.len() {
                    return Err(PeError::InvalidSectionRange);
                }
                image_buf[dst_start..dst_end].copy_from_slice(&raw_pe[raw_start..raw_end]);
            }
            i += 1;
        }
        Ok(())
    }

    pub fn export_rva_by_name(&self, raw_pe: &[u8], symbol: &[u8]) -> Result<Option<u32>, PeError> {
        let Some(dir) = self.data_dir(IMAGE_DIR_EXPORT) else {
            return Ok(None);
        };
        let exp_off = self.rva_to_offset(dir.virtual_address).ok_or(PeError::InvalidRva)?;
        if exp_off + 40 > raw_pe.len() {
            return Err(PeError::Truncated);
        }
        let num_funcs = read_u32_le(raw_pe, exp_off + 20)? as usize;
        let num_names = read_u32_le(raw_pe, exp_off + 24)? as usize;
        let funcs_rva = read_u32_le(raw_pe, exp_off + 28)?;
        let names_rva = read_u32_le(raw_pe, exp_off + 32)?;
        let ords_rva = read_u32_le(raw_pe, exp_off + 36)?;
        if num_names == 0 || num_funcs == 0 {
            return Ok(None);
        }
        let funcs_off = self.rva_to_offset(funcs_rva).ok_or(PeError::InvalidRva)?;
        let names_off = self.rva_to_offset(names_rva).ok_or(PeError::InvalidRva)?;
        let ords_off = self.rva_to_offset(ords_rva).ok_or(PeError::InvalidRva)?;
        if funcs_off.saturating_add(num_funcs.saturating_mul(4)) > raw_pe.len()
            || names_off.saturating_add(num_names.saturating_mul(4)) > raw_pe.len()
            || ords_off.saturating_add(num_names.saturating_mul(2)) > raw_pe.len()
        {
            return Err(PeError::Truncated);
        }
        let mut i = 0usize;
        while i < num_names.min(512) {
            let name_rva = read_u32_le(raw_pe, names_off + i * 4)?;
            let name = self
                .read_cstr_at_rva(raw_pe, name_rva, 128)
                .ok_or(PeError::InvalidRva)?;
            if name == symbol {
                let ord = read_u16_le(raw_pe, ords_off + i * 2)? as usize;
                if ord >= num_funcs {
                    return Err(PeError::InvalidRva);
                }
                return Ok(Some(read_u32_le(raw_pe, funcs_off + ord * 4)?));
            }
            i += 1;
        }
        Ok(None)
    }

    pub fn apply_base_relocations(
        &self,
        raw_pe: &[u8],
        image_buf: &mut [u8],
        new_base: u64,
    ) -> Result<usize, PeError> {
        let Some(dir) = self.data_dir(IMAGE_DIR_BASERELOC) else {
            return Ok(0);
        };
        if image_buf.len() < self.size_of_image as usize {
            return Err(PeError::ImageBufferTooSmall);
        }
        let reloc_start = self
            .rva_to_offset(dir.virtual_address)
            .ok_or(PeError::InvalidRva)?;
        let reloc_end = reloc_start
            .checked_add(dir.size as usize)
            .ok_or(PeError::InvalidRelocation)?;
        if reloc_end > raw_pe.len() {
            return Err(PeError::Truncated);
        }
        let delta = new_base.wrapping_sub(self.image_base);
        let mut cursor = reloc_start;
        let mut applied = 0usize;
        while cursor < reloc_end {
            if cursor + 8 > reloc_end {
                return Err(PeError::InvalidRelocation);
            }
            let page_rva = read_u32_le(raw_pe, cursor)?;
            let block_size = read_u32_le(raw_pe, cursor + 4)? as usize;
            if block_size < 8 || (block_size & 1) != 0 || cursor + block_size > reloc_end {
                return Err(PeError::InvalidRelocation);
            }
            let mut off = cursor + 8;
            while off < cursor + block_size {
                let entry = read_u16_le(raw_pe, off)?;
                let kind = entry >> 12;
                let page_off = (entry & 0x0FFF) as u32;
                match kind {
                    IMAGE_REL_BASED_ABSOLUTE => {}
                    IMAGE_REL_BASED_DIR64 => {
                        let target_rva = page_rva
                            .checked_add(page_off)
                            .ok_or(PeError::InvalidRelocation)? as usize;
                        let target_end = target_rva
                            .checked_add(8)
                            .ok_or(PeError::InvalidRelocation)?;
                        if target_end > self.size_of_image as usize {
                            return Err(PeError::InvalidRelocation);
                        }
                        let orig = read_u64_le(image_buf, target_rva)?;
                        image_buf[target_rva..target_end]
                            .copy_from_slice(&orig.wrapping_add(delta).to_le_bytes());
                        applied += 1;
                    }
                    _ => return Err(PeError::InvalidRelocation),
                }
                off += 2;
            }
            cursor += block_size;
        }
        Ok(applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(b: &mut [u8], off: usize, v: u16) {
        b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn build_minimal_pe(machine: u16, data_chars: u32) -> [u8; 0x1000] {
        let mut buf = [0u8; 0x1000];
        put_u16(&mut buf, 0, DOS_MAGIC);
        put_u32(&mut buf, 0x3C, 0x80);
        put_u32(&mut buf, 0x80, PE_SIGNATURE);
        // COFF (at 0x84)
        put_u16(&mut buf, 0x84, machine);
        put_u16(&mut buf, 0x86, 3); // 3 sections: .text, .data, .reloc
        put_u16(&mut buf, 0x94, 240); // SizeOfOptionalHeader
        // Optional Header (at 0x98)
        let opt = 0x98;
        put_u16(&mut buf, opt, IMAGE_NT_OPTIONAL_HDR64_MAGIC);
        put_u32(&mut buf, opt + 16, 0x1000); // entry_rva
        put_u64(&mut buf, opt + 24, 0x0001_4000_0000); // ImageBase
        put_u32(&mut buf, opt + 32, 0x1000); // SectionAlignment
        put_u32(&mut buf, opt + 36, 0x200); // FileAlignment
        put_u32(&mut buf, opt + 56, 0x4000); // SizeOfImage
        put_u32(&mut buf, opt + 60, 0x400); // SizeOfHeaders
        put_u32(&mut buf, opt + 108, 16); // NumberOfRvaAndSizes
        // BaseReloc DataDir[5]
        put_u32(&mut buf, opt + 112 + IMAGE_DIR_BASERELOC * 8, 0x3000);
        put_u32(&mut buf, opt + 112 + IMAGE_DIR_BASERELOC * 8 + 4, 12);

        let sec = opt + 240;
        // .text
        buf[sec..sec + 5].copy_from_slice(b".text");
        put_u32(&mut buf, sec + 8, 0x200);
        put_u32(&mut buf, sec + 12, 0x1000);
        put_u32(&mut buf, sec + 16, 0x200);
        put_u32(&mut buf, sec + 20, 0x400);
        put_u32(&mut buf, sec + 36, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE);
        // .data
        let s1 = sec + 40;
        buf[s1..s1 + 5].copy_from_slice(b".data");
        put_u32(&mut buf, s1 + 8, 0x200);
        put_u32(&mut buf, s1 + 12, 0x2000);
        put_u32(&mut buf, s1 + 16, 0x200);
        put_u32(&mut buf, s1 + 20, 0x600);
        put_u32(&mut buf, s1 + 36, data_chars);
        // .reloc
        let s2 = sec + 80;
        buf[s2..s2 + 6].copy_from_slice(b".reloc");
        put_u32(&mut buf, s2 + 8, 12);
        put_u32(&mut buf, s2 + 12, 0x3000);
        put_u32(&mut buf, s2 + 16, 0x200);
        put_u32(&mut buf, s2 + 20, 0x800);
        put_u32(&mut buf, s2 + 36, IMAGE_SCN_MEM_READ);

        // Pointer inside .data at RVA 0x2010 (raw 0x610)
        put_u64(&mut buf, 0x610, 0x0001_4000_1000);
        // Reloc block at raw 0x800: page 0x2000, size 12, DIR64 at +0x10, ABS padding
        put_u32(&mut buf, 0x800, 0x2000);
        put_u32(&mut buf, 0x804, 12);
        put_u16(&mut buf, 0x808, (IMAGE_REL_BASED_DIR64 << 12) | 0x010);
        put_u16(&mut buf, 0x80A, IMAGE_REL_BASED_ABSOLUTE << 12);
        buf
    }

    #[test]
    fn parses_amd64_and_arm64_pe32_plus_and_applies_dir64_relocs() {
        for (mach, expected) in [
            (IMAGE_FILE_MACHINE_AMD64, PeMachine::Amd64),
            (IMAGE_FILE_MACHINE_ARM64, PeMachine::Arm64),
        ] {
            let raw = build_minimal_pe(mach, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE);
            let pe = PeImage::parse(&raw).expect("valid PE32+");
            assert_eq!(pe.machine, expected);
            assert_eq!(pe.rva_to_offset(0x2010), Some(0x610));
            assert_eq!(pe.rva_to_offset(0x9000), None);
            assert_eq!(
                pe.sections[0].rights(),
                Ok(CapRights::READ.union(CapRights::EXEC))
            );
            assert_eq!(
                pe.sections[1].rights(),
                Ok(CapRights::READ.union(CapRights::WRITE))
            );

            let mut mapped = [0u8; 0x4000];
            pe.load_into(&raw, &mut mapped).expect("load image");
            let count = pe
                .apply_base_relocations(&raw, &mut mapped, 0x0002_0000_0000)
                .expect("relocate");
            assert_eq!(count, 1);
            assert_eq!(read_u64_le(&mapped, 0x2010).unwrap(), 0x0002_0000_1000);
        }
    }

    #[test]
    fn rejects_wx_section_and_malformed_headers() {
        let wx_pe = build_minimal_pe(
            IMAGE_FILE_MACHINE_AMD64,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE,
        );
        assert_eq!(PeImage::parse(&wx_pe), Err(PeError::WxViolation));
        assert_eq!(PeImage::parse(&[0u8; 32]), Err(PeError::Truncated));

        let mut bad_magic = build_minimal_pe(IMAGE_FILE_MACHINE_AMD64, IMAGE_SCN_MEM_READ);
        bad_magic[0] = 0;
        assert_eq!(PeImage::parse(&bad_magic), Err(PeError::InvalidDosMagic));
    }

    #[test]
    fn parses_export_directory_and_resolves_symbol_rva() {
        let mut raw = build_minimal_pe(IMAGE_FILE_MACHINE_AMD64, IMAGE_SCN_MEM_READ);
        // Point DataDir[EXPORT] to .data RVA 0x2000 (raw 0x600), size 0x80
        let opt = 0x98;
        put_u32(&mut raw, opt + 112 + IMAGE_DIR_EXPORT * 8, 0x2000);
        put_u32(&mut raw, opt + 112 + IMAGE_DIR_EXPORT * 8 + 4, 0x80);
        // IMAGE_EXPORT_DIRECTORY at raw 0x600 (RVA 0x2000):
        put_u32(&mut raw, 0x600 + 20, 1); // NumberOfFunctions
        put_u32(&mut raw, 0x600 + 24, 1); // NumberOfNames
        put_u32(&mut raw, 0x600 + 28, 0x2030); // AddressOfFunctions
        put_u32(&mut raw, 0x600 + 32, 0x2034); // AddressOfNames
        put_u32(&mut raw, 0x600 + 36, 0x2038); // AddressOfNameOrdinals
        put_u32(&mut raw, 0x630, 0x1040); // func[0] = 0x1040
        put_u32(&mut raw, 0x634, 0x2040); // name[0] RVA
        put_u16(&mut raw, 0x638, 0); // ord[0] = 0
        raw[0x640..0x64C].copy_from_slice(b"DriverEntry\0");

        let pe = PeImage::parse(&raw).expect("parse export PE");
        assert_eq!(pe.export_rva_by_name(&raw, b"DriverEntry"), Ok(Some(0x1040)));
        assert_eq!(pe.export_rva_by_name(&raw, b"MissingSym"), Ok(None));
    }
}
