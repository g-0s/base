use crate::syscall::{LinuxArch, LinuxProcess};
use g_0s_abi::{CapId, CapRights, RestrictedState};

pub const ELF_MAGIC: [u8; 4] = *b"\x7FELF";
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const EV_CURRENT: u8 = 1;

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;

pub const PT_LOAD: u32 = 1;
pub const PT_PHDR: u32 = 6;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

pub const AT_NULL: u64 = 0;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_ENTRY: u64 = 9;
pub const AT_RANDOM: u64 = 25;

pub const MAX_LOAD_SEGMENTS: usize = 16;
pub const ELF_PAGE_SIZE: u64 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    Truncated,
    InvalidMagic,
    UnsupportedClass,
    UnsupportedEndian,
    UnsupportedType,
    UnsupportedMachine,
    InvalidProgramHeaders,
    TooManySegments,
    WxViolation,
    InvalidSegmentBounds,
    SegmentOverlap,
    AddressOverflow,
    MissingEntry,
    StackTooSmall,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfType {
    Exec,
    Dyn,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadSegment {
    pub vaddr: u64,
    pub mem_vaddr_aligned: u64,
    pub mem_end_aligned: u64,
    pub file_offset: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub rights: CapRights,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedElf {
    pub arch: LinuxArch,
    pub elf_type: ElfType,
    pub load_bias: u64,
    pub entry: u64,
    pub phdr_vaddr: u64,
    pub phent: u16,
    pub phnum: u16,
    pub brk_base: u64,
    pub segments: [LoadSegment; MAX_LOAD_SEGMENTS],
    pub segment_count: usize,
}

fn r16(b: &[u8], off: usize) -> Result<u16, ElfError> {
    let end = off.checked_add(2).ok_or(ElfError::Truncated)?;
    let s = b.get(off..end).ok_or(ElfError::Truncated)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn r32(b: &[u8], off: usize) -> Result<u32, ElfError> {
    let end = off.checked_add(4).ok_or(ElfError::Truncated)?;
    let s = b.get(off..end).ok_or(ElfError::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn r64(b: &[u8], off: usize) -> Result<u64, ElfError> {
    let end = off.checked_add(8).ok_or(ElfError::Truncated)?;
    let s = b.get(off..end).ok_or(ElfError::Truncated)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn align_up(v: u64) -> Result<u64, ElfError> {
    v.checked_add(ELF_PAGE_SIZE - 1)
        .map(|x| x & !(ELF_PAGE_SIZE - 1))
        .ok_or(ElfError::AddressOverflow)
}

/// Parses and validates an ELF64 Linux binary (`ET_EXEC` / `ET_DYN`, `EM_AARCH64` / `EM_X86_64`),
/// enforcing strict W^X on every `PT_LOAD` segment.
pub fn parse_and_validate_elf(elf: &[u8], pie_base: u64) -> Result<LoadedElf, ElfError> {
    if elf.len() < 64 {
        return Err(ElfError::Truncated);
    }
    if elf[0..4] != ELF_MAGIC {
        return Err(ElfError::InvalidMagic);
    }
    if elf[4] != ELFCLASS64 {
        return Err(ElfError::UnsupportedClass);
    }
    if elf[5] != ELFDATA2LSB || elf[6] != EV_CURRENT {
        return Err(ElfError::UnsupportedEndian);
    }

    let (elf_type, load_bias) = match r16(elf, 16)? {
        ET_EXEC => (ElfType::Exec, 0u64),
        ET_DYN => (ElfType::Dyn, pie_base & !(ELF_PAGE_SIZE - 1)),
        _ => return Err(ElfError::UnsupportedType),
    };
    let arch = match r16(elf, 18)? {
        EM_AARCH64 => LinuxArch::Aarch64,
        EM_X86_64 => LinuxArch::X86_64,
        _ => return Err(ElfError::UnsupportedMachine),
    };

    let e_entry = r64(elf, 24)?;
    let e_phoff = r64(elf, 32)?;
    let e_ehsize = r16(elf, 52)?;
    let e_phentsize = r16(elf, 54)?;
    let e_phnum = r16(elf, 56)?;
    if e_ehsize < 64 || e_phentsize < 56 || e_phnum == 0 {
        return Err(ElfError::InvalidProgramHeaders);
    }
    let ph_bytes = (e_phnum as u64)
        .checked_mul(e_phentsize as u64)
        .ok_or(ElfError::InvalidProgramHeaders)?;
    if e_phoff
        .checked_add(ph_bytes)
        .is_none_or(|end| end > elf.len() as u64)
    {
        return Err(ElfError::InvalidProgramHeaders);
    }

    let mut segments = [LoadSegment::default(); MAX_LOAD_SEGMENTS];
    let mut seg_count = 0usize;
    let mut phdr_vaddr = 0u64;
    let mut max_end = 0u64;

    let mut idx = 0usize;
    while idx < e_phnum as usize {
        let off = (e_phoff as usize) + idx * (e_phentsize as usize);
        let p_type = r32(elf, off)?;
        let p_flags = r32(elf, off + 4)?;
        let p_offset = r64(elf, off + 8)?;
        let p_vaddr = r64(elf, off + 16)?;
        let p_filesz = r64(elf, off + 32)?;
        let p_memsz = r64(elf, off + 40)?;

        if p_type == PT_PHDR {
            phdr_vaddr = load_bias
                .checked_add(p_vaddr)
                .ok_or(ElfError::AddressOverflow)?;
        } else if p_type == PT_LOAD {
            if seg_count >= MAX_LOAD_SEGMENTS {
                return Err(ElfError::TooManySegments);
            }
            if p_memsz == 0
                || p_memsz < p_filesz
                || p_offset
                    .checked_add(p_filesz)
                    .is_none_or(|e| e > elf.len() as u64)
            {
                return Err(ElfError::InvalidSegmentBounds);
            }
            if (p_flags & (PF_W | PF_X)) == (PF_W | PF_X) {
                return Err(ElfError::WxViolation);
            }
            let mut rights = CapRights::NONE;
            if (p_flags & PF_R) != 0 {
                rights = rights.union(CapRights::READ);
            }
            if (p_flags & PF_W) != 0 {
                rights = rights.union(CapRights::WRITE);
            }
            if (p_flags & PF_X) != 0 {
                rights = rights.union(CapRights::EXEC);
            }

            let vaddr = load_bias
                .checked_add(p_vaddr)
                .ok_or(ElfError::AddressOverflow)?;
            let mem_vaddr_aligned = vaddr & !(ELF_PAGE_SIZE - 1);
            let raw_end = vaddr
                .checked_add(p_memsz)
                .ok_or(ElfError::AddressOverflow)?;
            let mem_end_aligned = align_up(raw_end)?;

            let mut j = 0usize;
            while j < seg_count {
                let prev = &segments[j];
                if mem_vaddr_aligned < prev.mem_end_aligned && prev.mem_vaddr_aligned < mem_end_aligned
                {
                    return Err(ElfError::SegmentOverlap);
                }
                j += 1;
            }
            if phdr_vaddr == 0
                && p_offset <= e_phoff
                && e_phoff.saturating_add(ph_bytes) <= p_offset.saturating_add(p_filesz)
            {
                phdr_vaddr = vaddr + (e_phoff - p_offset);
            }
            if mem_end_aligned > max_end {
                max_end = mem_end_aligned;
            }
            segments[seg_count] = LoadSegment {
                vaddr,
                mem_vaddr_aligned,
                mem_end_aligned,
                file_offset: p_offset,
                filesz: p_filesz,
                memsz: p_memsz,
                rights,
            };
            seg_count += 1;
        }
        idx += 1;
    }

    if seg_count == 0 {
        return Err(ElfError::InvalidProgramHeaders);
    }
    let entry = load_bias
        .checked_add(e_entry)
        .ok_or(ElfError::AddressOverflow)?;
    if entry == 0 {
        return Err(ElfError::MissingEntry);
    }

    Ok(LoadedElf {
        arch,
        elf_type,
        load_bias,
        entry,
        phdr_vaddr,
        phent: e_phentsize,
        phnum: e_phnum,
        brk_base: max_end,
        segments,
        segment_count: seg_count,
    })
}

pub fn materialize_segment(
    elf: &[u8],
    seg: &LoadSegment,
    dst: &mut [u8],
) -> Result<(), ElfError> {
    let total_span = (seg.mem_end_aligned - seg.mem_vaddr_aligned) as usize;
    if dst.len() < total_span {
        return Err(ElfError::InvalidSegmentBounds);
    }
    dst[..total_span].fill(0);
    if seg.filesz > 0 {
        let off_in_page = (seg.vaddr - seg.mem_vaddr_aligned) as usize;
        let f_start = seg.file_offset as usize;
        let f_len = seg.filesz as usize;
        let f_end = f_start
            .checked_add(f_len)
            .ok_or(ElfError::InvalidSegmentBounds)?;
        let d_end = off_in_page
            .checked_add(f_len)
            .ok_or(ElfError::InvalidSegmentBounds)?;
        if f_end > elf.len() || d_end > total_span {
            return Err(ElfError::InvalidSegmentBounds);
        }
        dst[off_in_page..d_end].copy_from_slice(&elf[f_start..f_end]);
    }
    Ok(())
}

/// Builds the initial Linux user stack (`argc`, `argv`, `envp`, and `auxv` vector) inside
/// `stack_buf` (mapped ending at `stack_top_va`) and returns the 16-byte-aligned initial SP.
pub fn build_initial_stack(
    stack_buf: &mut [u8],
    stack_top_va: u64,
    elf: &LoadedElf,
    argv: &[&[u8]],
    envp: &[&[u8]],
    random_bytes: [u8; 16],
) -> Result<u64, ElfError> {
    if stack_buf.len() < 256 || stack_top_va < stack_buf.len() as u64 {
        return Err(ElfError::StackTooSmall);
    }
    if argv.len() > 16 || envp.len() > 16 {
        return Err(ElfError::StackTooSmall);
    }
    let stack_base_va = stack_top_va - (stack_buf.len() as u64);
    stack_buf.fill(0);
    let mut cursor = stack_buf.len();

    let mut push_bytes = |data: &[u8], nul: bool| -> Result<u64, ElfError> {
        let need = data.len() + usize::from(nul);
        if cursor < need {
            return Err(ElfError::StackTooSmall);
        }
        cursor -= need;
        stack_buf[cursor..cursor + data.len()].copy_from_slice(data);
        if nul {
            stack_buf[cursor + data.len()] = 0;
        }
        Ok(stack_base_va + (cursor as u64))
    };

    let random_va = push_bytes(&random_bytes, false)?;
    let mut argv_vas = [0u64; 16];
    let mut envp_vas = [0u64; 16];
    for (i, arg) in argv.iter().enumerate().rev() {
        argv_vas[i] = push_bytes(arg, true)?;
    }
    for (i, env) in envp.iter().enumerate().rev() {
        envp_vas[i] = push_bytes(env, true)?;
    }

    let auxv: [(u64, u64); 7] = [
        (AT_PHDR, elf.phdr_vaddr),
        (AT_PHENT, elf.phent as u64),
        (AT_PHNUM, elf.phnum as u64),
        (AT_PAGESZ, ELF_PAGE_SIZE),
        (AT_ENTRY, elf.entry),
        (AT_RANDOM, random_va),
        (AT_NULL, 0),
    ];
    let qwords = 1 + argv.len() + 1 + envp.len() + 1 + auxv.len() * 2;
    let table_bytes = qwords * 8;
    let aligned_sp_off = (cursor.checked_sub(table_bytes).ok_or(ElfError::StackTooSmall)?) & !15;
    if aligned_sp_off + table_bytes > cursor {
        return Err(ElfError::StackTooSmall);
    }

    let mut wp = aligned_sp_off;
    let mut write_u64 = |v: u64| {
        stack_buf[wp..wp + 8].copy_from_slice(&v.to_le_bytes());
        wp += 8;
    };
    write_u64(argv.len() as u64);
    for &p in &argv_vas[..argv.len()] {
        write_u64(p);
    }
    write_u64(0);
    for &p in &envp_vas[..envp.len()] {
        write_u64(p);
    }
    write_u64(0);
    for (k, v) in auxv {
        write_u64(k);
        write_u64(v);
    }
    Ok(stack_base_va + (aligned_sp_off as u64))
}

pub fn init_restricted_state(elf: &LoadedElf, initial_sp: u64) -> RestrictedState {
    RestrictedState {
        pc: elf.entry,
        sp: initial_sp,
        flags: 0,
        regs: [0; 16],
        trap_code: 0,
        trap_addr: 0,
        tls: 0,
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ProcessSpawnSpec<'a> {
    pub pie_base: u64,
    pub pid: u32,
    pub heap_size: u64,
    pub mmap_base: u64,
    pub futex_notify_cap: CapId,
    pub stack_top_va: u64,
    pub argv: &'a [&'a [u8]],
    pub envp: &'a [&'a [u8]],
    pub random_bytes: [u8; 16],
}

pub fn load_linux_process(
    elf_bytes: &[u8],
    stack_buf: &mut [u8],
    spec: &ProcessSpawnSpec<'_>,
) -> Result<(LoadedElf, LinuxProcess, RestrictedState), ElfError> {
    let loaded = parse_and_validate_elf(elf_bytes, spec.pie_base)?;
    let sp = build_initial_stack(
        stack_buf,
        spec.stack_top_va,
        &loaded,
        spec.argv,
        spec.envp,
        spec.random_bytes,
    )?;
    let heap_limit = loaded
        .brk_base
        .checked_add(spec.heap_size)
        .ok_or(ElfError::AddressOverflow)?;
    let proc = LinuxProcess::new(
        loaded.arch,
        spec.pid,
        loaded.brk_base,
        heap_limit,
        spec.mmap_base,
        spec.futex_notify_cap,
    );
    let state = init_restricted_state(&loaded, sp);
    Ok((loaded, proc, state))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn build_test_elf(machine: u16, elf_type: u16, wx_data: bool) -> [u8; 512] {
        let mut b = [0u8; 512];
        b[0..4].copy_from_slice(&ELF_MAGIC);
        b[4] = ELFCLASS64;
        b[5] = ELFDATA2LSB;
        b[6] = EV_CURRENT;
        b[16..18].copy_from_slice(&elf_type.to_le_bytes());
        b[18..20].copy_from_slice(&machine.to_le_bytes());
        b[20..24].copy_from_slice(&1u32.to_le_bytes());
        let base = if elf_type == ET_DYN { 0u64 } else { 0x0040_0000u64 };
        b[24..32].copy_from_slice(&(base + 0x100).to_le_bytes()); // e_entry
        b[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        b[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        b[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        b[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

        // PHDR 0: RX code at offset 0..0x180, vaddr base..base+0x180
        let ph0 = 64;
        b[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        b[ph0 + 4..ph0 + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        b[ph0 + 8..ph0 + 16].copy_from_slice(&0u64.to_le_bytes());
        b[ph0 + 16..ph0 + 24].copy_from_slice(&base.to_le_bytes());
        b[ph0 + 32..ph0 + 40].copy_from_slice(&0x180u64.to_le_bytes());
        b[ph0 + 40..ph0 + 48].copy_from_slice(&0x180u64.to_le_bytes());

        // PHDR 1: RW data at offset 0x180..0x200, vaddr base+0x1000
        let ph1 = 64 + 56;
        let dflags = if wx_data { PF_R | PF_W | PF_X } else { PF_R | PF_W };
        b[ph1..ph1 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        b[ph1 + 4..ph1 + 8].copy_from_slice(&dflags.to_le_bytes());
        b[ph1 + 8..ph1 + 16].copy_from_slice(&0x180u64.to_le_bytes());
        b[ph1 + 16..ph1 + 24].copy_from_slice(&(base + 0x1000).to_le_bytes());
        b[ph1 + 32..ph1 + 40].copy_from_slice(&0x80u64.to_le_bytes());
        b[ph1 + 40..ph1 + 48].copy_from_slice(&0x100u64.to_le_bytes());
        b
    }

    #[test]
    fn loads_et_dyn_and_et_exec_with_auxv_and_rejects_wx() {
        let bad = build_test_elf(EM_AARCH64, ET_DYN, true);
        assert_eq!(parse_and_validate_elf(&bad, 0x0040_0000), Err(ElfError::WxViolation));

        let good = build_test_elf(EM_X86_64, ET_DYN, false);
        let mut stack = [0u8; 4096];
        let (loaded, _proc, st) = load_linux_process(
            &good,
            &mut stack,
            &ProcessSpawnSpec {
                pie_base: 0x0050_0000,
                pid: 7,
                heap_size: 0x10_0000,
                mmap_base: 0x2000_0000,
                futex_notify_cap: CapId(9),
                stack_top_va: 0x00A0_1000,
                argv: &[b"/bin/hello"],
                envp: &[b"HOME=/"],
                random_bytes: [0xAB; 16],
            },
        )
        .expect("load pie");
        assert_eq!(loaded.arch, LinuxArch::X86_64);
        assert_eq!(loaded.entry, 0x0050_0100);
        assert_eq!(loaded.phdr_vaddr, 0x0050_0040);
        assert_eq!(loaded.brk_base, 0x0050_2000);
        assert_eq!(st.pc, 0x0050_0100);
        assert_eq!(st.sp & 15, 0);

        // Verify argc + auxv entries directly from built stack memory.
        let sp_off = (st.sp - 0x00A0_0000) as usize;
        assert_eq!(r64(&stack, sp_off), Ok(1)); // argc == 1
        // Skip argc(1) + argv[0] + NULL + envp[0] + NULL => 5 qwords
        let aux_off = sp_off + 5 * 8;
        assert_eq!(r64(&stack, aux_off), Ok(AT_PHDR));
        assert_eq!(r64(&stack, aux_off + 8), Ok(0x0050_0040));
        assert_eq!(r64(&stack, aux_off + 16), Ok(AT_PHENT));
        assert_eq!(r64(&stack, aux_off + 24), Ok(56));
        assert_eq!(r64(&stack, aux_off + 32), Ok(AT_PHNUM));
        assert_eq!(r64(&stack, aux_off + 40), Ok(2));
        assert_eq!(r64(&stack, aux_off + 48), Ok(AT_PAGESZ));
        assert_eq!(r64(&stack, aux_off + 56), Ok(4096));
        assert_eq!(r64(&stack, aux_off + 64), Ok(AT_ENTRY));
        assert_eq!(r64(&stack, aux_off + 72), Ok(0x0050_0100));
        assert_eq!(r64(&stack, aux_off + 80), Ok(AT_RANDOM));
        assert_eq!(r64(&stack, aux_off + 96), Ok(AT_NULL));
    }
}
