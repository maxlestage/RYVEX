//! Windows executables (PE32+ images), linked by RYVEX itself, without any
//! other tool.
//!
//! The image has up to seven sections: `.text` (the functions, then one jump
//! per imported function), `.rdata` (read-only data, and how to unwind each
//! function that says it), `.data` (writable data; the objects made of zeros
//! only come last, in memory only; an image keeps no section a data object
//! names: the object is placed as any other), `.idata` (what the
//! loader reads to bind the image to its libraries, and the addresses it
//! writes), `.pdata` (the table of the functions that can be unwound, in the
//! order of their addresses: the system searches it when an exception
//! crosses them or a debugger walks the stack), `.tls` (the first values of
//! the thread-local variables) and `.reloc` (where the image
//! holds absolute addresses, for the loader to move it: the image may be
//! loaded anywhere).
//!
//! The read-only pieces of a section whose name has a `$` come last in
//! `.rdata`, sorted by the names of their sections as the linkers of
//! Windows sort them: the addresses of the constructors and destructors of
//! C (`.CRT$XCU`, `.CRT$XTX`, see [`coff::structor_section`]) between the
//! marks the entry of [`crate::msvcrt`] puts around them. The pieces of
//! `.CRT$...` a program declares writable are among them, as those linkers
//! have one `.CRT`; the other writable pieces with a `$` are sorted so too,
//! together in `.data`.
//!
//! A symbol no object defines must be a function of one of the libraries
//! given to the linker: a call to `name` goes through a jump to the address
//! the loader writes for it, which `__imp_name` names (`jmp [rip + ...]` on
//! x86-64; `adrp x16`, `ldr x16`, `br x16` on AArch64, x16 being the
//! register the convention leaves to such pieces of code). Nothing else of a
//! library is linked: no variables, no C library start-up. The entry is
//! called by the system as a function without arguments; the code of
//! `ryvex-x64` and of `ryvex-a64` for it calls `main` and `ExitProcess`.
//!
//! An entry of `.pdata` has three words on x86-64: where the function
//! starts and ends, and where its unwinding information is. On AArch64 it
//! has two: where the function starts, and where its information is or the
//! packed information itself (see [`coff::PACKED_PREFIX`]).
//!
//! An image with thread-local variables ([`crate::tls`]) has what the C
//! library of other linkers brings: `_tls_used`, the directory that tells the
//! loader where their first values are, which it copies for each thread, and
//! `_tls_index`, where the loader writes the index of the image. The
//! directory names the functions the loader calls when the program and each
//! of its threads start and end, a table in the sections `.CRT$XLA` to
//! `.CRT$XLZ`: what runs the destructors of the `thread_local` variables of
//! Rust, and of C++. An image with such functions has the directory, with or
//! without variables. The marks that start and end the table are added,
//! but by an object that defines `_tls_used` itself.
//!
//! The image carries no debug information, no resources and no signature.

use crate::tls::{self, Reloc as TlsReloc};
use crate::{Arch, Emit, Error, Object, RelocKind, Result, coff, elf, windows};
use ryvex_ir::{Data, Linkage};
use std::collections::HashMap;

/// A library an executable may take functions from.
#[derive(Clone, Copy, Debug)]
pub struct Dll<'a> {
    /// The name of its file: `kernel32.dll`.
    pub name: &'a str,
    pub functions: &'a [&'a str],
}

/// The address the image asks for; the system usually picks another one.
pub const IMAGE_BASE: u64 = 0x1_4000_0000;
/// The alignment of sections in memory: a page.
const SECTION_ALIGN: u32 = 0x1000;
/// The alignment of sections in the file.
const FILE_ALIGN: u32 = 0x200;

const IMAGE_FILE_EXECUTABLE_IMAGE: u16 = 0x2;
const IMAGE_FILE_LARGE_ADDRESS_AWARE: u16 = 0x20;
const IMAGE_SUBSYSTEM_WINDOWS_CUI: u16 = 3;
/// The image may be moved, anywhere in 64 bits of addresses; its data is not
/// executable; it knows of terminal servers.
const DLL_CHARACTERISTICS: u16 = 0x20 | 0x40 | 0x100 | 0x8000;
/// The addresses kept for the stack of the first thread: 8 MiB, what a
/// program has on Linux (linkers for Windows keep 1 MiB unless told).
const STACK_RESERVE: u64 = 8 << 20;
/// The most bytes an image takes in memory: Windows loads none larger than
/// 2 GiB, and its linkers write none.
const LIMIT: u64 = 1 << 31;
/// A base relocation of a 64-bit address.
const IMAGE_REL_BASED_DIR64: u16 = 10;

/// The program MS-DOS would run: it prints that it is for Windows.
const DOS_STUB: &[u8] = b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21\
This program cannot be run in DOS mode.\r\r\n$\0\0\0\0\0\0\0";

/// A section of an image.
pub(crate) struct Section {
    pub name: String,
    pub flags: u32,
    pub rva: u32,
    pub data: Vec<u8>,
    /// Zeros after `data`, in memory only.
    pub zeros: u32,
}

/// What the headers of an image say besides its sections.
pub(crate) struct Headers {
    pub arch: Arch,
    pub entry_rva: u32,
    /// The size of the image in memory: past its last section, on a page.
    pub image_size: u32,
    /// The directories of the optional header: (address, size).
    pub directories: [(u32, u32); 16],
    /// The addresses kept for the stack of the first thread.
    pub stack_reserve: u64,
}

/// Links objects into an executable that starts at `entry` and may call the
/// functions of `kernel32.dll` and `bcrypt.dll` the requests to the system
/// become (see [`windows`]). The image names the libraries it uses only.
pub fn link_executable(objs: &[Object], entry: &str) -> Result<Vec<u8>> {
    let kernel32 = Dll { name: windows::KERNEL32, functions: &windows::KERNEL32_FUNCTIONS };
    let bcrypt = Dll { name: windows::BCRYPT, functions: &windows::BCRYPT_FUNCTIONS };
    link_executable_with(objs, entry, &[kernel32, bcrypt])
}

/// The symbols of the start and of the end of `.tls`, which the directory of
/// the thread-local variables names.
const TLS_START: &str = "__ryvex_tls_start";
const TLS_END: &str = "__ryvex_tls_end";
/// The directory, as the C library names it.
const TLS_USED: &str = "_tls_used";
/// The null pointers before and after the functions the loader calls.
const CALLS_START: &str = "__ryvex_xl_a";
const CALLS_END: &str = "__ryvex_xl_z";

/// Whether an object of data is a piece of the table of the functions the
/// loader calls (see the module).
fn is_thread_call(d: &Data) -> bool {
    d.section.as_deref().is_some_and(|s| s.starts_with(".CRT$XL"))
}

/// Whether an object of data goes in `.rdata`.
fn is_readonly(d: &Data) -> bool {
    !tls::is_variable(d) && (!d.writable || d.section.as_deref().is_some_and(|s| s.starts_with(".CRT$")))
}

/// The section of a piece that is sorted by its name.
fn sorted_section(d: &Data) -> Option<&str> {
    d.section.as_deref().filter(|s| s.contains('$'))
}

/// What the objects need besides themselves for their thread-local
/// variables, if they have some, or for the functions the loader calls for
/// each thread: the index of the image and the directory
/// (`IMAGE_TLS_DIRECTORY64`: the first values and their end, the address of
/// the index, that of the functions, no zeros besides, the alignment).
fn tls_object(objs: &[Object]) -> Option<Object> {
    let first = objs.first()?;
    let all = || objs.iter().flat_map(|o| &o.data);
    let variables = || all().filter(|d| tls::is_variable(d));
    let (some, calls) = (variables().next().is_some(), all().any(is_thread_call));
    if !(some || calls) || all().any(|d| d.name == TLS_USED) {
        return None;
    }
    let align = variables().map(|d| d.align).max().unwrap_or(1).next_power_of_two().clamp(1, 8192);
    let mut bytes = vec![0; 36];
    bytes.extend(((align.trailing_zeros() + 1) << 20).to_le_bytes());
    let word = |offset, symbol: &str| ryvex_ir::Reloc {
        offset,
        symbol: symbol.into(),
        addend: 0,
        form: ryvex_ir::RelocForm::Abs64,
    };
    let plain = |name: &str, writable, align, bytes, zeros, relocs| Data {
        name: name.into(),
        linkage: Linkage::Export,
        writable,
        align,
        bytes,
        zeros,
        section: None,
        relocs,
    };
    let mut relocs = vec![word(16, tls::INDEX)];
    if some {
        relocs.extend([word(0, TLS_START), word(8, TLS_END)]);
    }
    let mut data = vec![];
    if calls {
        for (name, section) in [(CALLS_START, ".CRT$XLA"), (CALLS_END, ".CRT$XLZ")] {
            data.push(Data { section: Some(section.into()), ..plain(name, false, 8, vec![0; 8], 0, vec![]) });
        }
        // After the null pointer before them: the loader stops at the next.
        relocs.push(ryvex_ir::Reloc { addend: 8, ..word(24, CALLS_START) });
    }
    data.extend([plain(TLS_USED, false, 8, bytes, 0, relocs), plain(tls::INDEX, true, 4, vec![], 4, vec![])]);
    Some(Object { arch: first.arch, os: first.os, functions: vec![], data, symbols: Default::default() })
}

/// Links objects into an executable that starts at `entry`; the symbols they
/// do not define are functions of `dlls`.
pub fn link_executable_with(objs: &[Object], entry: &str, dlls: &[Dll]) -> Result<Vec<u8>> {
    match tls_object(objs) {
        Some(own) => link(&[objs, &[own]].concat(), entry, dlls),
        None => link(objs, entry, dlls),
    }
}

fn link(objs: &[Object], entry: &str, dlls: &[Dll]) -> Result<Vec<u8>> {
    let arch = objs.first().ok_or_else(|| Error("nothing to link".into()))?.arch;
    if !matches!(arch, Arch::X86_64 | Arch::Aarch64) {
        return Err(Error(format!("Windows executables are not linked for {} yet", arch.name())));
    }
    objs.iter().try_for_each(|o| o.no_ifuncs("Windows"))?;
    let x64 = arch == Arch::X86_64;
    // What fills the space between functions: `int3`, or zeros (`udf`).
    let pad = if x64 { 0xcc } else { 0 };
    if objs.iter().any(|o| o.arch != arch) {
        return Err(Error("objects of different architectures".into()));
    }
    // What the objects define, by place: (object, index, offset in its section).
    let mut text = vec![];
    let mut code_spans = vec![];
    // Addresses relative to the start of their section, with the section:
    // 0 `.text`, 1 `.rdata`, 2 `.data`, 3 `.idata`, 4 `.pdata`, 5 `.tls`.
    let mut place: HashMap<String, (usize, u32)> = HashMap::new();
    // Of a symbol several objects define, the strong definition is taken,
    // else the first of the weak ones, then what the first object, the
    // startup code, keeps for itself: 3, 2 and 1.
    let mut rank: HashMap<String, u8> = HashMap::new();
    let mut define = |name: &str, linkage: Linkage, oi: usize, at: (usize, u32)| -> Result<()> {
        let new = match linkage {
            Linkage::Export => 3,
            Linkage::Weak | Linkage::Once => 2,
            Linkage::Local => {
                place.insert(format!("{oi}:{name}"), at);
                (oi == 0) as u8
            }
        };
        let old = rank.get(name).copied().unwrap_or(0);
        if old == 3 && new == 3 {
            return Err(Error(format!("{name} is defined twice")));
        }
        if new > old {
            rank.insert(name.to_string(), new);
            place.insert(name.to_string(), at);
        }
        Ok(())
    };
    // The code of each function, by its place, for the unwinding tables: the
    // symbol may be that of another object.
    let mut code_place: HashMap<(usize, &str), u32> = HashMap::new();
    for (oi, o) in objs.iter().enumerate() {
        for (fi, f) in o.functions.iter().enumerate() {
            if f.align > SECTION_ALIGN {
                return Err(Error(format!(
                    "@{}: an alignment of {} bytes is above that of a section",
                    f.name, f.align
                )));
            }
            text.resize(text.len().next_multiple_of(f.align.max(1) as usize), pad);
            define(&f.name, f.linkage, oi, (0, text.len() as u32))?;
            code_place.insert((oi, &f.name), text.len() as u32);
            code_spans.push((oi, fi, text.len()));
            text.extend_from_slice(&f.code);
        }
    }
    let mut rdata = vec![];
    let mut data = vec![];
    let mut data_spans = vec![];
    // The functions that say how they are unwound: (object, function, where
    // it starts and ends in its code, where it says so in `.rdata`, or the
    // packed information).
    let mut unwind_spans = vec![];
    // Where each data object is: its section and its offset there.
    let mut data_place: Vec<Vec<(usize, u32)>> = objs.iter().map(|o| vec![(0, 0); o.data.len()]).collect();
    // Read-only data in the order of the objects, but for the pieces of the
    // sections whose names have a `$` (`.CRT$XCU`): those come last, sorted
    // by the names of their sections, as linkers for Windows sort them.
    let mut readonly: Vec<(usize, usize)> = vec![];
    for (oi, o) in objs.iter().enumerate() {
        readonly.extend(o.data.iter().enumerate().filter(|(_, d)| is_readonly(d)).map(|(di, _)| (oi, di)));
    }
    readonly.sort_by_key(|&(oi, di)| sorted_section(&objs[oi].data[di]));
    for (oi, di) in readonly {
        let o = &objs[oi];
        let d = &o.data[di];
        let function_of = |function: &str| {
            let f = o.functions.iter().find(|f| f.name == function);
            f.ok_or_else(|| Error(format!("unwinding information for {function}, which is not a function")))
        };
        if let Some((function, word)) = coff::packed_of(d) {
            if x64 || word & 3 == 0 {
                return Err(Error(format!("@{}: not unwinding information of {}", d.name, arch.name())));
            }
            let f = function_of(function)?;
            unwind_spans.push((oi, f, 0, f.code.len() as u32, Err(word)));
            continue;
        }
        // The loader takes the zeros between two functions of its table for
        // its end: nothing is there, whatever the alignment asked.
        let align = if is_thread_call(d) { d.align.min(8) } else { d.align };
        rdata.resize(rdata.len().next_multiple_of(align.max(1) as usize), 0);
        if let Some(function) = coff::unwind_of(d) {
            // One entry for each part: a function and its funclets.
            let f = function_of(function)?;
            let (_, parts) = coff::unwind_parts(d, f.code.len() as u32)?;
            let at = rdata.len() as u32;
            unwind_spans.extend(parts.iter().map(|p| (oi, f, p[0], p[1], Ok(at + p[2]))));
        }
        data_place[oi][di] = (1, rdata.len() as u32);
        rdata.extend_from_slice(&d.bytes);
        let end = (rdata.len() as u64).checked_add(d.zeros).filter(|&n| n <= LIMIT);
        let end = end.ok_or_else(|| Error(format!("@{}: the image would be larger than 2 GiB", d.name)))?;
        rdata.resize(end as usize, 0);
    }
    // Writable data: the objects without zeros after their bytes first, the
    // objects that are only zeros last, so that the zeros that end the
    // section are in memory only.
    let mut writable: Vec<(usize, usize)> = vec![];
    for (oi, o) in objs.iter().enumerate() {
        writable.extend(
            o.data.iter().enumerate().filter(|(_, d)| !is_readonly(d) && !tls::is_variable(d)).map(|(di, _)| (oi, di)),
        );
    }
    writable.sort_by_key(|&(oi, di)| {
        let d = &objs[oi].data[di];
        match (sorted_section(d), d.zeros, d.bytes.is_empty()) {
            (Some(section), ..) => (0, 1, Some(section)),
            (None, 0, _) => (0, 0, None),
            (None, z, false) => (1, z, None),
            (None, _, true) => (2, 0, None),
        }
    });
    // Where the section ends in memory; `data` holds what the file has of it.
    let mut data_end = 0u64;
    for (oi, di) in writable {
        let d = &objs[oi].data[di];
        let at = data_end.next_multiple_of(d.align.max(1) as u64);
        let end = at.checked_add(d.size()).filter(|&n| n <= LIMIT);
        data_end = end.ok_or_else(|| Error(format!("@{}: the image would be larger than 2 GiB", d.name)))?;
        data_place[oi][di] = (2, at as u32);
        if !d.bytes.is_empty() {
            data.resize(at as usize, 0);
            data.extend_from_slice(&d.bytes);
        }
    }
    let data_zeros = (data_end - data.len() as u64) as u32;
    // The first values of the thread-local variables, their zeros written.
    let mut thread = vec![];
    for (oi, o) in objs.iter().enumerate() {
        for (di, d) in o.data.iter().enumerate().filter(|(_, d)| tls::is_variable(d)) {
            thread.resize(thread.len().next_multiple_of(d.align.max(1) as usize), 0);
            data_place[oi][di] = (5, thread.len() as u32);
            let end = (thread.len() as u64).checked_add(d.size()).filter(|&n| n <= LIMIT);
            let end = end.ok_or_else(|| Error(format!("@{}: the image would be larger than 2 GiB", d.name)))?;
            thread.extend_from_slice(&d.bytes);
            thread.resize(end as usize, 0);
        }
    }
    if !thread.is_empty() {
        define(TLS_START, Linkage::Export, 0, (5, 0))?;
        define(TLS_END, Linkage::Export, 0, (5, thread.len() as u32))?;
    }
    for (oi, o) in objs.iter().enumerate() {
        for (di, d) in o.data.iter().enumerate() {
            let (section, at) = data_place[oi][di];
            define(&d.name, d.linkage, oi, (section, at))?;
            data_spans.push((oi, di, section, at as usize));
        }
        for a in &o.symbols.aliases {
            let data = o.data.iter().position(|d| d.name == a.target).map(|di| data_place[oi][di]);
            let at = data.or_else(|| code_place.get(&(oi, a.target.as_str())).map(|&at| (0, at)));
            let (section, at) =
                at.ok_or_else(|| Error(format!("@{}: an alias of @{}, not defined with it", a.name, a.target)))?;
            define(&a.name, a.linkage, oi, (section, at + a.offset as u32))?;
        }
    }
    // The symbols nobody defines: functions of the libraries. `name` is a
    // jump through the address the loader writes; `__imp_name` that address.
    let mut imports: Vec<Vec<&str>> = vec![vec![]; dlls.len()];
    for (oi, o) in objs.iter().enumerate() {
        let code = o.functions.iter().flat_map(|f| &f.relocs).map(|r| r.symbol.as_str());
        let data = o.data.iter().flat_map(|d| &d.relocs).map(|r| r.symbol.as_str());
        for symbol in code.chain(data) {
            if place.contains_key(&format!("{oi}:{symbol}")) || place.contains_key(symbol) {
                continue;
            }
            let function = symbol.strip_prefix("__imp_").unwrap_or(symbol);
            let Some(dll) = dlls.iter().position(|d| d.functions.contains(&function)) else {
                if o.may_be_absent(symbol) {
                    continue;
                }
                return Err(Error(format!("undefined symbol: {symbol}")));
            };
            if !imports[dll].contains(&function) {
                imports[dll].push(function);
            }
        }
    }
    let used: Vec<(&Dll, &Vec<&str>)> = dlls.iter().zip(&imports).filter(|(_, f)| !f.is_empty()).collect();
    // `.idata`: the directory of the libraries; for each, the names of its
    // functions (twice: the loader overwrites the second table with their
    // addresses); then the names themselves.
    let mut idata = vec![];
    let mut iat = (0u32, 0u32);
    let mut thunks = vec![];
    if !used.is_empty() {
        let count: usize = used.iter().map(|(_, f)| f.len() + 1).sum();
        let directory = 20 * (used.len() + 1);
        let (lookup_at, address_at) = (directory, directory + 8 * count);
        iat = (address_at as u32, 8 * count as u32);
        idata.resize(address_at + 8 * count, 0);
        let mut slot = 0;
        for (i, (dll, functions)) in used.iter().enumerate() {
            let first = slot;
            for &f in functions.iter() {
                // The name of a function, after a hint the loader may ignore.
                let name_at = idata.len() as u64;
                idata.extend_from_slice(&[0, 0]);
                idata.extend_from_slice(f.as_bytes());
                idata.push(0);
                idata.resize(idata.len().next_multiple_of(2), 0);
                for table in [lookup_at, address_at] {
                    // An address relative to the section, for now.
                    idata[table + 8 * slot..table + 8 * slot + 8].copy_from_slice(&name_at.to_le_bytes());
                }
                place.insert(format!("__imp_{f}"), (3, (address_at + 8 * slot) as u32));
                thunks.push((f, (address_at + 8 * slot) as u32));
                slot += 1;
            }
            slot += 1; // the null entry that ends the tables of the library
            let name_at = idata.len() as u32;
            idata.extend_from_slice(dll.name.as_bytes());
            idata.push(0);
            idata.resize(idata.len().next_multiple_of(2), 0);
            let mut entry = vec![];
            entry.u32((lookup_at + 8 * first) as u32);
            entry.u32(0);
            entry.u32(0);
            entry.u32(name_at);
            entry.u32((address_at + 8 * first) as u32);
            idata[20 * i..20 * i + 20].copy_from_slice(&entry);
        }
    }
    // One jump per imported function, after the code: `jmp [rip + address]`,
    // or `adrp x16, address; ldr x16, [x16, address]; br x16`.
    let mut thunk_spans = vec![];
    for &(f, slot) in &thunks {
        text.resize(text.len().next_multiple_of(8), pad);
        place.insert(f.to_string(), (0, text.len() as u32));
        thunk_spans.push((text.len(), slot));
        if x64 {
            text.extend_from_slice(&[0xff, 0x25, 0, 0, 0, 0]);
        } else {
            for word in [0x9000_0010u32, 0xf940_0210, 0xd61f_0200] {
                text.extend_from_slice(&word.to_le_bytes());
            }
        }
    }
    // An entry of `.pdata`: three words, or two on AArch64.
    let entry_size = if x64 { 12 } else { 8 };
    // The sections that are not empty, each on its own pages.
    let read = coff::IMAGE_SCN_MEM_READ;
    let initialized = coff::IMAGE_SCN_CNT_INITIALIZED_DATA;
    let candidates = [
        (".text", coff::IMAGE_SCN_CNT_CODE | coff::IMAGE_SCN_MEM_EXECUTE | read, text, 0),
        (".rdata", initialized | read, rdata, 0),
        (".data", initialized | read | coff::IMAGE_SCN_MEM_WRITE, data, data_zeros),
        (".idata", initialized | read | coff::IMAGE_SCN_MEM_WRITE, idata, 0),
        // Filled once the functions have their addresses.
        (".pdata", initialized | read, vec![0; entry_size * unwind_spans.len()], 0),
        (".tls", initialized | read | coff::IMAGE_SCN_MEM_WRITE, thread, 0),
    ];
    let mut section_rva = [0u32; 6];
    // Where each one is among the sections of the image.
    let mut section_index = [usize::MAX; 6];
    let mut sections = vec![];
    let mut rva = SECTION_ALIGN;
    for (i, (name, flags, bytes, zeros)) in candidates.into_iter().enumerate() {
        if bytes.is_empty() && zeros == 0 {
            continue;
        }
        section_rva[i] = rva;
        section_index[i] = sections.len();
        let size = u32::try_from(bytes.len() as u64 + zeros as u64)
            .map_err(|_| Error(format!("{name} is larger than 4 GiB")))?;
        sections.push(Section { name: name.to_string(), flags, rva, data: bytes, zeros });
        rva = rva
            .checked_add(size.next_multiple_of(SECTION_ALIGN))
            .ok_or_else(|| Error("the image is larger than 4 GiB".into()))?;
    }
    let place_of = |oi: usize, name: &str| -> Result<(usize, u32)> {
        let at = place.get(&format!("{oi}:{name}")).or_else(|| place.get(name));
        at.copied().ok_or_else(|| Error(format!("undefined symbol: {name}")))
    };
    let rva_of = |oi: usize, name: &str| -> Result<u32> {
        let (section, at) = place_of(oi, name)?;
        Ok(section_rva[section] + at)
    };
    // Whether a symbol that may be absent is: its address is 0.
    let absent = |oi: usize, name: &str| {
        objs[oi].may_be_absent(name) && !place.contains_key(name) && !place.contains_key(&format!("{oi}:{name}"))
    };
    // The import tables hold addresses relative to the image.
    if !used.is_empty() {
        let base = section_rva[3];
        let bytes = &mut sections[section_index[3]].data;
        let add = |bytes: &mut [u8], at: usize, wide: bool| {
            let width = if wide { 8 } else { 4 };
            let mut value = [0u8; 8];
            value[..width].copy_from_slice(&bytes[at..at + width]);
            let moved = u64::from_le_bytes(value) + base as u64;
            bytes[at..at + width].copy_from_slice(&moved.to_le_bytes()[..width]);
        };
        let mut slot = 0;
        for (i, (_, functions)) in used.iter().enumerate() {
            for field in [0, 12, 16] {
                add(bytes, 20 * i + field, false);
            }
            for _ in functions.iter() {
                add(bytes, iat.0 as usize - iat.1 as usize + 8 * slot, true);
                add(bytes, iat.0 as usize + 8 * slot, true);
                slot += 1;
            }
            slot += 1;
        }
        iat.0 += base;
    }
    // Relocations. The absolute addresses are noted for the loader.
    let mut based = vec![];
    for &(at, slot) in &thunk_spans {
        let target = section_rva[3] + slot;
        let code = &mut sections[section_index[0]].data;
        if x64 {
            let rel = target as i64 - (section_rva[0] as i64 + at as i64 + 6);
            code[at + 2..at + 6].copy_from_slice(&(rel as i32).to_le_bytes());
        } else {
            let place = IMAGE_BASE + section_rva[0] as u64 + at as u64;
            let target = IMAGE_BASE + target as u64;
            elf::apply(RelocKind::A64AdrPage21, code, at, place, target)?;
            // The offset in the page of an 8-byte word, in words.
            let word = u32::from_le_bytes(code[at + 4..at + 8].try_into().expect("4 bytes"));
            let word = word | (((target & 0xfff) as u32 >> 3) << 10);
            code[at + 4..at + 8].copy_from_slice(&word.to_le_bytes());
        }
    }
    for &(oi, fi, at) in &code_spans {
        let f = &objs[oi].functions[fi];
        let s = section_index[0];
        for r in &f.relocs {
            let field = at + r.offset as usize;
            let place = IMAGE_BASE + section_rva[0] as u64 + field as u64;
            if absent(oi, &r.symbol) && crate::linkopt::is_call(r.kind) {
                // The program tests the symbol first and never makes this
                // call: 0 is out of its reach, the call itself is not.
                elf::apply(r.kind, &mut sections[s].data, field, place, place)?;
                continue;
            }
            if let RelocKind::Tls(kind) = r.kind {
                let at = place_of(oi, &r.symbol)?;
                let code = &mut sections[s].data[field..field + 4];
                let word = u32::from_le_bytes((&*code).try_into().expect("4 bytes"));
                let (offset, addend) = match at {
                    (5, offset) => (offset, r.addend),
                    _ => return Err(Error(format!("{} is not a thread-local variable", r.symbol))),
                };
                let new = match kind {
                    _ if addend != 0 => None,
                    TlsReloc::WinSecRel => Some(offset),
                    // The two parts of 24 bits.
                    TlsReloc::WinSecRelHi12 if offset < 1 << 24 => Some(word | (offset >> 12) << 10),
                    TlsReloc::WinSecRelLo12 => Some(word | (offset & 0xfff) << 10),
                    _ => None,
                };
                let new = new.ok_or_else(|| Error(format!("{} is out of the reach of {kind:?}", r.symbol)))?;
                code.copy_from_slice(&new.to_le_bytes());
                continue;
            }
            let target = (IMAGE_BASE + rva_of(oi, &r.symbol)? as u64).wrapping_add(r.addend as u64);
            elf::apply(r.kind, &mut sections[s].data, field, place, target)?;
            if r.kind == RelocKind::Abs64 {
                based.push(section_rva[0] + field as u32);
            }
        }
    }
    for &(oi, di, section, at) in &data_spans {
        let d = &objs[oi].data[di];
        let s = section_index[section];
        for r in &d.relocs {
            let field = at + r.offset as usize;
            if absent(oi, &r.symbol) && r.form == ryvex_ir::RelocForm::Abs64 {
                // Not an address of the image: the loader does not move it.
                sections[s].data[field..field + 8].copy_from_slice(&r.addend.to_le_bytes());
                continue;
            }
            let target = (IMAGE_BASE + rva_of(oi, &r.symbol)? as u64).wrapping_add(r.addend as u64);
            match r.form {
                ryvex_ir::RelocForm::Abs64 => {
                    sections[s].data[field..field + 8].copy_from_slice(&target.to_le_bytes());
                    based.push(section_rva[section] + field as u32);
                }
                ryvex_ir::RelocForm::Abs32 => {
                    return Err(Error(format!("@{}: an address of 4 bytes, which a 64-bit target has not", d.name)));
                }
                ryvex_ir::RelocForm::Prel31 | ryvex_ir::RelocForm::Needs => {
                    return Err(Error(format!("@{}: a relocation of the unwinding tables of ARM", d.name)));
                }
                ryvex_ir::RelocForm::GotRel32 => {
                    return Err(Error(format!("@{}: an entry of the global offset table of Mach-O", d.name)));
                }
                // The handler of a function in its unwinding information.
                ryvex_ir::RelocForm::ImageRel32 => {
                    let rva = u32::try_from(target.wrapping_sub(IMAGE_BASE))
                        .map_err(|_| Error(format!("@{}: an address outside the image", d.name)))?;
                    sections[s].data[field..field + 4].copy_from_slice(&rva.to_le_bytes());
                }
                // Relative to the field: nothing for the loader to move.
                ryvex_ir::RelocForm::Rel32 => {
                    let place = IMAGE_BASE + section_rva[section] as u64 + field as u64;
                    elf::apply(RelocKind::PcRel32, &mut sections[s].data, field, place, target)
                        .map_err(|e| Error(format!("@{}: {}", d.name, e.0)))?;
                }
            }
        }
    }
    let entry_rva = rva_of(0, entry)?;
    // `.pdata`: where each function starts (and ends, on x86-64) and where
    // its unwinding information is, relative to the image, or the packed
    // information; in the order of the addresses.
    let mut exception_dir = (0, 0);
    if !unwind_spans.is_empty() {
        let mut entries = vec![];
        for &(oi, f, begin, end, info) in &unwind_spans {
            let place = section_rva[0] + code_place[&(oi, f.name.as_str())];
            let (begin, end) = (place + begin, place + end);
            let info = match info {
                Ok(at) => section_rva[1] + at,
                Err(word) => word,
            };
            entries.push(if x64 { vec![begin, end, info] } else { vec![begin, info] });
        }
        entries.sort();
        let table = &mut sections[section_index[4]].data;
        for (i, field) in entries.iter().flatten().enumerate() {
            table[4 * i..4 * i + 4].copy_from_slice(&field.to_le_bytes());
        }
        exception_dir = (section_rva[4], table.len() as u32);
    }
    // `.reloc`: for each page, where it holds 64-bit addresses.
    let based: Vec<(u32, u16)> = based.into_iter().map(|a| (a, IMAGE_REL_BASED_DIR64)).collect();
    let (reloc_dir, image_size) = add_base_relocations(&mut sections, based, rva)?;
    let mut directories = [(0u32, 0u32); 16];
    if !used.is_empty() {
        directories[1] = (section_rva[3], 20 * (used.len() as u32 + 1));
        directories[12] = iat;
    }
    directories[3] = exception_dir;
    directories[5] = reloc_dir;
    if section_index[5] != usize::MAX || place.contains_key(TLS_USED) {
        directories[9] = (rva_of(objs.len() - 1, TLS_USED)?, 40);
    }
    let headers = Headers { arch, entry_rva, image_size, directories, stack_reserve: STACK_RESERVE };
    write_image(&headers, &sections)
}

/// Adds `.reloc` after the sections, whose memory ends at `rva`: for each
/// page, the places that hold an address, with their kinds. The directory
/// of the table and the size of the image.
pub(crate) fn add_base_relocations(
    sections: &mut Vec<Section>,
    mut based: Vec<(u32, u16)>,
    mut rva: u32,
) -> Result<((u32, u32), u32)> {
    based.sort();
    based.dedup();
    let mut reloc = vec![];
    let mut i = 0;
    while i < based.len() {
        let page = based[i].0 & !0xfff;
        let n = based[i..].iter().take_while(|&&(a, _)| a & !0xfff == page).count();
        // An entry that does nothing keeps the size a multiple of 4.
        let entries = n + n % 2;
        reloc.u32(page);
        reloc.u32(8 + 2 * entries as u32);
        for &(a, kind) in &based[i..i + n] {
            reloc.u16((kind << 12) | (a & 0xfff) as u16);
        }
        if entries > n {
            reloc.u16(0);
        }
        i += n;
    }
    let reloc_dir = (if reloc.is_empty() { 0 } else { rva }, reloc.len() as u32);
    if !reloc.is_empty() {
        let size = u32::try_from(reloc.len()).map_err(|_| Error("too many absolute addresses".into()))?;
        let flags = coff::IMAGE_SCN_CNT_INITIALIZED_DATA | coff::IMAGE_SCN_MEM_READ | coff::IMAGE_SCN_MEM_DISCARDABLE;
        sections.push(Section { name: ".reloc".into(), flags, rva, data: reloc, zeros: 0 });
        rva = rva
            .checked_add(size.next_multiple_of(SECTION_ALIGN))
            .ok_or_else(|| Error("the image is larger than 4 GiB".into()))?;
    }
    if rva as u64 > LIMIT {
        return Err(Error("the image is larger than 2 GiB".into()));
    }
    Ok((reloc_dir, rva))
}

/// Writes an image: the headers, then the sections, which follow each
/// other in memory from [`SECTION_ALIGN`].
pub(crate) fn write_image(h: &Headers, sections: &[Section]) -> Result<Vec<u8>> {
    if let Some(s) = sections.iter().find(|s| s.name.len() > 8) {
        return Err(Error(format!("{}: the name of a section of an image has 8 bytes at most", s.name)));
    }
    // The file: the MS-DOS header and its program, the PE headers, the
    // section table, then the sections.
    let pe_at = 64 + DOS_STUB.len();
    let headers = (pe_at + 4 + 20 + 240 + 40 * sections.len()).next_multiple_of(FILE_ALIGN as usize);
    let raw = |s: &Section| (s.data.len() as u32).next_multiple_of(FILE_ALIGN);
    let is_code = |s: &Section| s.flags & coff::IMAGE_SCN_CNT_CODE != 0;
    let mut out = vec![];
    out.extend_from_slice(b"MZ");
    out.u16(0x90); // bytes in the last page
    out.u16(3); // pages
    out.u16(0); // no relocations
    out.u16(4); // the header, in 16-byte paragraphs
    out.u16(0);
    out.u16(0xffff);
    out.u16(0); // ss
    out.u16(0xb8); // sp
    out.u16(0);
    out.u16(0); // ip
    out.u16(0); // cs
    out.u16(0x40); // where relocations would be
    out.resize(0x3c, 0);
    out.u32(pe_at as u32);
    out.extend_from_slice(DOS_STUB);
    debug_assert_eq!(out.len(), pe_at);
    out.extend_from_slice(b"PE\0\0");
    out.u16(coff::machine(h.arch)?);
    out.u16(sections.len() as u16);
    out.u32(0); // no date: the same objects give the same file
    out.u32(0);
    out.u32(0);
    out.u16(240);
    out.u16(IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE);
    // The optional header, PE32+.
    let optional = out.len();
    out.u16(0x20b);
    out.u8(1); // the version of the linker
    out.u8(0);
    out.u32(sections.iter().filter(|s| is_code(s)).map(raw).sum());
    out.u32(sections.iter().filter(|s| !is_code(s)).map(raw).sum());
    out.u32(sections.iter().map(|s| s.zeros).sum());
    out.u32(h.entry_rva);
    out.u32(sections.iter().find(|s| is_code(s)).map_or(0, |s| s.rva));
    out.u64(IMAGE_BASE);
    out.u32(SECTION_ALIGN);
    out.u32(FILE_ALIGN);
    out.u16(6); // the system: Windows Vista or later
    out.u16(0);
    out.u16(0); // the version of the image
    out.u16(0);
    out.u16(6); // the subsystem: as the system
    out.u16(0);
    out.u32(0);
    out.u32(h.image_size);
    out.u32(headers as u32);
    out.u32(0); // no checksum: only drivers need one
    out.u16(IMAGE_SUBSYSTEM_WINDOWS_CUI);
    out.u16(DLL_CHARACTERISTICS);
    out.u64(h.stack_reserve);
    out.u64(0x1000); // of which the system gives this much at first
    out.u64(0x10_0000); // heap
    out.u64(0x1000);
    out.u32(0);
    out.u32(16);
    for (rva, size) in h.directories {
        out.u32(rva);
        out.u32(size);
    }
    debug_assert_eq!(out.len(), optional + 240);
    let mut at = headers as u32;
    for s in sections {
        let mut name = [0u8; 8];
        name[..s.name.len()].copy_from_slice(s.name.as_bytes());
        out.extend_from_slice(&name);
        out.u32(s.data.len() as u32 + s.zeros);
        out.u32(s.rva);
        out.u32(raw(s));
        out.u32(at);
        out.u32(0);
        out.u32(0);
        out.u16(0);
        out.u16(0);
        out.u32(s.flags);
        at += raw(s);
    }
    out.resize(headers, 0);
    for s in sections {
        out.extend_from_slice(&s.data);
        out.resize(out.len().next_multiple_of(FILE_ALIGN as usize), 0);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CodeReloc, CompiledFunction, Os};

    fn u16_at(b: &[u8], o: usize) -> u16 {
        u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
    }

    fn u32_at(b: &[u8], o: usize) -> u32 {
        u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
    }

    fn u64_at(b: &[u8], o: usize) -> u64 {
        u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
    }

    /// The sections of an image: (name, size in memory, address, size in the
    /// file, place in the file).
    fn sections(b: &[u8]) -> Vec<(String, u32, u32, u32, u32)> {
        let pe = u32_at(b, 0x3c) as usize;
        let n = u16_at(b, pe + 6) as usize;
        (0..n)
            .map(|i| {
                let h = &b[pe + 24 + 240 + 40 * i..];
                let name = String::from_utf8_lossy(&h[..8]).trim_end_matches('\0').to_string();
                (name, u32_at(h, 8), u32_at(h, 12), u32_at(h, 16), u32_at(h, 20))
            })
            .collect()
    }

    /// The bytes of the image at an address relative to its base.
    fn at_rva(b: &[u8], rva: u32) -> &[u8] {
        let s = sections(b).into_iter().find(|s| (s.2..s.2 + s.1.max(1)).contains(&rva)).expect("in a section");
        &b[(s.4 + rva - s.2) as usize..]
    }

    fn c_string(b: &[u8]) -> &str {
        std::str::from_utf8(&b[..b.iter().position(|&c| c == 0).unwrap()]).unwrap()
    }

    fn sample() -> Object {
        let call = |offset: u32, symbol: &str| CodeReloc {
            offset,
            kind: RelocKind::Call32,
            symbol: symbol.into(),
            addend: -4,
        };
        let mut code = vec![0xe8, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3];
        code.resize(16, 0x90);
        Object {
            arch: Arch::X86_64,
            os: Os::Windows,
            functions: vec![CompiledFunction {
                name: "entry".into(),
                linkage: Linkage::Export,
                code,
                relocs: vec![call(1, "GetStdHandle"), call(6, "ExitProcess")],
                align: 16,
                thumb: false,
            }],
            data: vec![
                Data {
                    name: "table".into(),
                    linkage: Linkage::Local,
                    writable: true,
                    align: 8,
                    bytes: vec![0; 24],
                    zeros: 0,
                    section: None,
                    relocs: vec![
                        ryvex_ir::Reloc {
                            offset: 0,
                            symbol: "entry".into(),
                            addend: 0,
                            form: ryvex_ir::RelocForm::Abs64,
                        },
                        ryvex_ir::Reloc {
                            offset: 8,
                            symbol: "text".into(),
                            addend: 2,
                            form: ryvex_ir::RelocForm::Abs64,
                        },
                        ryvex_ir::Reloc {
                            offset: 16,
                            symbol: "ExitProcess".into(),
                            addend: 0,
                            form: ryvex_ir::RelocForm::Abs64,
                        },
                    ],
                },
                Data {
                    name: "text".into(),
                    linkage: Linkage::Local,
                    writable: false,
                    align: 1,
                    bytes: b"text".to_vec(),
                    zeros: 0,
                    section: None,
                    relocs: vec![],
                },
            ],
            symbols: Default::default(),
        }
    }

    #[test]
    fn tables_to_walk_the_stack() {
        let unwind = |function: &str, bytes: &[u8]| Data {
            name: format!("{}{function}", coff::UNWIND_PREFIX),
            linkage: Linkage::Local,
            writable: false,
            align: 4,
            bytes: bytes.to_vec(),
            zeros: 0,
            section: None,
            relocs: vec![],
        };
        let function = |name: &str, length: usize| CompiledFunction {
            name: name.into(),
            linkage: Linkage::Local,
            code: vec![0xc3; length],
            relocs: vec![],
            align: 16,
            thumb: false,
        };
        // A second object, with a function named as one of the first, and
        // its information before that of the function that precedes it.
        let mut second = sample();
        second.functions = vec![function("first", 3), function("second", 40)];
        second.data = vec![unwind("second", &[1, 4, 1, 0, 4, 0x42, 0, 0]), unwind("first", &[1, 0, 0, 0])];
        let mut first = sample();
        first.functions.push(function("first", 5));
        first.data.push(unwind("first", &[1, 1, 1, 0, 1, 0x50, 0, 0]));
        let b = link_executable(&[first, second], "entry").unwrap();
        let secs = sections(&b);
        let names: Vec<&str> = secs.iter().map(|s| s.0.as_str()).collect();
        assert_eq!(names, [".text", ".rdata", ".data", ".idata", ".pdata", ".reloc"]);
        let pdata = secs.iter().find(|s| s.0 == ".pdata").unwrap();
        let opt = u32_at(&b, 0x3c) as usize + 24;
        // The exception directory is the fourth one.
        assert_eq!((u32_at(&b, opt + 112 + 8 * 3), u32_at(&b, opt + 112 + 8 * 3 + 4)), (pdata.2, 36));
        let entries: Vec<[u32; 3]> =
            (0..3).map(|i| [0, 4, 8].map(|field| u32_at(at_rva(&b, pdata.2 + 12 * i + field), 0))).collect();
        // `entry` has no information; the others are in the order of their
        // addresses, each with its own.
        let text = secs[0].2;
        let starts: Vec<u32> = entries.iter().map(|e| e[0]).collect();
        assert_eq!(starts, [text + 16, text + 32, text + 48]);
        let lengths: Vec<u32> = entries.iter().map(|e| e[1] - e[0]).collect();
        assert_eq!(lengths, [5, 3, 40]);
        assert_eq!(&at_rva(&b, entries[0][2])[..8], [1, 1, 1, 0, 1, 0x50, 0, 0]);
        assert_eq!(&at_rva(&b, entries[1][2])[..4], [1, 0, 0, 0]);
        assert_eq!(&at_rva(&b, entries[2][2])[..8], [1, 4, 1, 0, 4, 0x42, 0, 0]);
        let rdata = secs.iter().find(|s| s.0 == ".rdata").unwrap();
        assert!(entries.iter().all(|e| (rdata.2..rdata.2 + rdata.1).contains(&e[2])));

        let mut lost = sample();
        lost.data.push(unwind("nothing", &[1, 0, 0, 0]));
        assert!(link_executable(&[lost], "entry").is_err());
    }

    /// ARM64: each call reaches `adrp x16; ldr x16; br x16` through the
    /// address of its function, and `.pdata` has two words an entry, the
    /// second one the packed information itself or the address of `.xdata`.
    #[test]
    fn an_arm64_image_with_thunks_and_packed_information() {
        let bl = |offset: u32, symbol: &str| CodeReloc {
            offset,
            kind: RelocKind::A64Call26,
            symbol: symbol.into(),
            addend: 0,
        };
        let ret = 0xd65f_03c0u32.to_le_bytes();
        let mut code = [0x9400_0000u32, 0x9400_0000].iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
        code.extend_from_slice(&ret);
        let mut obj = sample();
        obj.arch = Arch::Aarch64;
        obj.functions = vec![
            CompiledFunction {
                name: "entry".into(),
                linkage: Linkage::Export,
                code,
                relocs: vec![bl(0, "GetStdHandle"), bl(4, "ExitProcess")],
                align: 16,
                thumb: false,
            },
            CompiledFunction {
                name: "other".into(),
                linkage: Linkage::Local,
                code: ret.to_vec(),
                relocs: vec![],
                align: 16,
                thumb: false,
            },
        ];
        let info = |prefix: &str, function: &str, bytes: &[u8]| Data {
            name: format!("{prefix}{function}"),
            linkage: Linkage::Local,
            writable: false,
            align: 4,
            bytes: bytes.to_vec(),
            zeros: 0,
            section: None,
            relocs: vec![],
        };
        obj.data.push(info(coff::PACKED_PREFIX, "entry", &0x0060_000du32.to_le_bytes()));
        obj.data.push(info(coff::UNWIND_PREFIX, "other", &[1, 0, 0, 0x08, 0xe4, 0xe4, 0xe4, 0xe4]));
        let b = link_executable(&[obj], "entry").unwrap();
        let pe = u32_at(&b, 0x3c) as usize;
        assert_eq!(u16_at(&b, pe + 4), coff::IMAGE_FILE_MACHINE_ARM64);
        let opt = pe + 24;
        let dir = |n: usize| (u32_at(&b, opt + 112 + 8 * n), u32_at(&b, opt + 116 + 8 * n));
        let (address, _) = dir(12);
        let word = |rva: u32| u32_at(at_rva(&b, rva), 0);
        for (call, slot) in [(0x1000u32, 0u32), (0x1004, 1)] {
            let imm = (word(call) & 0x03ff_ffff) << 6;
            let thunk = call.wrapping_add_signed(imm as i32 >> 4);
            let (adrp, ldr, br) = (word(thunk), word(thunk + 4), word(thunk + 8));
            assert_eq!((adrp & 0x9f00_001f, ldr & 0xffc0_03ff, br), (0x9000_0010, 0xf940_0210, 0xd61f_0200));
            let pages = (((adrp >> 5) & 0x7_ffff) << 2 | (adrp >> 29) & 3) as i64;
            let page = (thunk as i64 & !0xfff) + (pages << 43 >> 31);
            assert_eq!(page + 8 * ((ldr >> 10) & 0xfff) as i64, (address + 8 * slot) as i64);
        }
        let (pdata, size) = dir(3);
        assert_eq!(size, 16);
        assert_eq!([word(pdata), word(pdata + 4)], [0x1000, 0x0060_000d]);
        let other = word(pdata + 8);
        assert_eq!(word(other), 0xd65f_03c0);
        assert_eq!(at_rva(&b, word(pdata + 12))[..8], [1, 0, 0, 0x08, 0xe4, 0xe4, 0xe4, 0xe4]);
    }

    #[test]
    fn an_image_with_imports_and_base_relocations() {
        let b = link_executable(&[sample()], "entry").unwrap();
        assert_eq!(&b[..2], b"MZ");
        let pe = u32_at(&b, 0x3c) as usize;
        assert_eq!(&b[pe..pe + 4], b"PE\0\0");
        assert_eq!(u16_at(&b, pe + 4), coff::IMAGE_FILE_MACHINE_AMD64);
        let opt = pe + 24;
        assert_eq!(u16_at(&b, opt), 0x20b);
        let secs = sections(&b);
        let names: Vec<&str> = secs.iter().map(|s| s.0.as_str()).collect();
        assert_eq!(names, [".text", ".rdata", ".data", ".idata", ".reloc"]);
        // Sections follow each other in memory, page by page, and in the file.
        let headers = u32_at(&b, opt + 60);
        let mut file = headers;
        let mut rva = 0x1000;
        for s in &secs {
            assert_eq!((s.2, s.4), (rva, file), "{}", s.0);
            assert_eq!(s.3, s.1.next_multiple_of(0x200));
            rva += s.1.next_multiple_of(0x1000);
            file += s.3;
        }
        assert_eq!(u32_at(&b, opt + 56), rva, "the size of the image");
        assert_eq!(b.len() as u32, file);
        assert_eq!(u32_at(&b, opt + 16), 0x1000, "the entry");
        assert_eq!(u64_at(&b, opt + 24), IMAGE_BASE);
        // The import directory: one library, its functions in the order the
        // code names them.
        let dir = |n: usize| (u32_at(&b, opt + 112 + 8 * n), u32_at(&b, opt + 116 + 8 * n));
        let (import, size) = dir(1);
        assert_eq!((import, size), (secs[3].2, 40));
        let d = at_rva(&b, import);
        assert_eq!(c_string(at_rva(&b, u32_at(d, 12))), "kernel32.dll");
        assert_eq!(&d[20..40], [0; 20]);
        let (lookup, address) = (u32_at(d, 0), u32_at(d, 16));
        assert_eq!(dir(12), (address, 24));
        for table in [lookup, address] {
            let t = at_rva(&b, table);
            let names: Vec<&str> = (0..2).map(|i| c_string(&at_rva(&b, u64_at(t, 8 * i) as u32)[2..])).collect();
            assert_eq!(names, ["GetStdHandle", "ExitProcess"]);
            assert_eq!(u64_at(t, 16), 0);
        }
        // Each call reaches a jump through the address of its function.
        let text = at_rva(&b, 0x1000);
        for (call, slot) in [(1usize, 0u32), (6, 1)] {
            let thunk =
                (call as i64 + 4 + i32::from_le_bytes(text[call..call + 4].try_into().unwrap()) as i64) as usize;
            assert_eq!(&text[thunk..thunk + 2], [0xff, 0x25]);
            let rel = i32::from_le_bytes(text[thunk + 2..thunk + 6].try_into().unwrap()) as i64;
            assert_eq!(0x1000 + thunk as i64 + 6 + rel, (address + 8 * slot) as i64);
        }
        // The table: absolute addresses, each noted in `.reloc`.
        let table = at_rva(&b, secs[2].2);
        assert_eq!(u64_at(table, 0), IMAGE_BASE + 0x1000);
        assert_eq!(u64_at(table, 8), IMAGE_BASE + secs[1].2 as u64 + 2);
        let thunk = u64_at(table, 16) - IMAGE_BASE;
        assert_eq!(&at_rva(&b, thunk as u32)[..2], [0xff, 0x25]);
        let (reloc, size) = dir(5);
        assert_eq!((reloc, size), (secs[4].2, 16));
        let r = at_rva(&b, reloc);
        assert_eq!((u32_at(r, 0), u32_at(r, 4)), (secs[2].2, 16));
        let entries: Vec<u16> = (0..4).map(|i| u16_at(r, 8 + 2 * i)).collect();
        assert_eq!(entries, [0xa000, 0xa008, 0xa010, 0]);
    }

    #[test]
    fn undefined_symbols_are_refused() {
        let mut obj = sample();
        obj.functions[0].relocs[0].symbol = "CreateFileW".into();
        let e = link_executable(&[obj], "entry").unwrap_err();
        assert!(e.0.contains("undefined symbol: CreateFileW"), "{e}");
        assert!(link_executable(&[sample()], "nowhere").unwrap_err().0.contains("nowhere"));
        // A library that has the function resolves it.
        let mut obj = sample();
        obj.functions[0].relocs[0].symbol = "puts".into();
        let dlls = [
            Dll { name: windows::KERNEL32, functions: &windows::KERNEL32_FUNCTIONS },
            Dll { name: "msvcrt.dll", functions: &["puts", "printf"] },
        ];
        let b = link_executable_with(&[obj], "entry", &dlls).unwrap();
        let pe = u32_at(&b, 0x3c) as usize;
        let import = u32_at(&b, pe + 24 + 120);
        let d = at_rva(&b, import);
        assert_eq!(c_string(at_rva(&b, u32_at(d, 12))), "kernel32.dll");
        assert_eq!(c_string(at_rva(&b, u32_at(d, 32))), "msvcrt.dll");
        assert_eq!(u32_at(d, 40 + 12), 0);
    }

    /// A data object of the tests below.
    fn object(name: &str, writable: bool, align: u32, bytes: &[u8], zeros: u64) -> Data {
        Data {
            name: name.into(),
            linkage: Linkage::Local,
            writable,
            align,
            bytes: bytes.to_vec(),
            zeros,
            section: None,
            relocs: vec![],
        }
    }

    /// The pieces of `.CRT$...` of all the objects come last in `.rdata`,
    /// sorted by the names of their sections, those of the same name in the
    /// order of the objects: the order the C library calls them in.
    #[test]
    fn pieces_of_grouped_sections_are_sorted_by_name() {
        let pointer = |name: &str, section: &str, target: &str| Data {
            section: Some(section.into()),
            relocs: vec![ryvex_ir::Reloc {
                offset: 0,
                symbol: target.into(),
                addend: 0,
                form: ryvex_ir::RelocForm::Abs64,
            }],
            ..object(name, false, 8, &[0; 8], 0)
        };
        let mut first = sample();
        first.data.push(pointer("a", ".CRT$XCU", "entry"));
        first.data.push(object("plain", false, 1, b"x", 0));
        first.data.push(pointer("b", ".CRT$XCA00101", "entry"));
        let second = Object {
            arch: Arch::X86_64,
            os: Os::Windows,
            functions: vec![CompiledFunction {
                name: "other".into(),
                linkage: Linkage::Local,
                code: vec![0xc3],
                relocs: vec![],
                align: 16,
                thumb: false,
            }],
            data: vec![
                pointer("c", ".CRT$XCT00500", "other"),
                pointer("d", ".CRT$XCA00101", "other"),
                pointer("e", ".CRT$XCU", "other"),
            ],
            symbols: Default::default(),
        };
        let b = link_executable(&[first, second], "entry").unwrap();
        let secs = sections(&b);
        let (text, rdata) = (&secs[0], &secs[1]);
        assert_eq!((text.0.as_str(), rdata.0.as_str()), (".text", ".rdata"));
        let table = &at_rva(&b, rdata.2 + rdata.1 - 40)[..40];
        let addresses: Vec<u64> = (0..5).map(|i| u64_at(table, 8 * i) - IMAGE_BASE - text.2 as u64).collect();
        assert_eq!(addresses, [0, 16, 16, 0, 16], "entry, other, other, entry, other");
    }

    #[test]
    fn zeros_in_memory_only_and_relative_addresses() {
        let relative = |offset: u32, symbol: &str, addend: i64| ryvex_ir::Reloc {
            offset,
            symbol: symbol.into(),
            addend,
            form: ryvex_ir::RelocForm::Rel32,
        };
        let mut obj = sample();
        obj.data.push(object("pool", true, 16, &[], 1 << 20));
        obj.data.push(object("mixed", true, 2, &[9, 9], 6));
        obj.data.push(object("last", true, 1, &[5], 0));
        obj.data.push(object("more", true, 8, &[], 8));
        obj.data.push(object("padded", false, 1, &[1], 3));
        obj.data.push(Data {
            section: Some("relative_pointers".into()),
            relocs: vec![relative(0, "pool", 4), relative(4, "text", 0), relative(8, "mixed", 0)],
            ..object("offsets", false, 4, &[0; 12], 0)
        });
        let b = link_executable(&[obj], "entry").unwrap();
        let secs = sections(&b);
        let names: Vec<&str> = secs.iter().map(|s| s.0.as_str()).collect();
        assert_eq!(names, [".text", ".rdata", ".data", ".idata", ".reloc"]);
        // `.data`: the table and `last`, then `mixed`, whose zeros the file
        // does not hold either since only zeros follow them: `pool`, `more`.
        let (rdata, data) = (&secs[1], &secs[2]);
        let (mixed, pool) = (26u32, 48u32);
        assert_eq!((data.1, data.3), (pool + (1 << 20) + 8, 0x200));
        assert_eq!(&at_rva(&b, data.2)[24..28], [5, 0, 9, 9]);
        assert_eq!(secs[3].2, data.2 + data.1.next_multiple_of(0x1000), "what follows is after the zeros");
        assert!(b.len() < 0x2000, "{} bytes", b.len());
        let opt = u32_at(&b, 0x3c) as usize + 24;
        assert_eq!(u32_at(&b, opt + 12), data.1 - 28, "the size of what is not in the file");
        // Read-only zeros are written out.
        assert_eq!(rdata.1, 20);
        assert_eq!(&at_rva(&b, rdata.2)[..8], b"text\x01\0\0\0");
        // Relative addresses: nothing for the loader to move.
        let field = |i: u32| i32::from_le_bytes(at_rva(&b, rdata.2 + 8 + 4 * i)[..4].try_into().unwrap()) as i64;
        let place = |i: u32| (rdata.2 + 8 + 4 * i) as i64;
        assert_eq!(place(0) + field(0), (data.2 + pool + 4) as i64);
        assert_eq!(place(1) + field(1), rdata.2 as i64);
        assert_eq!(place(2) + field(2), (data.2 + mixed) as i64);
        assert_eq!(u32_at(&b, opt + 112 + 8 * 5 + 4), 16, "the three addresses of the table only");
    }

    #[test]
    fn an_image_has_a_largest_size() {
        let mut obj = sample();
        obj.data.push(object("pool", true, 16, &[], 1 << 31));
        let e = link_executable(&[obj], "entry").unwrap_err();
        assert_eq!(e.0, "@pool: the image would be larger than 2 GiB");
        let mut obj = sample();
        obj.data.push(object("pool", true, 16, &[], (1 << 31) - 4096));
        let e = link_executable(&[obj], "entry").unwrap_err();
        assert_eq!(e.0, "the image is larger than 2 GiB");
        let mut obj = sample();
        obj.data.push(object("pool", true, 16, &[], 1 << 30));
        let b = link_executable(&[obj], "entry").unwrap();
        assert!(b.len() < 0x2000, "{} bytes", b.len());
        assert_eq!(sections(&b)[2].1, 32 + (1 << 30));
    }

    #[test]
    fn random_bytes_come_from_another_library() {
        let mut obj = sample();
        obj.functions[0].relocs[0].symbol = "BCryptGenRandom".into();
        let b = link_executable(&[obj], "entry").unwrap();
        let pe = u32_at(&b, 0x3c) as usize;
        let d = at_rva(&b, u32_at(&b, pe + 24 + 120));
        assert_eq!(c_string(at_rva(&b, u32_at(d, 12))), "kernel32.dll");
        assert_eq!(c_string(at_rva(&b, u32_at(d, 32))), "bcrypt.dll");
        assert_eq!(u32_at(d, 40 + 12), 0);
        let name = |table: u32| c_string(&at_rva(&b, u64_at(at_rva(&b, table), 0) as u32)[2..]).to_string();
        assert_eq!(
            (name(u32_at(d, 0)), name(u32_at(d, 20))),
            ("ExitProcess".to_string(), "BCryptGenRandom".to_string())
        );
    }

    /// The functions the loader calls when a thread starts and ends: a table
    /// that starts after the null pointer of `.CRT$XLA`, in the order of the
    /// names of the sections, writable or not, without a hole, and named by
    /// the directory without a thread-local variable too. The writable
    /// pieces of the other sections with a `$` are sorted too.
    #[test]
    fn functions_the_loader_calls() {
        let pointer = |name: &str, section: &str, target: &str, writable, align| Data {
            section: Some(section.into()),
            relocs: vec![ryvex_ir::Reloc {
                offset: 0,
                symbol: target.into(),
                addend: 0,
                form: ryvex_ir::RelocForm::Abs64,
            }],
            ..object(name, writable, align, &[0; 8], 0)
        };
        let piece = |name: &str, section: &str, byte: u8| Data {
            section: Some(section.into()),
            ..object(name, true, 1, &[byte], 0)
        };
        let mut o = sample();
        o.data.push(pointer("d", ".CRT$XLD", "entry", true, 16));
        o.data.push(pointer("u", ".CRT$XCU", "entry", true, 8));
        o.data.push(pointer("c", ".CRT$XLC", "print", false, 32));
        o.data.push(pointer("b", ".CRT$XLB", "entry", true, 8));
        o.data.extend([piece("z", ".mine$z", 3), piece("a", ".mine$a", 1), piece("m", ".mine$m", 2)]);
        let print = CompiledFunction { name: "print".into(), relocs: vec![], ..o.functions[0].clone() };
        o.functions.push(print);
        let variable =
            tls::define(Data { linkage: Linkage::Export, ..object("v", true, 4, &[1, 2, 3, 4], 0) }).unwrap();
        for with_variable in [false, true] {
            let mut o = o.clone();
            if with_variable {
                o.data.push(variable.clone());
            }
            let b = link_executable(&[o], "entry").unwrap();
            let secs = sections(&b);
            assert_eq!(secs.iter().any(|s| s.0 == ".tls"), with_variable);
            let directory = u32_at(&b, 0x3c) as usize + 24 + 112 + 8 * 9;
            assert_eq!(u32_at(&b, directory + 4), 40);
            let d = at_rva(&b, u32_at(&b, directory));
            assert_eq!((u64_at(d, 0) != 0, u64_at(d, 8) != 0), (with_variable, with_variable));
            assert!(u64_at(d, 16) > IMAGE_BASE, "the index");
            let table = at_rva(&b, (u64_at(d, 24) - IMAGE_BASE) as u32);
            let called: Vec<u64> = (0..4).map(|i| u64_at(table, 8 * i)).collect();
            let entry = IMAGE_BASE + secs[0].2 as u64;
            assert_eq!((called[0], called[2], called[3]), (entry, entry, 0));
            assert!(called[1] > entry, "print is not the entry");
            // Above them, the first null pointer, and the constructor.
            let before = at_rva(&b, (u64_at(d, 24) - IMAGE_BASE) as u32 - 16);
            assert_eq!((u64_at(before, 0), u64_at(before, 8)), (entry, 0));
            let data = secs.iter().find(|s| s.0 == ".data").unwrap();
            let data = &at_rva(&b, data.2)[..data.1 as usize];
            assert!(data.windows(3).any(|w| w == [1, 2, 3]), "{data:?}");
        }
    }

    /// The image of thread-local variables: their first values in `.tls`,
    /// the directory that names them and the index, the offsets in the code.
    #[test]
    fn thread_local_variables() {
        let variable = |name: &str, align, bytes: &[u8], zeros| {
            tls::define(Data { linkage: Linkage::Export, ..object(name, true, align, bytes, zeros) }).unwrap()
        };
        let reloc = |offset, kind, symbol: &str, addend| CodeReloc { offset, kind, symbol: symbol.into(), addend };
        let relocs =
            vec![reloc(0, RelocKind::Tls(TlsReloc::WinSecRel), "b", 0), reloc(4, RelocKind::PcRel32, tls::INDEX, -4)];
        let mut o = sample();
        o.functions[0].code = vec![0; 8];
        o.functions[0].relocs = relocs;
        o.functions.truncate(1);
        o.functions[0].name = "entry".into();
        o.data = vec![variable("a", 4, &[1, 2, 3, 4, 5], 0), variable("b", 32, &[], 40)];
        let b = link_executable_with(&[o.clone()], "entry", &[]).unwrap();
        let tls = sections(&b).into_iter().find(|s| s.0 == ".tls").unwrap();
        assert_eq!(tls.1, 32 + 40);
        assert_eq!(at_rva(&b, tls.2)[..8], [1, 2, 3, 4, 5, 0, 0, 0]);
        let pe = u32_at(&b, 0x3c) as usize;
        let directory = pe + 24 + 112 + 8 * 9;
        assert_eq!(u32_at(&b, directory + 4), 40);
        let d = at_rva(&b, u32_at(&b, directory));
        let (start, end, index) = (u64_at(d, 0), u64_at(d, 8), u64_at(d, 16));
        assert_eq!((start, end), (IMAGE_BASE + tls.2 as u64, IMAGE_BASE + (tls.2 + tls.1) as u64));
        // No function to call, no zeros besides, and an alignment of 32.
        assert_eq!((u64_at(d, 24), u32_at(d, 32), u32_at(d, 36)), (0, 0, 6 << 20));
        let entry = u32_at(&b, pe + 24 + 16);
        let code = at_rva(&b, entry);
        assert_eq!(u32_at(code, 0), 32);
        assert_eq!(IMAGE_BASE + entry as u64 + 8 + u32_at(code, 4) as u64, index);
        // The code cannot take the offset of what is not one.
        o.data[1] = object("b", true, 4, &[1; 4], 0);
        let e = link_executable_with(&[o], "entry", &[]).unwrap_err();
        assert!(e.0.contains("b is not a thread-local variable"), "{e:?}");
    }
}
