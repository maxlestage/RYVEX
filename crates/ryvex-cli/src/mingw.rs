//! Linking for Windows with the conventions of MinGW-w64, by RYVEX itself
//! ([`ryvex_codegen::mingw`]): the objects of RYVEX, and those, the
//! archives and the libraries of a command, with the start files, the C++
//! library, the libraries of mingw-w64 and of the compiler of a MinGW-w64
//! toolchain ([`Sysroot`]), in the order clang's driver gives them to its
//! linker, statically (as `clang++ -static`): the executable needs the DLLs
//! of Windows only.
//!
//! The toolchain is the one under the root `--mingw ROOT` names, else
//! under `$RYVEX_CROSS_ROOT/usr`, else `/usr` (as Debian's
//! `mingw-w64-x86-64-dev` and `g++-mingw-w64-x86-64-win32` install it, or
//! MSYS2's `clang64` and `clangarm64` unpacked there).
//!
//! The options of a link that `ryvex cc` passes on are read as GCC's driver
//! for MinGW reads them: objects and archives, `-lNAME`, `-LDIR`,
//! `-nostdlib`, `-nostartfiles`, `-nodefaultlibs`; `-Wl,--stack,SIZE` and
//! `-Wl,-e,SYMBOL` (or `--entry`) are honoured; `-static`, `-s` and the
//! options of the image it has already (`--nxcompat`, `--dynamicbase`,
//! `--high-entropy-va`, `--gc-sections`...) change nothing; any other is
//! refused with its name.

use ryvex_codegen::Arch;
use ryvex_codegen::mingw::sysroot::Sysroot;
use std::path::{Path, PathBuf};

/// A piece of a link, in the order of the command: an object of RYVEX in
/// memory, or an argument for the linker (a file, `-lNAME`, `-Wl,...`).
pub enum Piece {
    Object { name: String, bytes: Vec<u8> },
    Arg(String),
}

/// What a link is asked.
pub struct Request<'a> {
    pub arch: Arch,
    /// `--mingw ROOT`.
    pub root: Option<&'a Path>,
    /// Whether the C++ library is linked (`clang++` rather than `clang`).
    pub cxx: bool,
    pub out: &'a Path,
    /// `-v`: the files linked, in their order.
    pub verbose: bool,
}

/// An input of the link once the options are read.
enum File {
    Memory(String, Vec<u8>),
    Path(PathBuf),
    Library(String),
}

/// The options of GNU ld (after `-Wl,`) that change nothing in what RYVEX
/// links: the image is already so, or nothing in it would differ.
const NO_EFFECT: &[&str] = &[
    "-s",
    "-S",
    "--strip-all",
    "--strip-debug",
    "--gc-sections",
    "--no-gc-sections",
    "-O0",
    "-O1",
    "-O2",
    "--as-needed",
    "--no-as-needed",
    "-Bstatic",
    "-Bdynamic",
    "--start-group",
    "--end-group",
    "--nxcompat",
    "--dynamicbase",
    "--high-entropy-va",
    "--large-address-aware",
    "--tsaware",
    "--enable-auto-image-base",
    "--disable-auto-image-base",
    "--enable-auto-import",
    "--enable-runtime-pseudo-reloc",
    "--no-insert-timestamp",
    "--insert-timestamp",
];

/// Links: the executable written at `request.out`; the toolchain it was
/// linked with.
pub fn link(request: &Request, pieces: Vec<Piece>) -> Result<Sysroot, String> {
    let mut files = vec![];
    let mut dirs: Vec<PathBuf> = vec![];
    let (mut start_files, mut libraries) = (true, true);
    let mut options = ryvex_codegen::mingw::Options::default();
    let mut pieces = pieces.into_iter();
    // The options of the linker, those of `-Wl,` and `-Xlinker` one by
    // one: read once the others are (the order of the libraries does not
    // matter to RYVEX's linker).
    let mut linker_options: Vec<String> = vec![];
    while let Some(piece) = pieces.next() {
        let a = match piece {
            Piece::Object { name, bytes } => {
                files.push(File::Memory(name, bytes));
                continue;
            }
            Piece::Arg(a) => a,
        };
        match a.as_str() {
            "-nostdlib" => (start_files, libraries) = (false, false),
            "-nostartfiles" => start_files = false,
            "-nodefaultlibs" => libraries = false,
            "-static" | "-s" | "-static-libgcc" | "-static-libstdc++" => {}
            "-pthread" => files.push(File::Library("pthread".into())),
            "-Xlinker" => match pieces.next() {
                Some(Piece::Arg(v)) => linker_options.push(v),
                _ => return Err("-Xlinker needs a value".into()),
            },
            "-e" => match pieces.next() {
                Some(Piece::Arg(v)) => options.entry = v,
                _ => return Err("-e needs a symbol".into()),
            },
            _ if a.starts_with("-Wl,") => linker_options.extend(a[4..].split(',').map(String::from)),
            _ if a.starts_with("-l") => files.push(File::Library(a[2..].to_string())),
            _ if a.starts_with("-L") => dirs.push(PathBuf::from(&a[2..])),
            _ if a.starts_with('-') => {
                return Err(format!("{a}: not an option RYVEX's linker for MinGW reads"));
            }
            _ => files.push(File::Path(PathBuf::from(a))),
        }
    }
    let mut given = linker_options.into_iter();
    while let Some(o) = given.next() {
        let mut value = |name: &str| given.next().ok_or_else(|| format!("-Wl,{name} needs a value"));
        match o.as_str() {
            _ if NO_EFFECT.contains(&o.as_str()) => {}
            "--stack" => options.stack_reserve = size(&value("--stack")?)?,
            _ if o.starts_with("--stack=") => options.stack_reserve = size(&o["--stack=".len()..])?,
            "-e" | "--entry" => options.entry = value(&o)?,
            _ if o.starts_with("--entry=") => options.entry = o["--entry=".len()..].to_string(),
            "-L" => dirs.push(PathBuf::from(value("-L")?)),
            _ if o.starts_with("-L") => dirs.push(PathBuf::from(&o[2..])),
            _ if o.starts_with("-l") => files.push(File::Library(o[2..].to_string())),
            _ if o.starts_with('-') => {
                return Err(format!("-Wl,{o}: not an option RYVEX's linker for MinGW reads"));
            }
            _ => files.push(File::Path(PathBuf::from(o))),
        }
    }
    let sysroot = Sysroot::find(request.arch, request.root)?;
    // The inputs, the libraries found.
    let mut inputs: Vec<(String, Vec<u8>)> = vec![];
    let read = |p: &Path| std::fs::read(p).map_err(|e| format!("cannot read {}: {e}", p.display()));
    let add_path = |inputs: &mut Vec<(String, Vec<u8>)>, p: &Path| -> Result<(), String> {
        inputs.push((p.display().to_string(), read(p)?));
        Ok(())
    };
    if start_files {
        for f in sysroot.start_files() {
            add_path(&mut inputs, &f)?;
        }
    }
    for f in files {
        match f {
            File::Memory(name, bytes) => inputs.push((name, bytes)),
            File::Path(p) => add_path(&mut inputs, &p)?,
            File::Library(name) => {
                let found = sysroot.library(&name, &dirs).ok_or_else(|| {
                    let searched: Vec<String> =
                        sysroot.search_dirs(&dirs).iter().map(|d| d.display().to_string()).collect();
                    format!("cannot find -l{name} (in {})", searched.join(", "))
                })?;
                add_path(&mut inputs, &found)?;
            }
        }
    }
    if libraries {
        if request.cxx {
            add_path(&mut inputs, &sysroot.cxx()?)?;
        }
        for f in sysroot.libraries()? {
            add_path(&mut inputs, &f)?;
        }
    }
    if start_files {
        add_path(&mut inputs, &sysroot.end_file())?;
    }
    if request.verbose {
        let names: Vec<&str> = inputs.iter().map(|(n, _)| n.as_str()).collect();
        eprintln!(" RYVEX's linker for MinGW -o {} {}", request.out.display(), names.join(" "));
    }
    let given: Vec<ryvex_codegen::mingw::Input> =
        inputs.iter().map(|(name, bytes)| ryvex_codegen::mingw::Input { name, bytes }).collect();
    let linked = ryvex_codegen::mingw::link(&given, &options).map_err(|e| e.0)?;
    let out = request.out;
    std::fs::write(out, &linked.image).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    use std::os::unix::fs::PermissionsExt;
    // Not the mode of a device (`-o /dev/null`).
    if std::fs::symlink_metadata(out).is_ok_and(|m| m.is_file()) {
        let _ = std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o755));
    }
    Ok(sysroot)
}

/// A size of GNU ld: decimal, or hexadecimal after `0x`.
fn size(s: &str) -> Result<u64, String> {
    let parsed = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => s.parse(),
    };
    parsed.map_err(|_| format!("--stack {s}: a size is expected"))
}

/// How the program was linked, for the message of a command.
pub fn described(sysroot: &Sysroot) -> String {
    format!("RYVEX, with the MinGW-w64 of {}", sysroot.root.display())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_of_gnu_ld() {
        assert_eq!(size("8388608"), Ok(8 << 20));
        assert_eq!(size("0x200000"), Ok(2 << 20));
        assert!(size("8M").is_err());
    }

    #[test]
    fn unknown_options_are_refused_with_their_name() {
        let out = std::env::temp_dir().join(format!("ryvex-mingw-refused-{}.exe", std::process::id()));
        let request = Request { arch: Arch::X86_64, root: None, cxx: false, out: &out, verbose: false };
        for (arg, said) in [
            ("-Wl,--whole-archive", "-Wl,--whole-archive: not an option"),
            ("-rdynamic", "-rdynamic: not an option"),
            ("-Wl,--stack", "-Wl,--stack needs a value"),
            ("-Wl,--stack,8M", "--stack 8M: a size is expected"),
        ] {
            let e = link(&request, vec![Piece::Arg(arg.into())]).map(|_| ()).unwrap_err();
            assert!(e.contains(said), "{arg}: {e}");
        }
        assert!(!out.exists());
    }
}
