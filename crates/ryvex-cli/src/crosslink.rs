//! Linking for the Linux of another architecture than this host's: the
//! objects of `ryvex cc`, with the C library of the target, into an
//! executable of fixed address, an executable of position (`-pie`) or a
//! shared library (`-shared`).
//!
//! The system C compiler links for its own architecture only; for another,
//! RYVEX runs a linker itself, as a cross compiler's driver does: `ld.lld`,
//! or the `ld` of the binutils of the target (`TRIPLE-ld`, in the `bin` of
//! the root below or in the path) where ld.lld does not link the target
//! (SPARC64, and the ELFv1 of big-endian PowerPC64) or is missing. The C
//! library of the target, its start files and its dynamic loader are those
//! of a root of its system: `$RYVEX_CROSS_ROOT`, else `/`, laid out as
//! Debian's cross packages install them (`usr/TRIPLE/lib`, the files of GCC
//! in `usr/lib/gcc-cross/TRIPLE/VERSION`), or as its multiarch packages do
//! (`usr/lib/TRIPLE`, `lib/TRIPLE`).
//!
//! Android is linked so on every host ([`link_android`]): by the `ld.lld`
//! of its NDK (else of the path), with the start files, bionic and the
//! compiler's library of the NDK, as its clang links them.
//!
//! FreeBSD too, on every host: by `ld.lld`, with the start files, the C
//! library and the compiler's library (`libgcc.a`, compiler-rt there) of
//! its base system ([`ryvex_codegen::freebsd`]), which the `--sysroot` of
//! the command names, else `$RYVEX_FREEBSD_SYSROOT`; its executables are
//! loaded by `/libexec/ld-elf.so.1`. The start files and the libraries are
//! those clang links there, in the same order as for Linux.

use crate::driver::Output;
use ryvex_codegen::android::{self, Ndk};
use ryvex_codegen::{Abi, Arch, Os, Target, freebsd};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Whether a program for `target` is linked here rather than by the system
/// C compiler: a target of Linux whose architecture is not the host's, or
/// any of Linux on a host that is not Linux; any of Android and FreeBSD.
pub fn applies(target: Target) -> bool {
    target.is_freebsd()
        || target.os == Os::Linux
            && target.arch != Arch::Wasm32
            && (Some(target.arch) != Arch::host() || Os::host() != Some(Os::Linux) || target.is_android())
}

/// The directory of the target's files in Debian's cross packages.
fn triple(target: Target) -> &'static str {
    match target.arch {
        Arch::X86_64 => "x86_64-linux-gnu",
        Arch::Aarch64 => "aarch64-linux-gnu",
        Arch::Riscv64 => "riscv64-linux-gnu",
        Arch::Loongarch64 => "loongarch64-linux-gnu",
        Arch::Ppc64le => "powerpc64le-linux-gnu",
        Arch::Ppc64 => "powerpc64-linux-gnu",
        Arch::Mips64el => "mips64el-linux-gnuabi64",
        Arch::Mips64 => "mips64-linux-gnuabi64",
        Arch::S390x => "s390x-linux-gnu",
        Arch::Sparc64 => "sparc64-linux-gnu",
        Arch::I686 => "i686-linux-gnu",
        Arch::Riscv32 => "riscv32-linux-gnu",
        // The soft-float convention of ARM ([`ryvex_codegen::arm`]): Debian's
        // armel.
        Arch::Armv7 if target.softfp() => "arm-linux-gnueabi",
        Arch::Armv7 => "arm-linux-gnueabihf",
        Arch::Wasm32 => "wasm32",
    }
}

/// The directory of the multiarch packages, where it is not the triple.
fn multiarch(target: Target) -> &'static str {
    match target.arch {
        Arch::I686 => "i386-linux-gnu",
        _ => triple(target),
    }
}

/// The dynamic loader of the C library of the target, as programs name it.
fn interpreter(target: Target) -> &'static str {
    if target.is_freebsd() {
        return freebsd::INTERPRETER;
    }
    match target.arch {
        Arch::X86_64 => "/lib64/ld-linux-x86-64.so.2",
        Arch::Aarch64 => "/lib/ld-linux-aarch64.so.1",
        Arch::Riscv64 => "/lib/ld-linux-riscv64-lp64d.so.1",
        Arch::Loongarch64 => "/lib64/ld-linux-loongarch-lp64d.so.1",
        Arch::Ppc64le => "/lib64/ld64.so.2",
        Arch::Ppc64 if target.abi == Abi::Elfv1 => "/lib64/ld64.so.1",
        Arch::Ppc64 => "/lib64/ld64.so.2",
        Arch::Mips64el | Arch::Mips64 => "/lib64/ld.so.1",
        Arch::S390x => "/lib/ld64.so.1",
        Arch::Sparc64 => "/lib64/ld-linux.so.2",
        Arch::I686 => "/lib/ld-linux.so.2",
        Arch::Riscv32 => "/lib/ld-linux-riscv32-ilp32d.so.1",
        Arch::Armv7 if target.softfp() => "/lib/ld-linux.so.3",
        Arch::Armv7 => "/lib/ld-linux-armhf.so.3",
        Arch::Wasm32 => "",
    }
}

/// A program of the path, or `None`.
fn in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(name)).find(|p| p.is_file())
}

/// The linker for the target, and the directory of the libraries the `ld`
/// of a root needs to run.
fn linker(target: Target, usr: &Path) -> Result<(PathBuf, bool, Option<PathBuf>), String> {
    if target.is_freebsd() {
        // As the clang of FreeBSD links.
        let lld = in_path("ld.lld").ok_or_else(|| format!("linking for {}: no ld.lld in the path", target.name()))?;
        return Ok((lld, true, None));
    }
    let gnu_only = target.arch == Arch::Sparc64 || target.abi == Abi::Elfv1;
    let gnu = format!("{}-ld", triple(target));
    if !gnu_only && let Some(lld) = in_path("ld.lld") {
        return Ok((lld, true, None));
    }
    let own = usr.join("bin").join(&gnu);
    if own.is_file() {
        // Binutils unpacked under the root, with the libraries it was
        // built with.
        let libs = usr.join(format!("lib/{}-linux-gnu", std::env::consts::ARCH));
        return Ok((own, false, libs.is_dir().then_some(libs)));
    }
    if let Some(ld) = in_path(&gnu) {
        return Ok((ld, false, None));
    }
    let what = if gnu_only { gnu } else { format!("ld.lld or {gnu}") };
    Err(format!("linking for {}: no {what} (in the path, or in {})", target.name(), usr.join("bin").display()))
}

/// The newest version of the files of GCC for the target: `crtbegin.o`
/// and libgcc. FreeBSD has its own beside its C library, in `usr/lib`.
fn gcc_dir(usr: &Path, target: Target) -> Option<PathBuf> {
    if target.is_freebsd() {
        return Some(usr.join("lib")).filter(|d| d.join("crtbegin.o").is_file());
    }
    ["gcc-cross", "gcc"].iter().find_map(|kind| {
        let dir = usr.join("lib").join(kind).join(triple(target));
        let mut versions: Vec<PathBuf> = std::fs::read_dir(&dir)
            .ok()?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.join("crtbegin.o").is_file())
            .collect();
        versions.sort_by_key(|p| {
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            name.split('.').map(|n| n.parse::<u32>().unwrap_or(0)).collect::<Vec<_>>()
        });
        versions.pop()
    })
}

/// The options of a C compiler's command line for its linker, as they are
/// given to the linker itself: `-Wl,` and `-Xlinker` taken off, `-rdynamic`
/// and `-pthread` written as the linker reads them; what decides the start
/// files and the libraries (`-static`, `-nostdlib`...) is told apart.
struct Request {
    args: Vec<OsString>,
    statically: bool,
    start_files: bool,
    libraries: bool,
    static_libgcc: bool,
}

fn request(inputs: &[OsString]) -> Request {
    let mut r = Request { args: vec![], statically: false, start_files: true, libraries: true, static_libgcc: false };
    let mut inputs = inputs.iter();
    while let Some(a) = inputs.next() {
        match a.to_str() {
            Some("-static") => r.statically = true,
            Some("-nostdlib") => (r.start_files, r.libraries) = (false, false),
            Some("-nostartfiles") => r.start_files = false,
            Some("-nodefaultlibs") => r.libraries = false,
            Some("-static-libgcc") => r.static_libgcc = true,
            // The C++ library, which C does not link (the toolchain file of
            // the NDK passes it to every link).
            Some("-static-libstdc++") => {}
            Some("-rdynamic") => r.args.push("--export-dynamic".into()),
            Some("-pthread") => r.args.push("-lpthread".into()),
            Some("-Xlinker") => r.args.extend(inputs.next().cloned()),
            Some(wl) if wl.starts_with("-Wl,") => r.args.extend(wl[4..].split(',').map(OsString::from)),
            _ => r.args.push(a.clone()),
        }
    }
    r
}

/// The root of the target's system and the directory of its C library
/// (where `crti.o` is), or why there is none. `sysroot`, that of the
/// command (`--sysroot`), names the base system of FreeBSD.
pub fn c_library(target: Target, sysroot: Option<&Path>) -> Result<(PathBuf, PathBuf), String> {
    if target.is_android() {
        let ndk = Ndk::find(target)?;
        return Ok((ndk.sysroot(), ndk.api_lib_dir()?));
    }
    if target.is_freebsd() {
        let root = match sysroot {
            Some(dir) => dir.to_path_buf(),
            None => freebsd::sysroot(target)?,
        };
        let libdir = root.join("usr/lib");
        if !libdir.join("crt1.o").is_file() {
            return Err(format!(
                "linking for {}: no start files of FreeBSD in {} (the base system of the target: --sysroot, or \
                 RYVEX_FREEBSD_SYSROOT)",
                target.name(),
                libdir.display()
            ));
        }
        return Ok((root, libdir));
    }
    let root = PathBuf::from(std::env::var_os("RYVEX_CROSS_ROOT").unwrap_or_else(|| "/".into()));
    let usr = root.join("usr");
    let candidates = [usr.join(triple(target)).join("lib"), usr.join("lib").join(multiarch(target))];
    match candidates.into_iter().find(|d| d.join("crti.o").is_file()) {
        Some(libdir) => Ok((root, libdir)),
        None => Err(format!(
            "linking for {}: no C library of the target under {} (libc6-dev-*-cross, or RYVEX_CROSS_ROOT \
             naming the root of its system)",
            target.name(),
            root.display()
        )),
    }
}

/// The libatomic of GCC for a target of Linux: the one its `-latomic`
/// finds, beside libgcc or the C library.
fn libatomic(target: Target) -> Result<PathBuf, String> {
    let (root, libdir) = c_library(target, None)?;
    let dirs: Vec<PathBuf> = gcc_dir(&root.join("usr"), target).into_iter().chain([libdir]).collect();
    let files = dirs.iter().flat_map(|d| ["libatomic.so", "libatomic.a"].map(|f| d.join(f)));
    files.into_iter().find(|p| p.is_file()).ok_or_else(|| {
        let shown: Vec<String> = dirs.iter().map(|d| d.display().to_string()).collect();
        shown.join(" or ")
    })
}

/// The options a program needs that calls libatomic (`-latomic`), or what is
/// missing. Android and FreeBSD have its functions in the library of the
/// compiler, which every program is linked with.
pub fn atomic_options(target: Target) -> Result<Vec<String>, String> {
    if target.is_android() || target.is_freebsd() {
        return Ok(vec![]);
    }
    match libatomic(target) {
        Ok(_) => Ok(vec!["-latomic".into()]),
        Err(places) => Err(format!("libatomic for {} is not in {places}", target.name())),
    }
}

/// Links objects, archives and options of the linker (`inputs`, in their
/// order, as a C compiler's command line has them) for `target` into `out`;
/// `sysroot`, the root of the system of the target the command names
/// (FreeBSD's).
pub fn link(
    target: Target,
    output: Output,
    inputs: &[OsString],
    out: &Path,
    sysroot: Option<&Path>,
    verbose: bool,
) -> Result<(), String> {
    if target.is_android() {
        return link_android(target, output, inputs, out, verbose);
    }
    let (root, libdir) = c_library(target, sysroot)?;
    let usr = root.join("usr");
    let (ld, lld, ld_libs) = linker(target, &usr)?;
    let gcc = gcc_dir(&usr, target);
    let r = request(inputs);
    let mut args: Vec<OsString> = vec![format!("--sysroot={}", root.display()).into(), "--eh-frame-hdr".into()];
    if target.is_freebsd() {
        // As the clang of FreeBSD asks.
        if target.arch == Arch::X86_64 {
            args.push("--hash-style=both".into());
        }
        args.push("--enable-new-dtags".into());
    }
    if lld && matches!(target.arch, Arch::Ppc64le | Arch::Ppc64) {
        // The stubs of calls without a TOC in the instructions of POWER9.
        args.push("--no-power10-stubs".into());
    }
    if lld && matches!(target.arch, Arch::Mips64el | Arch::Mips64) {
        // The start files of the C library of MIPS ask for an executable
        // stack, which GNU ld gives without being asked.
        args.extend(["-z".into(), "execstack".into()]);
    }
    let dynamic = !r.statically;
    // On big-endian MIPS64, ld.lld writes in the 8 bytes of an entry of
    // `.got.plt` the address of the PLT in the first 4, as in a file of 32
    // bits: the first call of a function of a library, from code of a fixed
    // address, would go to that address times 2^32 (seen with ld.lld 18 to 21
    // and objects of clang only). The dynamic linker writes the right one
    // there before the program starts when it does not wait for the call. It
    // is said after the options of the command, whose `-z lazy` gives a
    // program that stops at its first call.
    let bound_at_start = lld && dynamic && target.arch == Arch::Mips64;
    match output {
        Output::Shared => args.push("-shared".into()),
        Output::Pie if dynamic => args.push("-pie".into()),
        _ if dynamic => {}
        _ => args.push("-static".into()),
    }
    if dynamic && output != Output::Shared {
        args.extend(["-dynamic-linker".into(), interpreter(target).into()]);
    }
    args.extend(["-o".into(), out.as_os_str().to_owned()]);
    // The start files: those of the C library and of GCC.
    let begin = match (output, dynamic) {
        (Output::Shared | Output::Pie, true) => "crtbeginS.o",
        (_, false) => "crtbeginT.o",
        _ => "crtbegin.o",
    };
    if r.start_files {
        match output {
            Output::Shared => {}
            Output::Pie if dynamic => args.push(libdir.join("Scrt1.o").into()),
            _ => args.push(libdir.join("crt1.o").into()),
        }
        args.push(libdir.join("crti.o").into());
        args.extend(gcc.iter().map(|g| g.join(begin).into()));
    }
    // (Those of FreeBSD are in the directory of its C library.)
    args.extend(gcc.iter().filter(|g| **g != libdir).map(|g| format!("-L{}", g.display()).into()));
    args.push(format!("-L{}", libdir.display()).into());
    args.extend(r.args.iter().cloned());
    if bound_at_start {
        args.extend(["-z".into(), "now".into()]);
    }
    if r.libraries {
        // What RYVEX's code may call of the C library's mathematics, then
        // the C library between two of libgcc, as GCC links them.
        args.push("-lm".into());
        let libgcc: &[&str] = match (gcc.is_some(), dynamic && !r.static_libgcc) {
            (false, _) => &[],
            (true, true) => &["-lgcc", "--push-state", "--as-needed", "-lgcc_s", "--pop-state"],
            (true, false) => &["-lgcc", "-lgcc_eh"],
        };
        if dynamic {
            args.extend(libgcc.iter().map(OsString::from));
            args.push("-lc".into());
            args.extend(libgcc.iter().map(OsString::from));
        } else {
            args.push("--start-group".into());
            args.extend(libgcc.iter().map(OsString::from));
            args.push("-lc".into());
            args.push("--end-group".into());
        }
    }
    if r.start_files {
        let end = if begin == "crtbeginS.o" { "crtendS.o" } else { "crtend.o" };
        args.extend(gcc.iter().map(|g| g.join(end).into()));
        args.push(libdir.join("crtn.o").into());
    }
    run_linker(&ld, &args, ld_libs, out, verbose)
}

/// Runs a linker (with the directory of the libraries it needs, if any).
fn run_linker(ld: &Path, args: &[OsString], libs: Option<PathBuf>, out: &Path, verbose: bool) -> Result<(), String> {
    if verbose {
        let shown: Vec<String> = args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
        eprintln!(" {} {}", ld.display(), shown.join(" "));
    }
    let mut command = std::process::Command::new(ld);
    command.args(args).stdin(std::process::Stdio::null());
    if let Some(libs) = libs {
        command.env("LD_LIBRARY_PATH", libs);
    }
    let status = command.status().map_err(|e| format!("cannot run {}: {e}", ld.display()))?;
    if status.success() { Ok(()) } else { Err(format!("{} failed to link {}", ld.display(), out.display())) }
}

/// Links for Android, as the clang of the NDK does: an executable of
/// position loaded by `/system/bin/linker64` (Android loads no other kind
/// with a dynamic linker), linked against the `libc.so` of the API level
/// of the target, with `crtbegin_dynamic.o` and `crtend_android.o`; with
/// `-static` an executable of fixed address with `libc.a` and
/// `crtbegin_static.o` (one that runs on Linux as well); or a shared
/// library (`crtbegin_so.o`, `crtend_so.o`). The compiler's library of the
/// NDK (`libclang_rt.builtins`) and its `libunwind.a` come with bionic;
/// `-lm` too, which RYVEX's code may call. Pages of 16 KiB on the 64-bit
/// architectures, as Android 15 asks of programs; of 4 KiB on ARMv7 and
/// i686, as there ([`android::max_page_size`]).
pub fn link_android(
    target: Target,
    output: Output,
    inputs: &[OsString],
    out: &Path,
    verbose: bool,
) -> Result<(), String> {
    let ndk = Ndk::find(target)?;
    let api_dir = ndk.api_lib_dir()?;
    let arch_dir = ndk.arch_lib_dir();
    let ld = Some(ndk.linker()).filter(|p| p.is_file()).or_else(|| in_path("ld.lld")).ok_or_else(|| {
        format!("linking for {}: no ld.lld in the NDK ({}) or in the path", target.name(), ndk.linker().display())
    })?;
    // bionic has its threads in libc: -pthread asks for nothing more.
    let inputs: Vec<OsString> = inputs.iter().filter(|a| a.to_str() != Some("-pthread")).cloned().collect();
    let r = request(&inputs);
    let mut args: Vec<OsString> = vec![format!("--sysroot={}", ndk.sysroot().display()).into()];
    if target.arch == Arch::Aarch64 {
        args.push("--fix-cortex-a53-843419".into());
    }
    for a in ["-z", "now", "-z", "relro"] {
        args.push(a.into());
    }
    if let Some(size) = android::max_page_size(target.arch) {
        args.extend(["-z".into(), format!("max-page-size={size}").into()]);
    }
    // As clang links for ARMv7 Android: no read-only segment of its own
    // (the loader of older Androids wants none), no local temporary
    // symbols.
    if target.arch == Arch::Armv7 {
        args.extend(["--no-rosegment".into(), "-X".into()]);
    }
    for a in ["--hash-style=both", "--eh-frame-hdr"] {
        args.push(a.into());
    }
    let dynamic = !r.statically;
    match output {
        Output::Shared => args.push("-shared".into()),
        _ if dynamic => {
            args.extend(["-pie".into(), "-dynamic-linker".into(), android::interpreter(target.arch).into()])
        }
        _ => args.push("-static".into()),
    }
    args.extend(["-o".into(), out.as_os_str().to_owned()]);
    let (begin, end) = match (output, dynamic) {
        (Output::Shared, _) => (api_dir.join("crtbegin_so.o"), api_dir.join("crtend_so.o")),
        (_, true) => (api_dir.join("crtbegin_dynamic.o"), api_dir.join("crtend_android.o")),
        (_, false) => (arch_dir.join("crtbegin_static.o"), api_dir.join("crtend_android.o")),
    };
    if r.start_files {
        args.push(begin.into());
    }
    args.extend(ndk.unwind_dir().map(|d| format!("-L{}", d.display()).into()));
    args.push(format!("-L{}", api_dir.display()).into());
    args.push(format!("-L{}", arch_dir.display()).into());
    args.extend(r.args.iter().cloned());
    if r.libraries {
        let builtins: Vec<OsString> = ndk.builtins().into_iter().map(OsString::from).collect();
        let unwind: Vec<OsString> =
            ndk.unwind_dir().is_some().then(|| OsString::from("-l:libunwind.a")).into_iter().collect();
        args.push("-lm".into());
        if dynamic {
            for _ in 0..2 {
                args.extend(builtins.iter().cloned());
                args.extend(unwind.iter().cloned());
                args.extend(["-ldl".into(), "-lc".into()]);
            }
        } else {
            args.push("--start-group".into());
            args.extend(builtins.iter().cloned());
            args.extend(unwind.iter().cloned());
            args.extend(["-lc".into(), "--end-group".into()]);
        }
    }
    if r.start_files {
        args.push(end.into());
    }
    run_linker(&ld, &args, None, out, verbose)
}

/// [`link`], for objects in memory and options of the linker.
pub fn link_objects(
    target: Target,
    output: Output,
    objects: &[Vec<u8>],
    options: &[String],
    out: &Path,
    sysroot: Option<&Path>,
) -> Result<(), String> {
    let _careful = ryvex_cache::interrupt::Careful::new();
    let dir = std::env::temp_dir().join(format!("ryvex-ld-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let result = (|| {
        let mut inputs: Vec<OsString> = vec![];
        for (i, bytes) in objects.iter().enumerate() {
            let path = dir.join(format!("{i}.o"));
            std::fs::write(&path, bytes).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
            inputs.push(path.into());
        }
        inputs.extend(options.iter().map(OsString::from));
        link(target, output, &inputs, out, sysroot, false)
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_options_of_a_compiler_for_its_linker() {
        let args: Vec<OsString> = [
            "a.o",
            "-Wl,--gc-sections,-z,now",
            "-Xlinker",
            "-Map=m",
            "-rdynamic",
            "-lz",
            "-static-libstdc++",
            "-static",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        let r = request(&args);
        let want = ["a.o", "--gc-sections", "-z", "now", "-Map=m", "--export-dynamic", "-lz"];
        assert_eq!(r.args, want.map(OsString::from));
        assert!(r.statically && r.start_files && r.libraries);
        let r = request(&["-nostdlib".into()]);
        assert!(!r.start_files && !r.libraries);
    }

    #[test]
    fn which_targets_are_linked_here() {
        assert!(!applies(Target::new(Arch::Aarch64, Os::Macos)));
        assert!(!applies(Target::new(Arch::Wasm32, Os::Linux)));
        if Os::host() == Some(Os::Linux) {
            let other = if Arch::host() == Some(Arch::Riscv32) { Arch::I686 } else { Arch::Riscv32 };
            assert!(applies(Target::new(other, Os::Linux)));
            assert!(Arch::host().is_none_or(|a| !applies(Target::new(a, Os::Linux))));
        }
        assert_eq!(interpreter(Target::PPC64_ELFV1), "/lib64/ld64.so.1");
        // Android, whatever the host.
        assert!(applies(Target::android(Arch::Aarch64, 21)));
        assert!(applies(Target::android(Arch::X86_64, 0)));
        assert_eq!(multiarch(Target::new(Arch::I686, Os::Linux)), "i386-linux-gnu");
        // FreeBSD, whatever the host: its base system and `ld.lld`.
        assert!(applies(Target::freebsd(Arch::X86_64, 15)));
        assert!(applies(Target::freebsd(Arch::Aarch64, 0)));
        assert_eq!(interpreter(Target::freebsd(Arch::X86_64, 15)), "/libexec/ld-elf.so.1");
    }
}
