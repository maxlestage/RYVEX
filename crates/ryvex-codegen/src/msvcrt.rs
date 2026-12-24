//! The C library of the Windows programs RYVEX links: `msvcrt.dll`.
//!
//! Windows has several C libraries. `msvcrt.dll` is the one every version of
//! the system has had in its own directory since Windows 2000, so a program
//! that imports it needs nothing installed with it; and it exports the
//! functions of the C library under their own names (`printf`, `malloc`,
//! `qsort`). The newer `ucrtbase.dll` does not: its `printf` only exists as
//! code in the headers of its SDK, over `__stdio_common_vfprintf`, and a
//! program compiled without those headers cannot call it by name.
//!
//! What that choice costs: `msvcrt.dll` is the library of C89 and of a part
//! of C99. It has no `snprintf` (`_snprintf`, which does not always end the
//! text, and `vsnprintf` are there), no `strtoll` (`_strtoi64`), no `round`,
//! `trunc`, `lround`, `fmin`, `cbrt`, `log2`; and its `printf` is the one of
//! the version of the system: the old ones know `%I64d` but neither `%lld`
//! nor `%zu`. A program that needs a function another library has takes it
//! from that library (`ucrtbase.dll` has the functions of `<math.h>`).
//!
//! [`functions`] and [`variables`] are what the library exports with names
//! that are C identifiers, on x86-64. A linker needs the list: an import is
//! bound to one library by name when the program is loaded, and a name the
//! library does not have stops the loading. A symbol that is in neither list
//! is refused when the program is linked, which is when the mistake can be
//! told.
//!
//! The entry of a program ([`add_start`]) does what the entry of a C
//! library's own start-up code does, reduced to what a C program needs: it
//! asks the library for two digits in the exponents `printf` writes, as C
//! wants (it writes three unless told: `1.5e+000`), then for the arguments
//! of the program (`__getmainargs`), calls `main`, and leaves with `exit`,
//! which runs the functions `atexit` was given and writes what the streams
//! still hold.
//!
//! A program with constructors or destructors (`__attribute__((constructor))`
//! of C, `llvm.global_ctors` of LLVM IR) has their addresses in the pieces
//! of `.CRT$XC...` and `.CRT$XT...` ([`coff::structor_section`]), which the
//! linker sorts by name. The entry of such a program does with them what
//! the start-up code of the C library of Microsoft does: it puts marks
//! before and after each table (`.CRT$XCA` and `.CRT$XCZ`, `.CRT$XTA` and
//! `.CRT$XTZ`), gives `atexit` a function that calls the destructors before
//! anything else is given it, so that they run after the functions given
//! later, then calls the constructors (`_initterm`, which skips the null
//! addresses of the marks), then `main`.

use crate::{Error, Object, Result, coff, pe, windows};
use ryvex_ir::{Linkage, Module, Type, parse};

/// The name of the library.
pub const DLL: &str = "msvcrt.dll";

/// The name of the entry [`add_start`] adds to a module.
pub const START: &str = "__ryvex_start";

/// The marks [`add_tables`] puts around the tables of constructors and
/// destructors: the name of each, and its section.
const MARKS: [(&str, &str); 4] = [
    ("__ryvex_xc_a", ".CRT$XCA"),
    ("__ryvex_xc_z", ".CRT$XCZ"),
    ("__ryvex_xt_a", ".CRT$XTA"),
    ("__ryvex_xt_z", ".CRT$XTZ"),
];

/// The function [`add_tables`] adds, which calls the destructors.
const TERMINATORS: &str = "__ryvex_terminators";

/// Whether a module has constructors or destructors: addresses in the
/// sections the C library of Windows reads them from.
pub fn has_structors(m: &Module) -> bool {
    m.data.iter().any(|d| d.section.as_deref().is_some_and(coff::is_structor_section))
}

/// Puts the marks around the tables of constructors and destructors in a
/// module, and the function that calls the destructors: the entry
/// [`add_start`] then adds to that module calls them, those of every object
/// linked with it. [`add_start`] does it itself when the module has
/// constructors or destructors; a program of several objects calls this
/// for the module of `main` when another one has them. Done once.
pub fn add_tables(m: &mut Module) -> Result<()> {
    if m.data.iter().any(|d| d.name == MARKS[0].0) {
        return Ok(());
    }
    for (name, section) in MARKS {
        m.data.push(ryvex_ir::Data {
            name: name.into(),
            linkage: Linkage::Local,
            writable: false,
            align: 8,
            bytes: vec![0; 8],
            zeros: 0,
            section: Some(section.into()),
            relocs: vec![],
        });
    }
    let text = format!(
        "fn @{TERMINATORS}() {{\nb0:\n  v0:ptr = addr @{}\n  v1:ptr = addr @{}\n  call @_initterm(v0, v1)\n  ret\n}}\n",
        MARKS[2].0, MARKS[3].0
    );
    let f = parse::function(&text).map_err(|e| Error(format!("the destructors of the program: {e}")))?;
    m.functions.push(f);
    Ok(())
}

/// The functions `msvcrt.dll` exports.
pub fn functions() -> impl Iterator<Item = &'static str> {
    FUNCTIONS.split_ascii_whitespace()
}

/// The variables `msvcrt.dll` exports.
pub fn variables() -> impl Iterator<Item = &'static str> {
    VARIABLES.split_ascii_whitespace()
}

/// Whether `msvcrt.dll` exports the function `name`.
pub fn has_function(name: &str) -> bool {
    functions().any(|f| f == name)
}

/// Whether `msvcrt.dll` exports the variable `name`. A program reaches such
/// a variable through the address the loader writes for it (`__imp_name`,
/// what `__declspec(dllimport)` makes a C compiler use), never by its name
/// alone: its address is not known when the program is linked.
pub fn has_variable(name: &str) -> bool {
    variables().any(|v| v == name)
}

/// Adds the entry of a C program to a module that defines `main`, with the
/// parameters `main` has there: none, `(argc, argv)` or `(argc, argv, envp)`.
pub fn add_start(m: &mut Module) -> Result<()> {
    let main = m.function("main").ok_or_else(|| Error("no main function".into()))?;
    let arguments = match main.params.as_slice() {
        [] => "",
        [Type::I32, Type::Ptr] => "v8, v9",
        [Type::I32, Type::Ptr, Type::Ptr] => "v8, v9, v10",
        _ => return Err(Error("main takes no parameter, (int, char **) or (int, char **, char **)".into())),
    };
    let call = match main.ret {
        None => format!("  call @main({arguments})\n  v11:i32 = iconst 0"),
        Some(Type::I32) => format!("  v11:i32 = call @main({arguments})"),
        Some(_) => return Err(Error("main returns int or nothing".into())),
    };
    if has_structors(m) {
        add_tables(m)?;
    }
    // The destructors after what `atexit` is given later; the constructors.
    let structors = if m.data.iter().any(|d| d.name == MARKS[0].0) {
        format!(
            "  v14:ptr = addr @{TERMINATORS}\n  v15:i32 = call @atexit(v14)\n  v16:ptr = addr @{}\n  \
             v17:ptr = addr @{}\n  call @_initterm(v16, v17)\n",
            MARKS[0].0, MARKS[1].0
        )
    } else {
        String::new()
    };
    // `_set_output_format(1)` is `_TWO_DIGIT_EXPONENT`. The last argument of
    // `__getmainargs` is a structure of one `int`: the mode in which files
    // are opened, 0 for the one the library has.
    let text = format!(
        r#"
fn @{START}() {{
b0:
  v0:ptr = slot 4, 4
  v1:ptr = slot 8, 8
  v2:ptr = slot 8, 8
  v3:ptr = slot 4, 4
  v4:i32 = iconst 0
  store v4, v0
  store v4, v3
  v5:i64 = iconst 0
  v6:ptr = bitcast v5
  store v6, v1
  store v6, v2
  v12:i32 = iconst 1
  v13:i32 = call @_set_output_format(v12)
  v7:i32 = call @__getmainargs(v0, v1, v2, v4, v3)
{structors}  v8:i32 = load v0
  v9:ptr = load v1
  v10:ptr = load v2
{call}
  call @exit(v11)
  trap
}}
"#
    );
    let mut f = parse::function(&text).map_err(|e| Error(format!("the entry of the program: {e}")))?;
    f.linkage = Linkage::Export;
    m.functions.push(f);
    Ok(())
}

/// Whether a function is one of those `<complex.h>` of `ryvex-c` declares
/// for Windows and does not define: the trigonometric and hyperbolic ones and
/// their inverses.
pub fn complex_of_mingw(name: &str) -> bool {
    let name = name.strip_suffix('f').unwrap_or(name);
    let name = name.strip_suffix('h').unwrap_or(name);
    ["csin", "ccos", "ctan", "casin", "cacos", "catan"].contains(&name)
}

/// Links the object of a C program, compiled with the entry [`add_start`]
/// adds, into a Windows executable: the symbols the object does not define
/// are imported from `msvcrt.dll`, or from `libraries` when one of them
/// names the symbol, and `kernel32.dll`. A symbol none of them has is an
/// error here, not when the program is loaded, unless it is one that may be
/// absent; so is a variable of the
/// library the program names directly, not through the address the loader
/// writes for it (`__imp_name`, what `__declspec(dllimport)` reads).
pub fn link_program(obj: Object, libraries: &[pe::Dll]) -> Result<Vec<u8>> {
    let mut defined: std::collections::HashSet<&str> =
        obj.functions.iter().map(|f| f.name.as_str()).chain(obj.data.iter().map(|d| d.name.as_str())).collect();
    defined.extend(obj.symbols.aliases.iter().map(|a| a.name.as_str()));
    let code = obj.functions.iter().flat_map(|f| &f.relocs).map(|r| r.symbol.as_str());
    let data = obj.data.iter().flat_map(|d| &d.relocs).map(|r| r.symbol.as_str());
    // The linker defines the index of the thread-local variables.
    defined.insert(crate::tls::INDEX);
    for symbol in code.chain(data).filter(|s| !defined.contains(s)) {
        let (name, through_address) = match symbol.strip_prefix("__imp_") {
            Some(name) => (name, true),
            None => (symbol, false),
        };
        let given = libraries.iter().any(|l| l.functions.contains(&name));
        if given || has_function(name) || windows::KERNEL32_FUNCTIONS.contains(&name) {
            continue;
        }
        if !has_variable(name) {
            // The address of one the program does not need is null.
            if obj.may_be_absent(symbol) {
                continue;
            }
            let mingw = if complex_of_mingw(name) {
                ", which has no function on complex numbers; the libraries of MinGW-w64 do (ryvex cc --mingw ROOT)"
            } else {
                ""
            };
            return Err(Error(format!("undefined symbol {name}: {DLL} does not have it{mingw}")));
        }
        if !through_address {
            return Err(Error(format!(
                "{name} is a variable of {DLL}: it must be declared with __declspec(dllimport)"
            )));
        }
    }
    let exports: Vec<&str> = functions().chain(variables()).collect();
    let mut dlls = libraries.to_vec();
    dlls.push(pe::Dll { name: DLL, functions: &exports });
    dlls.push(pe::Dll { name: windows::KERNEL32, functions: &windows::KERNEL32_FUNCTIONS });
    pe::link_executable_with(&[obj], START, &dlls)
}

/// The functions `msvcrt.dll` exports, in the order of their bytes.
const FUNCTIONS: &str = "\
    _CxxThrowException _Getdays _Getmonths _Gettnames _Strftime _XcptFilter __C_specific_handler __CppXcptFilter __CxxDetectRethrow \
    __CxxExceptionFilter __CxxFrameHandler __CxxFrameHandler2 __CxxFrameHandler3 __CxxQueryExceptionSize \
    __CxxRegisterExceptionObject __CxxUnregisterExceptionObject __DestructExceptionObject __RTCastToVoid \
    __RTDynamicCast __RTtypeid __STRINGTOLD ___lc_codepage_func ___lc_collate_cp_func ___lc_handle_func \
    ___mb_cur_max_func ___setlc_active_func ___unguarded_readlc_active_add_func __crtCompareStringA \
    __crtCompareStringW __crtGetLocaleInfoW __crtGetStringTypeW __crtLCMapStringA __crtLCMapStringW __daylight \
    __dllonexit __doserrno __dstbias __fpecode __get_app_type __getmainargs __iob_func __isascii __iscsym __iscsymf \
    __lc_collate __lconv_init __pctype_func __pwctype_func __pxcptinfoptrs __set_app_type __setusermatherr __strncnt \
    __toascii __unDName __unDNameEx __uncaught_exception __wcserror __wcserror_s __wgetmainargs \
    _abnormal_termination _abs64 _access _access_s _aligned_free _aligned_malloc _aligned_offset_malloc \
    _aligned_offset_realloc _aligned_realloc _amsg_exit _assert _atodbl _atodbl_l _atof_l _atoflt_l _atoi64 \
    _atoi64_l _atoi_l _atol_l _atoldbl _atoldbl_l _beep _beginthread _beginthreadex _c_exit _cabs _callnewh _cexit \
    _cgets _chdir _chdrive _chgsign _chgsignf _chmod _chsize _chsize_s _clearfp _close _commit _control87 _controlfp \
    _controlfp_s _copysign _copysignf _cprintf _cprintf_l _cputs _cputws _creat _create_locale _cscanf _cscanf_l \
    _cscanf_s _cscanf_s_l _ctime32 _ctime32_s _ctime64 _ctime64_s _cwait _cwprintf _cwprintf_l _cwscanf _cwscanf_l \
    _cwscanf_s _cwscanf_s_l _difftime32 _difftime64 _dup _dup2 _ecvt _ecvt_s _endthread _endthreadex _eof _errno \
    _execl _execle _execlp _execlpe _execv _execve _execvp _execvpe _exit _expand _fcloseall _fcvt _fcvt_s _fdopen \
    _fgetchar _fgetwchar _filbuf _filelength _filelengthi64 _fileno _findclose _findfirst _findfirst32 _findfirst64 \
    _findfirst64i32 _findfirsti64 _findnext _findnext32 _findnext64 _findnext64i32 _findnexti64 _finite _finitef \
    _flsbuf _flushall _fpclass _fpclassf _fpieee_flt _fpreset _fprintf_l _fprintf_p _fprintf_p_l _fprintf_s_l \
    _fputchar _fputwchar _free_locale _fscanf_l _fscanf_s_l _fseeki64 _fsopen _fstat _fstat64 _fstati64 _ftelli64 \
    _ftime _ftime32 _ftime32_s _ftime64 _ftime64_s _fullpath _futime _futime32 _futime64 _fwprintf_l _fwprintf_p \
    _fwprintf_p_l _fwprintf_s_l _fwscanf_l _fwscanf_s_l _gcvt _gcvt_s _get_current_locale _get_doserrno _get_environ \
    _get_errno _get_fmode _get_heap_handle _get_osfhandle _get_osplatform _get_osver _get_output_format _get_pgmptr \
    _get_sbh_threshold _get_terminate _get_tzname _get_unexpected _get_wenviron _get_winmajor _get_winminor \
    _get_wpgmptr _getch _getche _getcwd _getdcwd _getdiskfree _getdllprocaddr _getdrive _getmaxstdio _getmbcp \
    _getpid _getsystime _getw _getwch _getwche _getws _gmtime32 _gmtime32_s _gmtime64 _gmtime64_s _heapadd _heapchk \
    _heapmin _heapset _heapused _heapwalk _hypot _hypotf _i64toa _i64toa_s _i64tow _i64tow_s _initterm _initterm_e \
    _invalid_parameter _isalnum_l _isalpha_l _isatty _iscntrl_l _isctype _isctype_l _isdigit_l _isgraph_l \
    _isleadbyte_l _islower_l _ismbbalnum _ismbbalpha _ismbbgraph _ismbbkalnum _ismbbkana _ismbbkana_l _ismbbkprint \
    _ismbbkpunct _ismbblead _ismbblead_l _ismbbprint _ismbbpunct _ismbbtrail _ismbbtrail_l _ismbcalnum _ismbcalnum_l \
    _ismbcalpha _ismbcalpha_l _ismbcdigit _ismbcdigit_l _ismbcgraph _ismbcgraph_l _ismbchira _ismbchira_l _ismbckata \
    _ismbckata_l _ismbcl0 _ismbcl0_l _ismbcl1 _ismbcl1_l _ismbcl2 _ismbcl2_l _ismbclegal _ismbclegal_l _ismbclower \
    _ismbclower_l _ismbcprint _ismbcprint_l _ismbcpunct _ismbcpunct_l _ismbcspace _ismbcspace_l _ismbcsymbol \
    _ismbcsymbol_l _ismbcupper _ismbcupper_l _ismbslead _ismbslead_l _ismbstrail _ismbstrail_l _isnan _isnanf \
    _isprint_l _isspace_l _isupper_l _iswalnum_l _iswalpha_l _iswcntrl_l _iswctype_l _iswdigit_l _iswgraph_l \
    _iswlower_l _iswprint_l _iswpunct_l _iswspace_l _iswupper_l _iswxdigit_l _isxdigit_l _itoa _itoa_s _itow _itow_s \
    _j0 _j1 _jn _kbhit _lfind _lfind_s _loaddll _local_unwind _localtime32 _localtime32_s _localtime64 \
    _localtime64_s _lock _lock_file _locking _logb _logbf _lrotl _lrotr _lsearch _lseek _lseeki64 _ltoa _ltoa_s \
    _ltow _ltow_s _makepath _makepath_s _mbbtombc _mbbtombc_l _mbbtype _mbccpy _mbccpy_l _mbccpy_s _mbccpy_s_l \
    _mbcjistojms _mbcjistojms_l _mbcjmstojis _mbcjmstojis_l _mbclen _mbclen_l _mbctohira _mbctohira_l _mbctokata \
    _mbctokata_l _mbctolower _mbctolower_l _mbctombb _mbctombb_l _mbctoupper _mbctoupper_l _mblen_l _mbsbtype \
    _mbsbtype_l _mbscat _mbscat_s _mbscat_s_l _mbschr _mbschr_l _mbscmp _mbscmp_l _mbscoll _mbscoll_l _mbscpy \
    _mbscpy_s _mbscpy_s_l _mbscspn _mbscspn_l _mbsdec _mbsdec_l _mbsdup _mbsicmp _mbsicmp_l _mbsicoll _mbsicoll_l \
    _mbsinc _mbsinc_l _mbslen _mbslen_l _mbslwr _mbslwr_l _mbslwr_s _mbslwr_s_l _mbsnbcat _mbsnbcat_l _mbsnbcat_s \
    _mbsnbcat_s_l _mbsnbcmp _mbsnbcmp_l _mbsnbcnt _mbsnbcnt_l _mbsnbcoll _mbsnbcoll_l _mbsnbcpy _mbsnbcpy_l \
    _mbsnbcpy_s _mbsnbcpy_s_l _mbsnbicmp _mbsnbicmp_l _mbsnbicoll _mbsnbicoll_l _mbsnbset _mbsnbset_l _mbsncat \
    _mbsncat_l _mbsnccnt _mbsnccnt_l _mbsncmp _mbsncmp_l _mbsncoll _mbsncpy _mbsncpy_l _mbsnextc _mbsnextc_l \
    _mbsnicmp _mbsnicmp_l _mbsnicoll _mbsninc _mbsnlen _mbsnlen_l _mbsnset _mbsnset_l _mbspbrk _mbspbrk_l _mbsrchr \
    _mbsrchr_l _mbsrev _mbsrev_l _mbsset _mbsset_l _mbsspn _mbsspn_l _mbsspnp _mbsspnp_l _mbsstr _mbstok _mbstok_l \
    _mbstok_s _mbstok_s_l _mbstowcs_l _mbstowcs_s_l _mbstrlen _mbstrlen_l _mbsupr _mbsupr_l _mbsupr_s _mbsupr_s_l \
    _mbtowc_l _memccpy _memicmp _memicmp_l _mkdir _mkgmtime _mkgmtime32 _mkgmtime64 _mktemp _mktemp_s _mktime32 \
    _mktime64 _msize _nextafter _nextafterf _onexit _open _open_osfhandle _pclose _pipe _popen _purecall _putch \
    _putenv _putenv_s _putw _putwch _putws _read _resetstkoflw _rmdir _rmtmp _rotl _rotl64 _rotr _rotr64 _scalb \
    _scalbf _scanf_l _scanf_s_l _scprintf _scprintf_l _scprintf_p_l _scwprintf _scwprintf_l _scwprintf_p_l \
    _searchenv _searchenv_s _set_SSE2_enable _set_controlfp _set_doserrno _set_errno _set_error_mode _set_fmode \
    _set_output_format _set_sbh_threshold _seterrormode _setjmp _setjmpex _setmaxstdio _setmbcp _setmode _setsystime \
    _sleep _snprintf _snprintf_c _snprintf_c_l _snprintf_l _snprintf_s _snprintf_s_l _snscanf _snscanf_l _snscanf_s \
    _snscanf_s_l _snwprintf _snwprintf_l _snwprintf_s _snwprintf_s_l _snwscanf _snwscanf_l _snwscanf_s _snwscanf_s_l \
    _sopen _sopen_s _spawnl _spawnle _spawnlp _spawnlpe _spawnv _spawnve _spawnvp _spawnvpe _splitpath _splitpath_s \
    _sprintf_l _sprintf_p_l _sprintf_s_l _sscanf_l _sscanf_s_l _stat _stat64 _stati64 _statusfp _strcmpi _strcoll_l \
    _strdate _strdate_s _strdup _strerror _stricmp _stricmp_l _stricoll _stricoll_l _strlwr _strlwr_l _strlwr_s \
    _strlwr_s_l _strncoll _strncoll_l _strnicmp _strnicmp_l _strnicoll _strnicoll_l _strnset _strnset_s _strrev \
    _strset _strtime _strtime_s _strtod_l _strtoi64 _strtoi64_l _strtol_l _strtoui64 _strtoui64_l _strtoul_l _strupr \
    _strupr_l _strupr_s _strupr_s_l _strxfrm_l _swab _swprintf _swprintf_c _swprintf_c_l _swprintf_p_l _swprintf_s_l \
    _swscanf_l _swscanf_s_l _tell _telli64 _tempnam _time32 _time64 _tolower _tolower_l _toupper _toupper_l \
    _towlower_l _towupper_l _tzset _ui64toa _ui64toa_s _ui64tow _ui64tow_s _ultoa _ultoa_s _ultow _ultow_s _umask \
    _ungetch _ungetwch _unlink _unloaddll _unlock _unlock_file _utime _utime32 _utime64 _vcprintf _vcprintf_l \
    _vcwprintf _vcwprintf_l _vfprintf_l _vfprintf_p _vfprintf_p_l _vfprintf_s_l _vfwprintf_l _vfwprintf_p \
    _vfwprintf_p_l _vfwprintf_s_l _vscprintf _vscprintf_l _vscprintf_p_l _vscwprintf _vscwprintf_l _vscwprintf_p_l \
    _vsnprintf _vsnprintf_c _vsnprintf_c_l _vsnprintf_l _vsnprintf_s _vsnprintf_s_l _vsnwprintf _vsnwprintf_l \
    _vsnwprintf_s _vsnwprintf_s_l _vsprintf_l _vsprintf_p _vsprintf_p_l _vsprintf_s_l _vswprintf _vswprintf_c \
    _vswprintf_c_l _vswprintf_l _vswprintf_p_l _vswprintf_s_l _waccess _waccess_s _wasctime _wasctime_s _wassert \
    _wchdir _wchmod _wcreat _wcscoll_l _wcsdup _wcserror _wcserror_s _wcsftime_l _wcsicmp _wcsicmp_l _wcsicoll \
    _wcsicoll_l _wcslwr _wcslwr_l _wcslwr_s _wcslwr_s_l _wcsncoll _wcsncoll_l _wcsnicmp _wcsnicmp_l _wcsnicoll \
    _wcsnicoll_l _wcsnset _wcsnset_s _wcsrev _wcsset _wcsset_s _wcstod_l _wcstoi64 _wcstoi64_l _wcstol_l _wcstombs_l \
    _wcstombs_s_l _wcstoui64 _wcstoui64_l _wcstoul_l _wcsupr _wcsupr_l _wcsupr_s _wcsupr_s_l _wcsxfrm_l _wctime \
    _wctime32 _wctime32_s _wctime64 _wctime64_s _wctomb_l _wctomb_s_l _wexecl _wexecle _wexeclp _wexeclpe _wexecv \
    _wexecve _wexecvp _wexecvpe _wfdopen _wfindfirst _wfindfirst32 _wfindfirst64 _wfindfirst64i32 _wfindfirsti64 \
    _wfindnext _wfindnext64 _wfindnext64i32 _wfindnexti64 _wfopen _wfopen_s _wfreopen _wfreopen_s _wfsopen \
    _wfullpath _wgetcwd _wgetdcwd _wgetenv _wgetenv_s _wmakepath _wmakepath_s _wmkdir _wmktemp _wmktemp_s _wopen \
    _wperror _wpopen _wputenv _wputenv_s _wremove _wrename _write _wrmdir _wscanf_l _wscanf_s_l _wsearchenv \
    _wsearchenv_s _wsetlocale _wsopen _wsopen_s _wspawnl _wspawnle _wspawnlp _wspawnlpe _wspawnv _wspawnve _wspawnvp \
    _wspawnvpe _wsplitpath _wsplitpath_s _wstat _wstat64 _wstati64 _wstrdate _wstrdate_s _wstrtime _wstrtime_s \
    _wsystem _wtempnam _wtmpnam _wtmpnam_s _wtof _wtof_l _wtoi _wtoi64 _wtoi64_l _wtoi_l _wtol _wtol_l _wunlink \
    _wutime _wutime32 _wutime64 _y0 _y1 _yn abort abs acos acosf asctime asctime_s asin asinf atan atan2 atan2f \
    atanf atexit atof atoi atol bsearch bsearch_s btowc calloc ceil ceilf clearerr clearerr_s clock cos cosf cosh \
    coshf ctime difftime div exit exp expf fabs fclose feof ferror fflush fgetc fgetpos fgets fgetwc fgetws floor \
    floorf fmod fmodf fopen fopen_s fprintf fprintf_s fputc fputs fputwc fputws fread free freopen freopen_s frexp \
    frexpf fscanf fscanf_s fseek fsetpos ftell fwprintf fwprintf_s fwrite fwscanf fwscanf_s getc getchar getenv \
    getenv_s gets getwc getwchar gmtime is_wctype isalnum isalpha iscntrl isdigit isgraph isleadbyte islower isprint \
    ispunct isspace isupper iswalnum iswalpha iswascii iswcntrl iswctype iswdigit iswgraph iswlower iswprint \
    iswpunct iswspace iswupper iswxdigit isxdigit labs ldexp ldiv localeconv localtime log log10 log10f logf longjmp \
    malloc mblen mbrlen mbrtowc mbsrtowcs mbsrtowcs_s mbstowcs mbstowcs_s mbtowc memchr memcmp memcpy memcpy_s \
    memmove memmove_s memset mktime modf modff perror pow powf printf printf_s putc putchar puts putwc putwchar \
    qsort qsort_s raise rand rand_s realloc remove rename rewind scanf scanf_s setbuf setjmp setlocale setvbuf \
    signal sin sinf sinh sinhf sprintf sprintf_s sqrt sqrtf srand sscanf sscanf_s strcat strcat_s strchr strcmp \
    strcoll strcpy strcpy_s strcspn strerror strerror_s strftime strlen strncat strncat_s strncmp strncpy strncpy_s \
    strnlen strpbrk strrchr strspn strstr strtod strtok strtok_s strtol strtoul strxfrm swprintf swprintf_s swscanf \
    swscanf_s system tan tanf tanh tanhf time tmpfile tmpfile_s tmpnam tmpnam_s tolower toupper towlower towupper \
    ungetc ungetwc vfprintf vfprintf_s vfwprintf vfwprintf_s vprintf vprintf_s vsnprintf vsprintf vsprintf_s \
    vswprintf vswprintf_s vwprintf vwprintf_s wcrtomb wcrtomb_s wcscat wcscat_s wcschr wcscmp wcscoll wcscpy \
    wcscpy_s wcscspn wcsftime wcslen wcsncat wcsncat_s wcsncmp wcsncpy wcsncpy_s wcsnlen wcspbrk wcsrchr wcsrtombs \
    wcsrtombs_s wcsspn wcsstr wcstod wcstok wcstok_s wcstol wcstombs wcstombs_s wcstoul wcsxfrm wctob wctomb \
    wctomb_s wprintf wprintf_s wscanf wscanf_s";

/// The variables `msvcrt.dll` exports, in the order of their bytes.
const VARIABLES: &str = "\
    _HUGE __argc __argv __badioinfo __initenv __lc_codepage __lc_collate_cp __lc_handle __mb_cur_max __pioinfo \
    __setlc_active __unguarded_readlc_active __wargv __winitenv _acmdln _aexit_rtn _commode _ctype _daylight \
    _dstbias _environ _fmode _iob _mbctype _osplatform _osver _pctype _pgmptr _pwctype _sys_errlist _sys_nerr \
    _timezone _tzname _wcmdln _wctype _wenviron _winmajor _winminor _winver _wpgmptr";

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::verify;

    #[test]
    fn the_tables_are_sorted_and_apart() {
        let (f, v): (Vec<_>, Vec<_>) = (functions().collect(), variables().collect());
        assert!(f.len() > 1000 && f.windows(2).all(|w| w[0] < w[1]));
        assert!(v.windows(2).all(|w| w[0] < w[1]));
        assert!(v.iter().all(|v| !has_function(v)));
        for name in ["printf", "malloc", "exit", "__getmainargs", "__iob_func", "_snprintf", "memcpy", "qsort"] {
            assert!(has_function(name), "{name}");
        }
        // What the library is known not to have.
        for name in ["snprintf", "strtoll", "round", "_iob", "main"] {
            assert!(!has_function(name), "{name}");
        }
        assert!(has_variable("_iob") && has_variable("_environ") && !has_variable("printf"));
    }

    #[test]
    fn the_functions_on_complex_numbers_of_mingw() {
        for name in ["csin", "casinhf", "ctanh", "cacosf"] {
            assert!(complex_of_mingw(name) && !has_function(name), "{name}");
        }
        for name in ["cexp", "cosh", "cabs", "csinl", "fcsin"] {
            assert!(!complex_of_mingw(name), "{name}");
        }
    }

    #[test]
    fn the_entry_calls_main_as_it_is_declared() {
        for (main, call) in [
            ("export fn @main() -> i32 {\nb0:\n  v0:i32 = iconst 0\n  ret v0\n}", "call @main()"),
            ("export fn @main(i32, ptr) -> i32 {\nb0:\n  v0:i32 = param 0\n  ret v0\n}", "call @main(v8, v9)"),
            ("export fn @main(i32, ptr, ptr) {\nb0:\n  ret\n}", "call @main(v8, v9, v10)"),
        ] {
            let mut m = parse::module(main).unwrap();
            add_start(&mut m).unwrap();
            verify::module(&m).unwrap();
            let text = m.to_string();
            assert!(text.contains(call), "{text}");
            assert!(text.contains("call @exit("), "{text}");
            assert!(text.contains("call @_set_output_format("), "{text}");
        }
        let mut m = parse::module("export fn @main(i64) -> i32 {\nb0:\n  v0:i32 = iconst 0\n  ret v0\n}").unwrap();
        assert!(add_start(&mut m).is_err());
        let mut m = parse::module("export fn @f() {\nb0:\n  ret\n}").unwrap();
        assert!(add_start(&mut m).is_err());
    }

    /// With constructors or destructors, the entry puts the marks around
    /// their tables, gives `atexit` the function that calls the destructors,
    /// then calls the constructors, before `main`; without, it does none of
    /// that.
    #[test]
    fn the_entry_runs_the_tables_of_constructors() {
        let main = "export fn @main() -> i32 {\nb0:\n  v0:i32 = iconst 0\n  ret v0\n}\nfn @init() {\nb0:\n  ret\n}";
        let mut plain = parse::module(main).unwrap();
        add_start(&mut plain).unwrap();
        let text = plain.to_string();
        assert!(!text.contains("_initterm") && !text.contains("atexit"), "{text}");
        assert!(!has_structors(&plain));

        let mut m = parse::module(main).unwrap();
        m.data.push(ryvex_ir::Data {
            name: "init.0".into(),
            linkage: Linkage::Local,
            writable: false,
            align: 8,
            bytes: vec![0; 8],
            zeros: 0,
            section: Some(coff::structor_section(false, 101)),
            relocs: vec![ryvex_ir::Reloc {
                offset: 0,
                symbol: "init".into(),
                addend: 0,
                form: ryvex_ir::RelocForm::Abs64,
            }],
        });
        assert!(has_structors(&m));
        add_start(&mut m).unwrap();
        verify::module(&m).unwrap();
        let sections: Vec<&str> = m.data.iter().filter_map(|d| d.section.as_deref()).collect();
        assert_eq!(sections, [".CRT$XCA00101", ".CRT$XCA", ".CRT$XCZ", ".CRT$XTA", ".CRT$XTZ"]);
        let start = m.function(START).unwrap().to_string();
        let at = |what: &str| start.find(what).unwrap_or_else(|| panic!("no {what} in {start}"));
        assert!(at("call @atexit(") < at("call @_initterm(") && at("call @_initterm(") < at("call @main("));
        assert!(m.function(TERMINATORS).unwrap().to_string().contains("call @_initterm("));
        // Once only.
        add_tables(&mut m).unwrap();
        assert_eq!(m.data.len(), 5);
    }
}
