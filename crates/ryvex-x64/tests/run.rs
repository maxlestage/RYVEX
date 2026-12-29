//! Compiles programs of the IR to executables, runs them, and compares with
//! the interpreter.

use ryvex_ir::{interp, parse, verify};
use std::path::PathBuf;
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-x64-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn check(name: &str, text: &str) {
    check_for(name, text, ryvex_codegen::cpu::current())
}

/// [`check`] of the code for a processor with `features`.
fn check_for(name: &str, text: &str, features: ryvex_codegen::cpu::Features) {
    let m = parse::module(text).unwrap_or_else(|e| panic!("{name}: {e}"));
    verify::module(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
    let want = interp::run(&m, "main", &[], 50_000_000).unwrap_or_else(|e| panic!("{name}: {e}"));
    let exe = ryvex_codegen::cpu::with(features, || ryvex_x64::compile_executable(&m))
        .unwrap_or_else(|e| panic!("{name}: {e}"));
    let dir = TempDir::new(name);
    let path = dir.0.join(name);
    std::fs::write(&path, exe).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Another test may fork while this file is still open for writing:
    // running it then fails with ETXTBSY for a moment.
    let mut tries = 0;
    let out = loop {
        match Command::new(&path).output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => break r.unwrap(),
        }
    };
    assert_eq!(String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&want.stdout), "{name}: stdout");
    assert_eq!(out.status.code(), Some((want.code & 0xff) as i32), "{name}: exit status ({:?})", out.status);
}

#[test]
fn hello() {
    check(
        "hello",
        r#"
data @msg align 1 = "Hello from RYVEX x86-64\n"
export fn @main() -> i32 {
b0:
  v0:ptr = addr @msg
  v1:i32 = iconst 1
  v2:i64 = iconst 24
  v3:i64 = sys write(v1, v0, v2)
  v4:i32 = iconst 42
  ret v4
}
"#,
    );
}

#[test]
fn ir_sample() {
    check("sample", include_str!("../../ryvex-ir/tests/sample.ry-ir"));
}

/// A scalar in a vector of zeros: one instruction puts it there and clears
/// the rest, what the register held before as what the scalar had around it.
#[test]
fn a_scalar_with_zeros_above_it() {
    let mut text = String::from(
        "data @f align 8 = \"\\x00\\x00\\x80\\x3f\\xff\\xff\\xff\\xff\"\n\
         fn @bits(i64x2) -> i64 {\nb0:\n  v0:i64x2 = param 0\n  v1:i64 = vextract v0, 0\n  v2:i64 = vextract v0, 1\n  \
         v3:i64 = iconst 7\n  v4:i64 = mul v2, v3\n  v5:i64 = add v1, v4\n  ret v5\n}\n",
    );
    let zeros = |n: usize| vec!["0"; n].join(", ");
    for (name, ty, n) in [("b", "i8", 16), ("w", "i16", 8), ("d", "i32", 4), ("q", "i64", 2)] {
        // (No operation gives a value of its own type back.)
        let cut = if ty == "i64" { "add v0," } else { "trunc" };
        let whole = if ty == "i64" { "vadd v3, v2" } else { "bitcast v3" };
        text += &format!(
            "fn @{name}(i64) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:{ty} = {cut} v0\n  v2:{ty}x{n} = vconst [{}]\n  \
             v3:{ty}x{n} = vinsert v2, v1, 0\n  v4:i64x2 = {whole}\n  v5:i64 = call @bits(v4)\n  ret v5\n}}\n",
            zeros(n)
        );
    }
    // A float just loaded, and one computed in a register that has more.
    text += "fn @s() -> i64 {\nb0:\n  v0:ptr = addr @f\n  v1:f32 = load v0\n  v2:f32x4 = vconst [0, 0, 0, 0]\n  \
             v3:f32x4 = vinsert v2, v1, 0\n  v4:i64x2 = bitcast v3\n  v5:i64 = call @bits(v4)\n  \
             v6:f64 = load v0\n  v7:i64 = bitcast v6\n  v8:i64x2 = vsplat v7\n  v9:f32x4 = bitcast v8\n  \
             v10:f32 = vextract v9, 0\n  v11:f32 = fadd v10, v10\n  v12:f32x4 = vinsert v2, v11, 0\n  \
             v13:i64x2 = bitcast v12\n  v14:i64 = call @bits(v13)\n  v15:i64 = add v5, v14\n  ret v15\n}\n";
    text += "export fn @main() -> i64 {\nb0:\n  v0:i64 = iconst -81985529216486896\n  v1:i64 = call @b(v0)\n  \
             v2:i64 = call @w(v0)\n  v3:i64 = call @d(v0)\n  v4:i64 = call @q(v0)\n  v5:i64 = call @s()\n  \
             v6:i64 = xor v1, v2\n  v7:i64 = xor v6, v3\n  v8:i64 = xor v7, v4\n  v9:i64 = xor v8, v5\n  \
             v10:i64 = iconst 251\n  v11:i64 = urem v9, v10\n  ret v11\n}\n";
    check("scalar_zeros", &text);
}

/// Zeros that no file holds, relative addresses in data, square roots and
/// the requests to the system besides `write` and `exit`.
#[test]
fn reserved_zeros_relative_addresses_and_the_system() {
    let text = include_str!("../../ryvex-ir/tests/system.ry-ir");
    let m = parse::module(text).unwrap();
    let exe = ryvex_x64::compile_executable(&m).unwrap();
    assert!(exe.len() < 64 << 10, "65 MiB of zeros are in a file of {} bytes", exe.len());
    check("system", text);
}

/// The Swift convention: the context in r13, the error in r12 both ways,
/// four result registers of each class, `sret` in rax.
#[test]
fn swift_convention() {
    check("swift", include_str!("../../ryvex-ir/tests/swift.ry-ir"));
}

/// Functions of the two C conventions of x86-64 that call each other.
#[test]
fn conventions_of_each_function() {
    let text = include_str!("../../ryvex-ir/tests/convs.ry-ir");
    check("convs", text);
    check_for("convs_avx", text, ryvex_codegen::cpu::Features::AVX2);
}

/// Divisions and remainders by constants of every width, signed and
/// unsigned: multiplications and shifts instead of divisions.
#[test]
fn division_by_constants() {
    check("divconst", &ryvex_codegen::divconst::sample_program());
}

/// The choices on the lanes of vectors: `pminub`, `pmaxsw` and with SSE4.1
/// the others for the least and the greatest of integers.
#[test]
fn choices_on_vectors() {
    use ryvex_codegen::cpu::Features;
    let text = ryvex_codegen::blend::sample_program();
    check_for("blend", &text, Features::BASELINE);
    let sse4 = Features::BASELINE.with(Features::SSE4_1);
    let mut all = vec![sse4];
    if std::arch::is_x86_feature_detected!("avx2") {
        all.push(Features::X86_64_V3);
    }
    for features in all {
        check_for("blend", &text, features);
    }
    use ryvex_codegen::Backend;
    let m = parse::module(&text).unwrap();
    let count = |features, op: &[u8]| {
        let obj = ryvex_codegen::cpu::with(features, || ryvex_x64::X64.compile(&m)).unwrap();
        let main = obj.functions.iter().find(|f| f.name == "main").unwrap();
        main.code.windows(op.len()).filter(|w| *w == op).count()
    };
    // `pminub`, `pmaxub`, `pminsw`, `pmaxsw`: 2 comparisons of each kind, in
    // both orders. The registers past the eighth have a prefix before 0f.
    for op in [0xda, 0xde, 0xea, 0xee] {
        assert_eq!(count(Features::BASELINE, &[0x0f, op]), 4, "{op:x}");
    }
    assert_eq!(count(Features::BASELINE, &[0x0f, 0x38, 0x39]), 0);
    assert!(count(sse4, &[0x0f, 0x38, 0x39]) >= 4, "pminsd");
}

/// What one instruction computes of vectors: `psubusb`, `pavgb`, `pmaddwd`,
/// `psadbw`, and what they leave out only when nothing else reads it.
#[test]
fn sums_and_means_of_vectors() {
    use ryvex_codegen::Backend;
    use ryvex_codegen::cpu::Features;
    let text = ryvex_codegen::pairs::sample_program();
    check_for("sums", &text, Features::BASELINE);
    if std::arch::is_x86_feature_detected!("avx2") {
        check_for("sums", &text, Features::X86_64_V3);
    }
    let m = parse::module(&text).unwrap();
    let obj = ryvex_codegen::cpu::with(Features::BASELINE, || ryvex_x64::X64.compile(&m)).unwrap();
    let main = obj.functions.iter().find(|f| f.name == "main").unwrap();
    for (op, name, least) in [
        (0xd8, "psubusb", 24),
        (0xd9, "psubusw", 24),
        (0xe0, "pavgb", 4),
        (0xe3, "pavgw", 4),
        (0xf5, "pmaddwd", 8),
        (0xf6, "psadbw", 8),
    ] {
        let count = main.code.windows(2).filter(|w| *w == [0x0f, op]).count();
        assert!(count >= least, "{name}: {count}");
    }
}

/// The low halves of lanes packed by one instruction, what is above them
/// cleared before it, by an operation that does it or not: a shift, a
/// comparison, a constant, those that leave one bit too many too.
#[test]
fn halves_of_lanes_packed() {
    use ryvex_codegen::Backend;
    use ryvex_codegen::cpu::Features;
    use std::fmt::Write;
    let ops = |lanes: u32, half: u32| {
        let every = |k: u64| format!("vconst [{}]", vec![k.to_string(); lanes as usize].join(", "));
        let mut all = vec![];
        for k in [1, half - 1, half, half + 1, 2 * half - 1] {
            all.push((format!("iconst {k}"), "vlshr v2, "));
            all.push((format!("iconst {k}"), "vashr v2, "));
        }
        for k in [(1 << (half - 1)) - 1, 1 << (half - 1), (1 << half) - 1, 1 << half, (1 << half) + 1] {
            all.push((every(k), "vand v2, "));
        }
        all.push((every(0), "vicmp slt v2, "));
        all
    };
    let program = |ty: &str, narrow: &str, half: u32, (k, op): &(String, &str)| {
        let n = 128 / half;
        let picks: Vec<String> = (0..n).map(|i| (2 * i).to_string()).collect();
        let of = if k.starts_with("iconst") { "i32" } else { ty };
        let mut text = String::from(
            "data mut @in align 16 = \"\\x00\\x80\\xff\\x7f\\x01\\x00\\x00\\x80\\xff\\xff\\xff\\xff\\x05\\x80\\x7f\\x00\\x01\\x7f\\xff\\x80\\x00\\x00\\x00\\x80\\x00\\x00\\x00\\x00\\x05\\x7f\\x80\\xff\"
data mut @out align 16 = zeroes 16
export fn @main() -> i32 {
b0:
  v0:ptr = addr @in
  v1:ptr = addr @out
",
        );
        let _ = write!(
            text,
            "  v2:{ty} = load v0\n  v3:{of} = {k}\n  v4:{ty} = {op}v3\n  v5:{narrow} = bitcast v4
  v6:{ty} = load v0+16\n  v7:{narrow} = bitcast v6\n  v8:{narrow} = vshuffle v5, v7, [{}]\n  store v8, v1
  v9:i32 = iconst 1\n  v10:i64 = iconst 16\n  v11:i64 = sys write(v9, v1, v10)\n  v12:i32 = iconst 0\n  ret v12\n}}\n",
            picks.join(", ")
        );
        text
    };
    for (ty, narrow, half) in [("i16x8", "i8x16", 8), ("i32x4", "i16x8", 16)] {
        let mut whole = 0;
        for (i, op) in ops(64 / half, half).iter().enumerate() {
            let text = program(ty, narrow, half, op);
            check(&format!("pack{half}-{i}"), &text);
            let m = parse::module(&text).unwrap();
            let obj = ryvex_codegen::cpu::with(Features::BASELINE, || ryvex_x64::X64.compile(&m)).unwrap();
            let main = obj.functions.iter().find(|f| f.name == "main").unwrap();
            // The shifts left of the operands: one for the second.
            let group = if half == 8 { 0x71 } else { 0x72 };
            let left = main.code.windows(3).filter(|w| w[..2] == [0x0f, group] && w[2] & 0xf8 == 0xf0).count();
            whole += (left == 1) as u32;
        }
        assert_eq!(whole, if half == 8 { 6 } else { 7 }, "{ty}");
    }
}

/// Slots aligned beyond the stack, in frames that move it.
#[test]
fn slots_aligned_beyond_the_stack() {
    check("overalign", ryvex_codegen::overalign::SAMPLE);
}

/// The address of such a slot is not computed again between a comparison
/// and what reads its flags, which rounding it writes.
#[test]
fn a_rounded_address_leaves_the_flags() {
    check("chosen_slot", include_str!("chosen_slot.ry-ir"));
    check("slot_at_branch", include_str!("slot_at_branch.ry-ir"));
}

/// The shift that a memory operand takes as its scale is the one left out.
#[test]
fn the_index_of_an_address_is_its_shifted_operand() {
    check("shifted_base", include_str!("shifted_base.ry-ir"));
}

#[test]
fn arithmetic() {
    check("arith", include_str!("arith.ry-ir"));
}

/// The shapes of imported LLVM IR: an address of a `getelementptr`, a
/// shift made a `ptr` by a `bitcast` (a `lea` of a scaled index), loads of
/// vectors read by their operations (with AVX, their memory operands),
/// lanes 0 of vectors read by operations on floats (the register of the
/// vector), absolute values of floats as `and` of their bits (`andps`),
/// choices by `x != x` (`llvm.minnum`) made again by each. With and
/// without AVX, when this processor has it.
#[test]
fn shapes_of_imported_code() {
    let text = r#"
data mut @xs align 16 = zeroes 128
export fn @main() -> i32 {
b0:
  v0:ptr = addr @xs
  v1:i64 = iconst 0
  v2:i64 = iconst 1
  v3:i64 = iconst 16
  v4:i64 = iconst 3
  v5:f64 = fconst 7.5
  jump b1
b1:
  v10:i64 = phi [b0: v1], [b1: v16]
  v11:i64 = shl v10, v4
  v12:ptr = bitcast v11
  v13:ptr = add v0, v12
  v14:f64 = sitofp v10
  v15:f64 = fsub v14, v5
  store v15, v13
  v16:i64 = add v10, v2
  v17:i8 = icmp ult v16, v3
  br v17, b1, b2
b2:
  v20:f64x2 = vconst [0.0, 0.0]
  v21:i64 = iconst 2
  v22:f64 = fconst 0.0
  v23:f64 = fdiv v22, v22
  jump b3
b3:
  v30:i64 = phi [b2: v1], [b3: v40]
  v31:f64x2 = phi [b2: v20], [b3: v38]
  v32:i64 = shl v30, v4
  v33:ptr = bitcast v32
  v34:ptr = add v0, v33
  v35:f64x2 = load v34
  v36:f64x2 = vfmul v35, v35
  v37:f64x2 = load v34
  v38:f64x2 = vfadd v37, v31
  v42:f64x2 = load v34
  v39:f64x2 = vfsub v36, v42
  store v39, v34
  v40:i64 = add v30, v21
  v41:i8 = icmp ult v40, v3
  br v41, b3, b4
b4:
  v50:f64 = vextract v38, 0
  v51:f64 = vextract v38, 1
  v52:f64 = fmul v50, v50
  v53:f64 = fadd v52, v51
  v54:f64 = load v0+8
  v55:i64 = bitcast v54
  v56:i64 = iconst 9223372036854775807
  v57:i64 = and v55, v56
  v58:f64 = bitcast v57
  v59:i8 = fcmp une v23, v23
  v60:f64 = select v59, v58, v53
  v61:i8 = fcmp une v58, v58
  v62:f64 = select v59, v53, v58
  v63:f64 = select v61, v53, v62
  v64:f64 = fadd v60, v63
  v65:f64 = fadd v64, v53
  v66:i64 = fptosi v65
  v67:i64 = load v0+120
  v68:f64 = bitcast v67
  v69:i64 = fptosi v68
  v70:i64 = add v66, v69
  v71:i64 = iconst 251
  v72:i64 = urem v70, v71
  v73:i32 = trunc v72
  ret v73
}
"#;
    use ryvex_codegen::cpu::Features;
    check_for("imported", text, Features::default());
    if Features::native().is_some_and(|f| f.has(Features::AVX2)) {
        check_for("imported-avx", text, Features::X86_64_V3);
    }
}

/// Operations of integers on memory: a store of an operation on a load of
/// the same bytes (`add [mem], reg`, `xor [mem], imm`, of each size), loads
/// read by an operation or a comparison (`sub rax, [mem]`, `imul rax,
/// [mem]`, `cmp rax, [mem]`, `cmp [mem], imm`, at the end of a block too),
/// addresses of an index scaled and made a `ptr` (or an `i64` made one)
/// read by several accesses, a load that a store between it and its
/// operation keeps in a register, and loads added to an index scaled by a
/// shift, which is then the `lea` of both.
#[test]
fn operations_on_memory() {
    let text = r#"
data mut @xs align 8 = zeroes 64
data mut @ws align 4 = zeroes 32
data mut @hs align 2 = zeroes 16
data mut @bs align 1 = zeroes 8
data mut @n align 8 = zeroes 8
export fn @main() -> i32 {
b0:
  v0:ptr = addr @xs
  v1:ptr = addr @ws
  v2:ptr = addr @hs
  v3:ptr = addr @bs
  v4:i64 = iconst 0
  v5:i64 = iconst 1
  v6:i64 = iconst 8
  v7:i64 = iconst 3
  v8:i64 = iconst 2
  v9:ptr = addr @n
  store v6, v9
  v90:i64 = bitcast v1
  v91:i32 = iconst 48
  v92:i16 = iconst 32757
  v93:i8 = iconst 90
  v94:i64 = iconst -7
  jump b1
b1:
  v10:i64 = phi [b0: v4], [b2: v60]
  v11:i64 = shl v10, v7
  v12:ptr = bitcast v11
  v13:ptr = add v0, v12
  v14:i64 = load v13
  v15:i64 = add v14, v10
  store v15, v13
  v16:i64 = load v13
  v17:i64 = sub v16, v94
  store v17, v13
  v18:i64 = load v13
  store v10, v13
  v19:i64 = mul v18, v18
  v20:i64 = load v13
  v21:i64 = add v20, v19
  store v21, v13
  v22:i64 = shl v10, v8
  v23:i64 = add v90, v22
  v24:ptr = bitcast v23
  v25:i32 = load v24
  v26:i32 = trunc v10
  v27:i32 = or v25, v91
  store v27, v24
  v28:i32 = load v24
  v29:i32 = sub v28, v26
  store v29, v24
  v30:i64 = shl v10, v5
  v31:ptr = bitcast v30
  v32:ptr = add v2, v31
  v33:i16 = load v32
  v34:i16 = and v33, v92
  store v34, v32
  v35:i16 = load v32
  v36:i16 = trunc v10
  v37:i16 = add v35, v36
  store v37, v32
  v38:ptr = bitcast v10
  v39:ptr = add v3, v38
  v40:i8 = load v39
  v41:i8 = xor v40, v93
  store v41, v39
  v42:i64 = load v0+8
  v43:i64 = mul v10, v42
  v44:i64 = load v0+16
  v45:i64 = sub v43, v44
  v46:i32 = load v1+4
  v47:i32 = add v26, v46
  v48:i64 = sext v47
  v49:i64 = add v45, v48
  v50:i64 = load v0+24
  v51:i8 = icmp slt v10, v50
  v52:i64 = zext v51
  v53:i64 = load v9
  v54:i8 = icmp eq v53, v6
  v55:i64 = zext v54
  v56:i64 = add v49, v52
  v57:i64 = add v56, v55
  v58:i64 = load v0+32
  v59:i64 = add v58, v57
  store v59, v0+32
  v100:i64 = load v0+40
  v101:i64 = shl v10, v7
  v102:i64 = add v100, v101
  store v102, v0+40
  v103:i64 = load v0+48
  v104:i64 = shl v10, v8
  v105:i64 = add v103, v104
  store v105, v0+56
  v60:i64 = add v10, v5
  v61:i64 = load v9
  v62:i8 = icmp ult v60, v61
  br v62, b2, b3
b2:
  jump b1
b3:
  v70:i64 = load v0
  v71:i64 = load v0+32
  v72:i64 = load v0+56
  v73:i32 = load v1+28
  v74:i16 = load v2+14
  v75:i8 = load v3+7
  v76:i64 = add v70, v71
  v77:i64 = add v76, v72
  v78:i64 = sext v73
  v79:i64 = zext v74
  v80:i64 = zext v75
  v81:i64 = add v77, v78
  v82:i64 = add v81, v79
  v83:i64 = add v82, v80
  v84:i64 = load v9
  v85:i8 = icmp ult v84, v83
  br v85, b4, b5
b4:
  v86:i64 = iconst 251
  v87:i64 = urem v83, v86
  v88:i32 = trunc v87
  ret v88
b5:
  v89:i32 = iconst 1
  ret v89
}
"#;
    use ryvex_codegen::cpu::Features;
    check_for("memory", text, Features::default());
    if Features::native().is_some_and(|f| f.has(Features::AVX2)) {
        check_for("memory-avx", text, Features::X86_64_V3);
    }
    // The shapes are those of the instructions on memory.
    let m = parse::module(text).unwrap();
    let obj = ryvex_codegen::Backend::compile(&ryvex_x64::X64, &m).unwrap();
    let code = &obj.functions.iter().find(|f| f.name == "main").expect("main").code;
    // add qword [r + r * 8 + d], r: REX.W 01 /r with a SIB of scale 8.
    let rmw_add = code
        .windows(4)
        .any(|w| w[0] & 0xf8 == 0x48 && w[1] == 0x01 && w[2] & 7 == 4 && w[2] >> 6 != 3 && w[3] >> 6 == 3);
    assert!(rmw_add, "no add [base + index * 8], reg");
}

/// The calls that end a function marked `siblings` are jumps after its
/// epilogue: by name, by an address that was in a register the epilogue gives
/// back, from a block that jumps to the one that returns. Not where the callee
/// is given an address of the frame, nor without the mark.
#[test]
fn last_calls_are_jumps() {
    let text = r#"
fn @even(i32) -> i32 siblings {
b0:
  v0:i32 = param 0
  v1:i32 = iconst 1
  br v0, b1, b2
b1:
  v2:i32 = sub v0, v1
  v3:i32 = call @odd(v2)
  ret v3
b2:
  ret v1
}
fn @odd(i32) -> i32 siblings {
b0:
  v0:i32 = param 0
  v1:i32 = iconst 0
  v2:i32 = iconst 1
  br v0, b1, b2
b1:
  v3:i32 = sub v0, v2
  v4:i32 = call @even(v3)
  jump b2
b2:
  v5:i32 = phi [b0: v1], [b1: v4]
  ret v5
}
fn @pointed(ptr, i32) -> i32 siblings {
b0:
  v0:ptr = param 0
  v1:i32 = param 1
  v2:i32 = call @odd(v1)
  v3:i32 = add v1, v2
  v4:i32 = call_ind v0(v3)
  ret v4
}
fn @framed(i32) -> i32 siblings {
b0:
  v0:i32 = param 0
  v1:ptr = slot 4, 4
  store v0, v1
  v2:i32 = call @read(v1)
  ret v2
}
fn @read(ptr) -> i32 {
b0:
  v0:ptr = param 0
  v1:i32 = load v0
  ret v1
}
fn @kept(i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = call @odd(v0)
  ret v1
}
export fn @main() -> i32 {
b0:
  v0:i32 = iconst 7
  v1:ptr = addr @odd
  v2:i32 = call @pointed(v1, v0)
  v3:i32 = call @framed(v0)
  v4:i32 = call @kept(v0)
  v5:i32 = iconst 4
  v6:i32 = shl v2, v5
  v7:i32 = or v6, v3
  v8:i32 = iconst 5
  v9:i32 = shl v4, v8
  v10:i32 = or v7, v9
  ret v10
}
"#;
    check("siblings", text);
    let m = parse::module(text).unwrap();
    let obj = ryvex_codegen::Backend::compile(&ryvex_x64::X64, &m).unwrap();
    // The byte before the address of a symbol: `call` or `jmp`.
    let jumps = |name: &str| -> Vec<bool> {
        let f = obj.functions.iter().find(|f| f.name == name).expect("compiled");
        f.relocs.iter().map(|r| f.code[r.offset as usize - 1] == 0xe9).collect()
    };
    assert_eq!(
        ["even", "odd", "pointed", "framed", "kept"].map(jumps),
        [vec![true], vec![true], vec![false], vec![false], vec![false]]
    );
    // `jmp rN`, the address out of the register that a push saved.
    let pointed = &obj.functions.iter().find(|f| f.name == "pointed").unwrap().code;
    assert!(pointed.windows(2).any(|w| w[0] == 0xff && w[1] & 0xf8 == 0xe0), "{pointed:x?}");
}

/// A comparison that choices of its block alone read is made by the first of
/// them, once for two that follow each other, and reads its memory there when
/// nothing writes it before.
#[test]
fn choices_make_their_comparison() {
    let body = |between: &str, second: &str| {
        format!(
            r#"
data mut @x align 8 = "\x05\x00\x00\x00\x00\x00\x00\x00"
fn @f(i64, i64, ptr) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:ptr = param 2
  v3:i64 = load v2
  v4:i8 = icmp slt v3, v0
  v5:i64 = sub v1, v0
{between}  v6:i64 = select v4, v0, v5
  v7:i64 = {second}
  v8:i64 = xor v6, v7
  ret v8
}}
export fn @main() -> i32 {{
b0:
  v0:i64 = iconst 4
  v1:i64 = iconst 9
  v2:ptr = addr @x
  v3:i64 = call @f(v0, v1, v2)
  v4:i64 = iconst 6
  v5:i64 = iconst 1
  store v4, v2
  v6:i64 = call @f(v1, v5, v2)
  v7:i64 = xor v3, v6
  v8:i32 = trunc v7
  ret v8
}}
"#
        )
    };
    for (between, second, in_memory) in
        [("", "select v4, v5, v1", false), ("", "copy v1", true), ("  store v1, v2\n", "copy v1", false)]
    {
        let text = body(between, second);
        check("choices", &text);
        let m = parse::module(&text).unwrap();
        let obj = ryvex_codegen::Backend::compile(&ryvex_x64::X64, &m).unwrap();
        let code = &obj.functions.iter().find(|f| f.name == "f").unwrap().code;
        let count = |of: &dyn Fn(&[u8]) -> bool| code.windows(4).filter(|w| of(w)).count();
        // `setl r8`, `cmovl r64, r64`, `cmp` of 64 bits with a register or
        // with memory.
        assert_eq!(count(&|w| w[0] == 0x0f && w[1] == 0x9c), 0, "{code:x?}");
        let choices = 1 + second.starts_with("select") as usize;
        assert_eq!(count(&|w| w[0] & 0xf0 == 0x40 && w[1] == 0x0f && w[2] & 0xf0 == 0x40), choices, "{code:x?}");
        let compared =
            |memory: bool| count(&|w| w[0] & 0xf8 == 0x48 && matches!(w[1], 0x39 | 0x3b) && (w[2] >> 6 != 3) == memory);
        assert_eq!([compared(false), compared(true)], [!in_memory as usize, in_memory as usize], "{code:x?}");
    }
}

/// The object file, linked by the system's C compiler with its C library.
#[test]
fn object_file_links_with_the_system_linker() {
    if Command::new("cc").arg("--version").output().is_err() {
        eprintln!("no cc: skipped");
        return;
    }
    use ryvex_codegen::Backend;
    let m = parse::module(include_str!("arith.ry-ir")).unwrap();
    let want = interp::run(&m, "main", &[], 50_000_000).unwrap();
    let obj = ryvex_x64::X64.compile(&m).unwrap();
    let bytes = ryvex_codegen::elf::write_object(&obj).unwrap();
    let dir = TempDir::new("object");
    std::fs::write(dir.0.join("arith.o"), bytes).unwrap();
    let exe = dir.0.join("arith");
    let st = Command::new("cc").arg(dir.0.join("arith.o")).arg("-o").arg(&exe).status().unwrap();
    assert!(st.success());
    let out = Command::new(&exe).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&want.stdout));
    assert_eq!(out.status.code(), Some((want.code & 0xff) as i32));
}

/// Calls to the C library: `printf` with float arguments, which wants in
/// `al` the number of vector registers used, directly and through a pointer,
/// and `stdout`, a variable of the C library, reached by its address.
#[test]
fn calls_with_variable_arguments_and_variables_of_the_c_library() {
    if Command::new("cc").arg("--version").output().is_err() {
        eprintln!("no cc: skipped");
        return;
    }
    use ryvex_codegen::{Backend, RelocKind};
    let m = parse::module(
        r#"
extern fixed @fflush
data @fmt align 1 = "%.2f + %.3f = %.1f (%d)\n\x00"
data @line align 1 = "through stdout\n\x00"

fn @add(f64, f64) -> f64 {
b0:
  v0:f64 = param 0
  v1:f64 = param 1
  v2:f64 = fadd v0, v1
  ret v2
}

export fn @main() -> i32 {
b0:
  v0:ptr = addr @fmt
  v1:f64 = fconst 1.25
  v2:f64 = fconst 2.5
  v3:f64 = call @add(v1, v2)
  v4:i32 = iconst 7
  v5:i32 = call @printf(v0, v1, v2, v3, v4)
  v6:ptr = addr @stdout
  v7:ptr = load v6
  v8:ptr = addr @line
  v9:i32 = call @fputs(v8, v7)
  v10:ptr = addr @printf
  v11:i32 = iconst 8
  v12:i32 = call_ind v10(v0, v2, v1, v3, v11)
  v13:ptr = load v6
  v14:i32 = call @fflush(v13)
  v15:i32 = iconst 0
  ret v15
}
"#,
    )
    .unwrap();
    verify::module(&m).unwrap();
    let obj = ryvex_x64::X64.compile(&m).unwrap();
    let main = obj.functions.iter().find(|f| f.name == "main").unwrap();
    // Before each call: `mov eax, n` (or `xor eax, eax`) for the functions of
    // the C library, nothing for those of the module.
    let before_call = |sym: &str| {
        let r = main.relocs.iter().find(|r| r.symbol == sym && r.kind == RelocKind::Call32).unwrap();
        let at = r.offset as usize - 1;
        assert_eq!(main.code[at], 0xe8, "call {sym}");
        &main.code[..at]
    };
    assert!(before_call("printf").ends_with(&[0xb8, 3, 0, 0, 0]), "al = 3 before printf");
    assert!(before_call("fputs").ends_with(&[0x31, 0xc0]), "al = 0 before fputs");
    // Nor for one that the module says without variable arguments.
    assert!(!before_call("fflush").ends_with(&[0x31, 0xc0]), "no al before fflush");
    assert!(!before_call("add").ends_with(&[0x31, 0xc0]), "no al before a function of the module");
    assert!(!before_call("add").ends_with(&[0xb8, 2, 0, 0, 0]), "no al before a function of the module");
    let bytes = ryvex_codegen::elf::write_object(&obj).unwrap();
    let dir = TempDir::new("libc");
    std::fs::write(dir.0.join("libc.o"), bytes).unwrap();
    let want = "1.25 + 2.500 = 3.8 (7)\nthrough stdout\n2.50 + 1.250 = 3.8 (8)\n";
    for pie in ["-no-pie", "-pie"] {
        let exe = dir.0.join(format!("libc{pie}"));
        let out = Command::new("cc").arg(pie).arg(dir.0.join("libc.o")).arg("-o").arg(&exe).output().unwrap();
        assert!(out.status.success(), "cc {pie}: {}", String::from_utf8_lossy(&out.stderr));
        let out = Command::new(&exe).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), want, "{pie}");
        assert_eq!(out.status.code(), Some(0), "{pie}");
    }
}

#[test]
fn several_results() {
    check(
        "pairs",
        r#"
fn @divmod(i64, i64) -> (i64, i64) {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = sdiv v0, v1
  v3:i64 = srem v0, v1
  retx 1, v3
  ret v2
}

fn @mixed(f64) -> (i64, f64) {
b0:
  v0:f64 = param 0
  v1:i64 = fptosi v0
  v2:f64 = fadd v0, v0
  retx 1, v2
  ret v1
}

export fn @main() -> i64 {
b0:
  v0:i64 = iconst 47
  v1:i64 = iconst 10
  v2:i64 = call @divmod(v0, v1)
  v3:i64 = result v2, 1
  v4:i64 = iconst 100
  v5:i64 = mul v2, v4
  v6:i64 = add v5, v3
  v7:f64 = fconst 2.5
  v8:i64 = call @mixed(v7)
  v9:f64 = result v8, 1
  v10:i64 = fptosi v9
  v11:i64 = add v6, v10
  v12:i64 = add v11, v8
  ret v12
}
"#,
    );
}

/// Results beyond the registers of the convention (rax, rdx, rcx and r8, xmm0
/// to xmm7) are refused, not written where a caller that reads only the first
/// ones has nothing for them.
#[test]
fn too_many_results_are_refused() {
    // `ints` integer results, then `floats` float ones.
    let types = |ints: usize, floats: usize| -> Vec<&str> {
        std::iter::repeat_n("i64", ints).chain(std::iter::repeat_n("f64", floats)).collect()
    };
    let value = |t: &str| if t == "f64" { "v1" } else { "v0" };
    // The function, and a caller that reads them all.
    let function = |t: &[&str]| {
        let extra: String = (1..t.len()).map(|i| format!("  retx {i}, {}\n", value(t[i]))).collect();
        let body = format!("  v0:i64 = iconst 1\n  v1:f64 = fconst 1.5\n{extra}  ret {}\n", value(t[0]));
        format!("fn @many() -> ({}) {{\nb0:\n{body}}}\n", t.join(", "))
    };
    let caller = |t: &[&str]| {
        let reads: String = (1..t.len()).map(|i| format!("  v{i}:{} = result v0, {i}\n", t[i])).collect();
        format!("fn @f() -> {0} {{\nb0:\n  v0:{0} = call @g()\n{reads}  ret v0\n}}\n", t[0])
    };
    let compile = |text: String| ryvex_x64::compile_function(&parse::function(&text).unwrap());
    compile(function(&types(4, 8))).unwrap();
    compile(caller(&types(4, 8))).unwrap();
    for t in [types(5, 0), types(1, 9)] {
        let e = compile(function(&t)).unwrap_err();
        assert_eq!(e.to_string(), "@many: more results than the registers of x86-64 hold");
        let e = compile(caller(&t)).unwrap_err();
        assert_eq!(e.to_string(), "@f: v0 reads more results than the registers of x86-64 hold");
    }
    // On Windows, a call keeps xmm6 and the registers after it.
    let windows = |text: String| ryvex_x64::win64::compile_function(&parse::function(&text).unwrap(), &|_| false);
    windows(function(&types(4, 6))).unwrap();
    let e = windows(function(&types(1, 7))).unwrap_err();
    assert_eq!(e.to_string(), "@many: more results than the registers of x86-64 Windows hold");
}

/// `stackargs`: the address of the first argument on the stack, the
/// seventh of integers on System V (the fifth on Windows, after the 32
/// bytes below it that the caller leaves). System V has nothing below
/// them that a function may write: a number of bytes is refused there.
#[test]
fn the_arguments_on_the_stack_have_an_address() {
    let eighth = |n: u32| {
        format!(
            "fn @eighth(i64, i64, i64, i64, i64, i64, i64, i64) -> i64 {{
b0:
  v0:ptr = stackargs {n}
  v1:i64 = load v0+8
  ret v1
}}
"
        )
    };
    let text = eighth(0)
        + "export fn @main() -> i32 {
b0:
  v0:i64 = iconst 1
  v1:i64 = iconst 2
  v2:i64 = iconst 3
  v3:i64 = iconst 4
  v4:i64 = iconst 5
  v5:i64 = iconst 6
  v6:i64 = iconst 7
  v7:i64 = iconst 48
  v8:i64 = call @eighth(v0, v1, v2, v3, v4, v5, v6, v7)
  v9:i32 = trunc v8
  ret v9
}
";
    let m = parse::module(&text).unwrap();
    verify::module(&m).unwrap();
    let exe = ryvex_x64::compile_executable(&m).unwrap();
    let dir = TempDir::new("stackargs");
    let path = dir.0.join("stackargs");
    std::fs::write(&path, exe).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut tries = 0;
    let out = loop {
        match Command::new(&path).output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => break r.unwrap(),
        }
    };
    assert_eq!(out.status.code(), Some(48));
    let e = ryvex_x64::compile_function(&parse::function(&eighth(16)).unwrap()).unwrap_err();
    assert_eq!(e.to_string(), "@eighth: stackargs 16: x86-64 (System V) has 0 bytes below the arguments on the stack");
    let windows = |n| ryvex_x64::win64::compile_function(&parse::function(&eighth(n)).unwrap(), &|_| false);
    windows(32).unwrap();
    let e = windows(48).unwrap_err();
    assert_eq!(e.to_string(), "@eighth: stackargs 48: x86-64 Windows has 32 bytes below the arguments on the stack");
}

/// Fourteen arguments read after a call: those of the stack stay where the
/// caller put them, the function writes none of them again; an `i32` among
/// them is cleared of what is above it.
#[test]
fn arguments_stay_on_the_stack() {
    let types = |n: usize| if n == 9 { "i32" } else { "i64" };
    let of = |f: &dyn Fn(usize) -> String| (0..14).map(f).collect::<Vec<_>>().join(", ");
    let mut text =
        String::from("fn @twice(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = add v0, v0\n  ret v1\n}\n\n");
    text += &format!("fn @many({}) -> i64 {{\nb0:\n", of(&|n| types(n).into()));
    (0..14).for_each(|n| text += &format!("  v{n}:{} = param {n}\n", types(n)));
    text += "  v14:i64 = iconst 3\n  v15:i64 = zext v9\n  v16:i64 = call @twice(v0)\n";
    let mut last = 16;
    for n in 0..14 {
        let arg = if n == 9 { 15 } else { n };
        text += &format!("  v{}:i64 = mul v{last}, v14\n  v{}:i64 = add v{}, v{arg}\n", last + 1, last + 2, last + 1);
        last += 2;
    }
    text += &format!("  ret v{last}\n}}\n\nexport fn @main() -> i32 {{\nb0:\n");
    (0..14).for_each(|n| text += &format!("  v{n}:{} = iconst {}\n", types(n), 7 * n + 1));
    text += &format!("  v14:i64 = call @many({})\n", of(&|n| format!("v{n}")));
    let want = (0..14).fold(2u64, |x, n| 3 * x + 7 * n + 1);
    text += &format!("  v15:i64 = iconst {want}\n  v16:i64 = sub v14, v15\n  v17:i8 = icmp ne v16, v18\n");
    let text = text.replace("  v16:i64 = sub", "  v18:i64 = iconst 0\n  v16:i64 = sub")
        + "  v19:i32 = zext v17\n  ret v19\n}\n";
    let m = parse::module(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    verify::module(&m).unwrap();
    check("args", &text);
    // mov [rsp + n], r10 (or r11): what a value copied from the stack to
    // the stack takes.
    let code = ryvex_x64::compile_function(m.function("many").unwrap()).unwrap().code;
    let stored =
        code.windows(4).filter(|w| w[0] == 0x4c && w[1] == 0x89 && matches!(w[2], 0x54 | 0x5c) && w[3] == 0x24);
    assert_eq!(stored.count(), 0);
}

/// `ctz`, `clz` and `bswap` on edge values and in a loop.
#[test]
fn operations_on_bits() {
    use ryvex_codegen::cpu::Features;
    let text = include_str!("../../ryvex-ir/tests/bits.ry-ir");
    check_for("bits", text, Features::BASELINE);
    check_for("bits-bmi", text, Features::X86_64_V3);
}

/// The bits of a mask, the lowest first and the highest first, each added
/// to the offset of a round table: `tzcnt` and `bsr` of a value known not to
/// be 0, the addresses of prefetches, and the flags of an `and` that a load
/// follows.
#[test]
fn bits_of_a_mask_that_is_not_zero() {
    use ryvex_codegen::cpu::Features;
    let text = r#"
data mut @t align 4 = zeroes 256
fn @bits(i64, i32) -> i64 {
b0:
  v0:i64 = param 0
  v1:i32 = param 1
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  v4:i32 = iconst 63
  v5:i64 = iconst 2
  v6:ptr = addr @t
  v7:i32 = iconst 0
  v8:i64 = iconst 31
  br v0, b1, b4
b1:
  v10:i64 = phi [b0: v0], [b3: v32]
  v11:i64 = phi [b0: v2], [b3: v30]
  v12:i64 = ctz v10
  v13:i64 = clz v10
  v14:i32 = trunc v12
  v15:i32 = add v14, v1
  v16:i32 = and v15, v4
  v17:i64 = zext v16
  v18:i64 = shl v17, v5
  v9:ptr = bitcast v18
  v19:ptr = add v6, v9
  v20:i32 = load v19
  v21:i8 = icmp eq v16, v7
  v22:i64 = zext v20
  v23:i64 = mul v11, v8
  v24:i64 = add v23, v13
  v25:i64 = add v24, v22
  br v21, b3, b2
b2:
  asm volatile anywhere "prefetcht0 %0" [mem v19]
  asm volatile anywhere "prefetchw %0" [mem v19+64]
  store v14, v19
  v26:i64 = add v25, v17
  jump b3
b3:
  v30:i64 = phi [b1: v25], [b2: v26]
  v31:i64 = sub v10, v3
  v32:i64 = and v10, v31
  br v32, b1, b4
b4:
  v40:i64 = phi [b0: v2], [b3: v30]
  ret v40
}
export fn @main() -> i32 {
b0:
  v0:i64 = iconst -8070450532247928831
  v1:i32 = iconst 1
  v2:i64 = call @bits(v0, v1)
  v3:i64 = iconst 6148914691236517205
  v4:i32 = iconst 60
  v5:i64 = call @bits(v3, v4)
  v6:i64 = iconst 0
  v7:i64 = call @bits(v6, v1)
  v8:i64 = add v2, v5
  v9:i64 = add v8, v7
  v10:i64 = iconst 32
  v11:i64 = lshr v9, v10
  v12:i64 = xor v9, v11
  v13:i32 = trunc v12
  v14:i32 = iconst 255
  v15:i32 = and v13, v14
  ret v15
}
"#;
    check_for("mask", text, Features::BASELINE);
    check_for("mask-bmi", text, Features::X86_64_V3);
    let m = parse::module(text).unwrap();
    let code =
        ryvex_codegen::cpu::with(Features::BASELINE, || ryvex_x64::compile_function(m.function("bits").unwrap()));
    let code = code.unwrap().code;
    let has = |bytes: &[u8]| code.windows(bytes.len()).any(|w| w == bytes);
    // No `mov r32, 64` nor `mov r32, 127` before them, and the two
    // prefetches where the address is.
    let imm = |k: u8| code.windows(5).any(|w| w[0] & 0xf8 == 0xb8 && w[1..] == [k, 0, 0, 0]);
    assert!(!imm(64) && !imm(127) && has(&[0x0f, 0xbd]) && has(&[0x0f, 0x18]) && has(&[0x0f, 0x0d]), "{code:02x?}");
}

/// The roundings of floats to integers on edge values, of `f64` and `f32`,
/// scalar and in vectors, and the bits of floats put together as
/// `copysign` and `fabs` are written: without SSE4.1 (computed by
/// `ryvex_codegen::rounding`), with it (`roundsd`, `roundpd`) and with AVX2
/// (`vroundsd`, the vectors of 32 bytes in ymm registers).
#[test]
fn roundings_of_floats() {
    use ryvex_codegen::cpu::Features;
    let text = include_str!("../../ryvex-ir/tests/roundings.ry-ir");
    check_for("roundings-sse2", text, Features::BASELINE);
    check_for("roundings-sse4.1", text, Features::BASELINE.with(Features::SSE4_1));
    check_for("roundings-avx2", text, Features::X86_64_V3);
}

/// The multiplication-additions of floats on edge values: with FMA
/// (`-mfma`, as `-march=x86-64-v3`), `vfmadd231sd` and its family, rounded
/// once, the negations taken in (`vfnmadd`, `vfmsub`, `vfnmsub`), on a
/// processor that has it; without, calls to `fma` and `fmaf` of the C
/// library, and `fmuladd` a multiplication then an addition, which runs as
/// the interpreter computes it. AVX2 alone does not fuse, as with clang.
#[test]
fn fused_multiplication_additions() {
    use ryvex_codegen::Backend;
    use ryvex_codegen::cpu::{self, Features};
    let text = include_str!("../../ryvex-ir/tests/fma.ry-ir");
    let m = parse::module(text).unwrap();
    let fma = Features::BASELINE.with(Features::FMA);
    let code = |features| {
        let obj = cpu::with(features, || ryvex_x64::X64.compile(&m)).unwrap();
        let f = obj.functions.iter().find(|f| f.name == "cases_f64").unwrap().clone();
        let called: Vec<String> = obj.functions.iter().flat_map(|f| &f.relocs).map(|r| r.symbol.clone()).collect();
        (f.code, called)
    };
    let (fused, called) = code(fma);
    assert!(!called.iter().any(|s| s == "fma" || s == "fmaf"), "{called:?}");
    // vfmadd231sd and vfnmsub231sd (VEX: C4 E2 W1 ... B9, BF), whose
    // registers the allocator chose.
    let has = |code: &[u8], op: u8| code.windows(4).any(|w| w[0] == 0xc4 && w[1] & 0x1f == 2 && w[3] == op);
    assert!(has(&fused, 0xb9) && has(&fused, 0xbf), "{fused:02x?}");
    for features in [Features::BASELINE, Features::X86_64_V3.without(Features::FMA)] {
        let (_, called) = code(features);
        assert!(called.iter().any(|s| s == "fma") && called.iter().any(|s| s == "fmaf"), "{called:?}");
    }
    let fmuladd: String = text.lines().map(|l| l.replace(" = fma v", " = fmuladd v") + "\n").collect();
    check_for("fmuladd", &fmuladd, Features::BASELINE);
    // Loads read once: the memory operand of the instruction, the addend
    // (`vfmadd213sd`) or a factor (`vfmadd231sd`, `vfmadd132sd`).
    let once = "fn @once() {
b0:
  v0:ptr = addr @f64s
  v1:f64 = load v0+24
  v2:f64 = load v0+32
  v3:f64 = fconst -1.0
  v4:f64 = fma v1, v2, v3
  call @show64(v4)
  v5:f64 = load v0+24
  v6:f64 = fconst 10.0
  v7:f64 = load v0+40
  v8:f64 = fneg v5
  v9:f64 = fma v8, v6, v7
  call @show64(v9)
  v10:f64 = load v0+0
  v11:f64 = load v0+8
  v12:f64 = load v0+16
  v13:f64 = fma v10, v11, v12
  v14:f64 = fadd v13, v10
  call @show64(v14)
  ret
}
";
    let with_once = text.replace("  call @cases_f32()\n", "  call @cases_f32()\n  call @once()\n") + once;
    let m = parse::module(&with_once).unwrap();
    let obj = cpu::with(fma, || ryvex_x64::X64.compile(&m)).unwrap();
    let f = obj.functions.iter().find(|f| f.name == "once").unwrap();
    // C4 E2 W1.vvvv.1 op modrm: a memory operand (mod below 3).
    let mem = |op: u8| f.code.windows(5).any(|w| w[0] == 0xc4 && w[1] & 0x1f == 2 && w[3] == op && w[4] >> 6 != 3);
    assert!(mem(0xa9) || mem(0x99) || mem(0xb9), "{:02x?}", f.code);
    if Features::native().is_some_and(|n| n.has(fma)) {
        check_for("fma", &with_once, fma);
        check_for("fma-avx2", text, Features::X86_64_V3);
    }
}

/// Of several NaN operands, `fma` gives the first, quieted, in the order
/// `a`, `b`, `c`, as the interpreter (and clang's folding) has it: the
/// processor gives the first NaN of the formula of the instruction, so each
/// form RYVEX chooses has `a` as its first factor: `vfmadd231sd` (the
/// destination the addend), `vfmadd132sd` (`a`), `vfmadd213sd` (`b`), with
/// an operand in memory too (`b` or `c`, never `a` alone).
#[test]
fn fma_gives_the_first_nan() {
    use ryvex_codegen::Backend;
    use ryvex_codegen::cpu::{self, Features};
    let fma_text = include_str!("../../ryvex-ir/tests/fma.ry-ir");
    let hex = &fma_text[fma_text.find("fn @hex").unwrap()..fma_text.find("fn @show64").unwrap()];
    // The operands of each case: n1 and n2 quiet NaNs of both signs, n3 a
    // signalling one, 1.0.
    let (n1, n2, n3, one) = (0x7ff8_0000_0000_0001u64, 0xfff8_0000_0000_0002, 0x7ff0_0000_0000_0003, 1f64.to_bits());
    let cases = [[n1, n2, n3], [n1, n2, one], [one, n2, n3], [n1, one, n3], [n3, n2, n1], [one, one, n3]];
    let mut text = String::new();
    for (k, case) in cases.iter().enumerate() {
        let bytes: String = case.iter().flat_map(|x| x.to_le_bytes()).map(|b| format!("\\x{b:02x}")).collect();
        text += &format!("data @case{k} align 8 = \"{bytes}\"\n");
    }
    text += hex;
    text += "
fn @keep(f64, f64) {
b0:
  ret
}

fn @reg231(f64, f64, f64) -> f64 {
b0:
  v0:f64 = param 0
  v1:f64 = param 1
  v2:f64 = param 2
  v3:f64 = fma v0, v1, v2
  ret v3
}

fn @reg132(f64, f64, f64) -> f64 {
b0:
  v0:f64 = param 0
  v1:f64 = param 1
  v2:f64 = param 2
  v3:f64 = fma v0, v1, v2
  call @keep(v1, v2)
  ret v3
}

fn @reg213(f64, f64, f64) -> f64 {
b0:
  v0:f64 = param 0
  v1:f64 = param 1
  v2:f64 = param 2
  v3:f64 = fma v0, v1, v2
  call @keep(v0, v2)
  ret v3
}

fn @mem_c(ptr) -> f64 {
b0:
  v0:ptr = param 0
  v1:f64 = load v0+0
  v2:f64 = load v0+8
  v3:f64 = load v0+16
  v4:f64 = fma v1, v2, v3
  ret v4
}

fn @mem_b(f64, ptr, f64) -> f64 {
b0:
  v0:f64 = param 0
  v1:ptr = param 1
  v2:f64 = param 2
  v3:f64 = load v1+8
  v4:f64 = fma v0, v3, v2
  ret v4
}

fn @mem_b132(f64, ptr, f64) -> f64 {
b0:
  v0:f64 = param 0
  v1:ptr = param 1
  v2:f64 = param 2
  v3:f64 = load v1+8
  v4:f64 = fma v0, v3, v2
  call @keep(v2, v2)
  ret v4
}

fn @mem_a(ptr, f64, f64) -> f64 {
b0:
  v0:ptr = param 0
  v1:f64 = param 1
  v2:f64 = param 2
  v3:f64 = load v0+0
  v4:f64 = fma v3, v1, v2
  ret v4
}

fn @single(f64, f64, f64) -> f64 {
b0:
  v0:f64 = param 0
  v1:f64 = param 1
  v2:f64 = param 2
  v3:f32 = fptrunc v0
  v4:f32 = fptrunc v1
  v5:f32 = fptrunc v2
  v6:f32 = fma v3, v4, v5
  v7:f64 = fpext v6
  ret v7
}

export fn @main() -> i32 {
b0:
";
    let mut n = 0;
    for k in 0..cases.len() {
        let (p, a, b, c) = (n, n + 1, n + 2, n + 3);
        text += &format!(
            "  v{p}:ptr = addr @case{k}\n  v{a}:f64 = load v{p}+0\n  v{b}:f64 = load v{p}+8\n  v{c}:f64 = load v{p}+16\n"
        );
        n += 4;
        for call in [
            format!("reg231(v{a}, v{b}, v{c})"),
            format!("reg132(v{a}, v{b}, v{c})"),
            format!("reg213(v{a}, v{b}, v{c})"),
            format!("mem_c(v{p})"),
            format!("mem_b(v{a}, v{p}, v{c})"),
            format!("mem_b132(v{a}, v{p}, v{c})"),
            format!("mem_a(v{p}, v{b}, v{c})"),
            format!("single(v{a}, v{b}, v{c})"),
        ] {
            text += &format!("  v{n}:f64 = call @{call}\n  v{}:i64 = bitcast v{n}\n  call @hex(v{})\n", n + 1, n + 1);
            n += 2;
        }
    }
    text += &format!("  v{n}:i32 = iconst 0\n  ret v{n}\n}}\n");
    let m = parse::module(&text).unwrap();
    // What the interpreter gives: the first NaN of each case, quieted.
    let want = interp::run(&m, "main", &[], 10_000_000).unwrap();
    let lines: Vec<&str> = std::str::from_utf8(&want.stdout).unwrap().lines().collect();
    let first = |case: &[u64; 3]| {
        let x = case.iter().find(|&&x| f64::from_bits(x).is_nan()).unwrap();
        format!("{:016x}", x | 1 << 51)
    };
    for (k, case) in cases.iter().enumerate() {
        assert_eq!(lines[k * 8], first(case), "case {k}");
    }
    // Each form, and each operand in memory, but `a`.
    let obj = cpu::with(Features::BASELINE.with(Features::FMA), || ryvex_x64::X64.compile(&m)).unwrap();
    let code = |name: &str| obj.functions.iter().find(|f| f.name == name).unwrap().code.clone();
    let op = |code: &[u8], op: u8, mem: bool| {
        code.windows(5).any(|w| w[0] == 0xc4 && w[1] & 0x1f == 2 && w[3] == op && (w[4] >> 6 != 3) == mem)
    };
    for (name, form, mem) in [
        ("reg231", 0xb9, false),
        ("reg132", 0x99, false),
        ("reg213", 0xa9, false),
        ("mem_c", 0xa9, true),
        ("mem_b", 0xb9, true),
        ("mem_b132", 0x99, true),
        ("mem_a", 0xb9, false),
    ] {
        assert!(op(&code(name), form, mem), "{name}: {:02x?}", code(name));
    }
    if Features::native().is_some_and(|n| n.has(Features::FMA)) {
        check_for("fma-nans", &text, Features::BASELINE.with(Features::FMA));
    }
}

/// The multiplication-additions of vectors of floats, lane by lane: with
/// FMA, `vfmadd231pd` and its family on xmm registers and, with AVX, on ymm
/// registers, a load read once their operand in memory, a negated factor
/// or addend taken in (`vfnmadd231pd`, `vfmsub231pd`); without, `fma` a
/// call per lane and `fmuladd` `mulpd` then `addpd` (`vmulpd`, `vaddpd`
/// with AVX), as clang computes `llvm.fma.v4f64` and `llvm.fmuladd.v4f64`
/// there. Each runs as the interpreter computes it.
#[test]
fn fused_multiplication_additions_of_vectors() {
    use ryvex_codegen::Backend;
    use ryvex_codegen::cpu::{self, Features};
    let text = include_str!("../../ryvex-ir/tests/fma_vectors.ry-ir");
    let m = parse::module(text).unwrap();
    let fma = Features::X86_64_V3;
    let code = |features| {
        let obj = cpu::with(features, || ryvex_x64::X64.compile(&m)).unwrap();
        let f = obj.functions.iter().find(|f| f.name == "vectors").unwrap().clone();
        let called = f.relocs.iter().filter(|r| r.symbol == "fma" || r.symbol == "fmaf").count();
        (f.code, called)
    };
    // C4 E2 W.vvvv.L.01 op modrm: vfmadd231pd (B8), vfmadd213ps (A8)...,
    // of 32 bytes (L), one with a memory operand (mod below 3).
    let packed = |code: &[u8], op: u8, wide: bool, memory: bool| {
        code.windows(5).any(|w| {
            w[0] == 0xc4
                && w[1] & 0x1f == 2
                && w[2] & 4 == (wide as u8) << 2
                && w[3] == op
                && (w[4] >> 6 != 3) == memory
        })
    };
    let (fused, called) = code(fma);
    assert_eq!(called, 0);
    for wide in [false, true] {
        assert!(packed(&fused, 0xb8, wide, false) && packed(&fused, 0xa8, wide, true), "{fused:02x?}");
        // vfnmadd, vfmsub, vfnmsub (231, 213 or 132).
        for op in [0xbc, 0xba, 0xbe] {
            let any = [op, op - 0x10, op - 0x20].into_iter().any(|op| packed(&fused, op, wide, false));
            assert!(any, "{op:02x}: {fused:02x?}");
        }
    }
    // Without FMA: a call per lane of each `fma` (2 + 4 lanes of the four
    // f64x2 and f32x4, 4 + 8 of the two f64x4 and f32x8, then the seven of
    // each type that are not of the loop, and its two).
    let lanes = 4 * (2 + 4) + 2 * (4 + 8) + 7 * (2 + 4 + 4 + 8) + 4 + 8;
    for features in [Features::BASELINE, Features::X86_64_V3.without(Features::FMA)] {
        let (code, called) = code(features);
        assert_eq!(called, lanes);
        assert!(!packed(&code, 0xb8, false, false) && !packed(&code, 0xa8, false, true), "{code:02x?}");
    }
    check_for("fma-vectors-sse2", text, Features::BASELINE);
    check_for("fma-vectors-avx2", text, Features::X86_64_V3.without(Features::FMA));
    if Features::native().is_some_and(|n| n.has(fma)) {
        check_for("fma-vectors", text, fma);
        check_for("fma-vectors-128", text, Features::BASELINE.with(Features::FMA));
    }
}

/// Loads out of a loop that are operands of its multiplication-additions: the
/// second factor and the addend are read again from memory, the first factor
/// never is (of two factors that are NaN, the instruction would give the
/// other): it is in a register.
#[test]
fn factors_and_addends_read_again() {
    let text = r#"
data mut @s align 8 = zeroes 40
export fn @main() -> i32 {
b0:
  v1:ptr = addr @s
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  v4:i64 = iconst 9
  v5:f64 = fconst 0
  v6:f64 = fconst 2
  v7:f64 = fconst 3
  v8:f64 = fconst 5
  store v6, v1 typed f64 in 1 at 0 to 8
  store v7, v1+8 typed f64 in 1 at 8 to 16
  store v8, v1+16 typed f64 in 1 at 16 to 24
  jump b1
b1:
  v9:f64 = load v1 typed f64 in 1 at 0 to 8
  v10:f64 = load v1+8 typed f64 in 1 at 8 to 16
  v11:f64 = load v1+16 typed f64 in 1 at 16 to 24
  jump b2
b2:
  v12:i64 = phi [b1: v2], [b2: v20]
  v13:f64 = phi [b1: v5], [b2: v17]
  v14:f64 = phi [b1: v5], [b2: v18]
  v15:f64 = phi [b1: v5], [b2: v19]
  v16:f64 = sitofp v12
  v17:f64 = fmuladd v9, v16, v13
  v18:f64 = fmuladd v16, v10, v14
  v19:f64 = fmuladd v16, v16, v11
  store v16, v1+24 typed f64 in 1 at 24 to 32
  v20:i64 = add v12, v3
  v21:i8 = icmp ult v20, v4
  br v21, b2, b3
b3:
  v22:f64 = fadd v17, v18
  v23:f64 = fadd v22, v19
  v24:i64 = fptosi v23
  v25:i32 = trunc v24
  ret v25
}
"#;
    use ryvex_codegen::cpu::{self, Features};
    check_for("reread-fma", text, Features::BASELINE);
    let m = parse::module(text).unwrap();
    for features in [Features::BASELINE.with(Features::FMA), Features::X86_64_V3] {
        cpu::with(features, || ryvex_codegen::Backend::compile(&ryvex_x64::X64, &m)).unwrap();
        if Features::native().is_some_and(|f| f.has(features)) {
            check_for("reread-fma-native", text, features);
        }
    }
}

/// Loads out of a loop that the operations of the loop read again from
/// memory (`ryvex_codegen::reread`): `s->x`, which the inner loop
/// subtracts from, and `s->a + s->b`, the stores of that loop being to
/// other members of the structure. Without AVX, `movsd d, [s]` in place of `movaps d, x`: no copy
/// of a float is left. With AVX, `s->a` and `s->b` stay in registers: an
/// instruction reads one operand from memory.
#[test]
fn loads_read_again_by_the_operations() {
    let text = r#"
data mut @a align 8 = zeroes 64
data mut @s align 8 = zeroes 40
export fn @main() -> i32 {
b0:
  v0:ptr = addr @a
  v1:ptr = addr @s
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  v4:i64 = iconst 8
  v5:i64 = iconst 3
  v6:f64 = fconst 2.5
  v7:i64 = iconst 4
  v8:f64 = fconst 0
  store v6, v1 typed f64 in 1 at 0 to 8
  v61:f64 = fconst 0.25
  store v61, v1+16 typed f64 in 1 at 16 to 24
  store v6, v1+24 typed f64 in 1 at 24 to 32
  jump b1
b1:
  v10:i64 = phi [b0: v2], [b3: v30]
  v11:f64 = phi [b0: v8], [b3: v24]
  v12:f64 = load v1 typed f64 in 1 at 0 to 8
  v62:f64 = load v1+16 typed f64 in 1 at 16 to 24
  v63:f64 = load v1+24 typed f64 in 1 at 24 to 32
  jump b2
b2:
  v13:i64 = phi [b1: v2], [b2: v21]
  v14:f64 = phi [b1: v11], [b2: v24]
  v15:i64 = shl v13, v5
  v16:ptr = bitcast v15
  v17:ptr = add v0, v16
  v18:f64 = load v17 typed f64
  v19:f64 = fsub v12, v18
  v64:f64 = fadd v62, v63
  v65:f64 = fadd v19, v64
  v24:f64 = fadd v14, v65
  v20:i64 = load v1+8 typed i64 in 1 at 8 to 16
  v22:i64 = add v20, v3
  store v22, v1+8 typed i64 in 1 at 8 to 16
  v66:i64 = load v1+32 typed i64 in 1 at 32 to 40
  v67:i64 = add v66, v20
  store v67, v1+32 typed i64 in 1 at 32 to 40
  v21:i64 = add v13, v3
  v23:i8 = icmp ult v21, v4
  br v23, b2, b3
b3:
  v25:f64 = fconst 1.5
  v26:f64 = fmul v12, v25
  store v26, v1 typed f64 in 1 at 0 to 8
  v27:i64 = shl v10, v5
  v28:ptr = bitcast v27
  v29:ptr = add v0, v28
  store v26, v29 typed f64
  v30:i64 = add v10, v3
  v31:i8 = icmp ult v30, v7
  br v31, b1, b4
b4:
  v40:i64 = fptosi v24
  v41:i64 = load v1+8 typed i64 in 1 at 8 to 16
  v68:i64 = load v1+32 typed i64 in 1 at 32 to 40
  v69:i64 = add v41, v68
  v42:i64 = add v40, v69
  v43:i32 = trunc v42
  ret v43
}
"#;
    use ryvex_codegen::cpu::{self, Features};
    check_for("reread", text, Features::BASELINE);
    let m = parse::module(text).unwrap();
    if Features::native().is_some_and(|f| f.has(Features::AVX2)) {
        check_for("reread-avx", text, Features::X86_64_V3);
    } else {
        cpu::with(Features::X86_64_V3, || ryvex_codegen::Backend::compile(&ryvex_x64::X64, &m)).unwrap();
    }
    let obj = cpu::with(Features::BASELINE, || ryvex_codegen::Backend::compile(&ryvex_x64::X64, &m)).unwrap();
    let code = &obj.functions.iter().find(|f| f.name == "main").expect("main").code;
    // movaps (0F 28 with a register operand, mod 3).
    let copies = code.windows(3).filter(|w| w[0] == 0x0f && w[1] == 0x28 && w[2] >> 6 == 3).count();
    assert_eq!(copies, 0, "{code:02x?}");
}

/// Loads out of a loop that comparisons and multiplication-additions of
/// the loop read again from memory: `s->hi` of `x > hi` (`ucomisd x,
/// [hi]`), `s->lo` of `lo < x` and of `lo == x`, which compare `x` with
/// it, and `s->k` of `x * k + acc` (`vfmadd231sd acc, x, [k]` with FMA, a
/// product then a sum without). The loop counts in `s->n`, whose tag does
/// not alias the floats; the loop after it writes `s->lo`, loaded again
/// before the next one.
#[test]
fn loads_read_again_by_comparisons_and_multiplication_additions() {
    let text = r#"
data mut @a align 8 = zeroes 64
data mut @s align 8 = zeroes 32
export fn @main() -> i32 {
b0:
  v0:ptr = addr @a
  v1:ptr = addr @s
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  v4:i64 = iconst 8
  v5:i64 = iconst 3
  v6:f64 = fconst 2.5
  v7:i64 = iconst 4
  v8:f64 = fconst 0
  v9:f64 = fconst 0.75
  v50:f64 = fconst 6
  v51:f64 = fconst 1.25
  store v6, v1 typed f64 in 1 at 0 to 8
  store v50, v1+8 typed f64 in 1 at 8 to 16
  store v9, v1+16 typed f64 in 1 at 16 to 24
  jump b1
b1:
  v10:i64 = phi [b0: v2], [b3: v30]
  v11:f64 = phi [b0: v8], [b3: v24]
  v12:f64 = load v1 typed f64 in 1 at 0 to 8
  v13:f64 = load v1+8 typed f64 in 1 at 8 to 16
  v14:f64 = load v1+16 typed f64 in 1 at 16 to 24
  jump b2
b2:
  v15:i64 = phi [b1: v2], [b2: v21]
  v16:f64 = phi [b1: v11], [b2: v24]
  v17:i64 = shl v15, v5
  v18:ptr = bitcast v17
  v19:ptr = add v0, v18
  v20:f64 = load v19 typed f64
  v40:i8 = fcmp ogt v20, v13
  v41:i8 = fcmp olt v12, v20
  v42:i8 = fcmp oeq v12, v20
  v43:f64 = fmuladd v20, v14, v16
  v44:f64 = select v40, v43, v16
  v45:f64 = fadd v44, v20
  v24:f64 = select v41, v45, v44
  v46:i64 = zext v40
  v47:i64 = zext v42
  v48:i64 = add v46, v47
  v22:i64 = load v1+24 typed i64 in 1 at 24 to 32
  v23:i64 = add v22, v48
  store v23, v1+24 typed i64 in 1 at 24 to 32
  v21:i64 = add v15, v3
  v25:i8 = icmp ult v21, v4
  br v25, b2, b3
b3:
  v26:f64 = fadd v12, v51
  store v26, v1 typed f64 in 1 at 0 to 8
  v27:i64 = shl v10, v5
  v28:ptr = bitcast v27
  v29:ptr = add v0, v28
  v52:f64 = fmul v26, v6
  store v52, v29 typed f64
  v30:i64 = add v10, v3
  v31:i8 = icmp ult v30, v7
  br v31, b1, b4
b4:
  v32:i64 = fptosi v24
  v33:i64 = load v1+24 typed i64 in 1 at 24 to 32
  v34:i64 = mul v33, v4
  v35:i64 = add v32, v34
  v36:i32 = trunc v35
  ret v36
}
"#;
    use ryvex_codegen::cpu::{self, Features};
    check_for("reread-cmp", text, Features::BASELINE);
    let m = parse::module(text).unwrap();
    if Features::native().is_some_and(|f| f.has(Features::AVX2)) {
        check_for("reread-cmp-avx", text, Features::X86_64_V3);
    }
    let code = |features| {
        let obj = cpu::with(features, || ryvex_codegen::Backend::compile(&ryvex_x64::X64, &m)).unwrap();
        obj.functions.iter().find(|f| f.name == "main").expect("main").code.clone()
    };
    // ucomisd xmm, [mem]: 66, a REX prefix or none, 0F 2E, a memory operand;
    // two more are of the bounds of `i64` where the sum becomes one.
    let sse = code(Features::BASELINE);
    let ucomisd = |w: &[u8]| w[0] == 0x66 && (w[1] == 0x0f || w[1] >> 4 == 4 && w[2] == 0x0f);
    let memory = |w: &[u8]| {
        let (op, modrm) = if w[1] == 0x0f { (w[2], w[3]) } else { (w[3], w[4]) };
        op == 0x2e && modrm >> 6 != 3
    };
    assert_eq!(sse.windows(5).filter(|w| ucomisd(w) && memory(w)).count(), 3 + 2, "{sse:02x?}");
    // vfmadd231sd xmm, xmm, [mem] (C4, map 0F38, B9, a memory operand) and
    // vucomisd xmm, [mem] (C5 with pp 01, 2E, a memory operand) of `hi`
    // alone: with AVX, the choice by `lo < x` is a blend (`vcmpsd`,
    // `vblendvpd`), which reads `lo` in a register.
    let avx = code(Features::X86_64_V3);
    let fma = avx.windows(5).filter(|w| w[0] == 0xc4 && w[1] & 0x1f == 2 && w[3] == 0xb9 && w[4] >> 6 != 3).count();
    assert_eq!(fma, 1, "{avx:02x?}");
    let vucomisd = avx.windows(4).filter(|w| w[0] == 0xc5 && w[1] & 3 == 1 && w[2] == 0x2e && w[3] >> 6 != 3).count();
    assert_eq!(vucomisd, 1 + 2, "{avx:02x?}");
}

/// The bits of a value compared with 0 ([`ryvex_codegen::bits`]), as the
/// interpreter has them.
#[test]
fn bits_compared_with_zero() {
    check("tested_bits", &ryvex_codegen::bits::sample_program());
}

/// `x & mask` read only by what compares it with 0 is not made: `test`, or
/// `bt` for a bit above 31. (The bytes are those of llvm-mc.)
#[test]
fn bits_are_tested_without_an_and() {
    let code = |ty: &str, mask: &str, cond: &str| {
        let text = format!(
            "export fn @f({ty}, {ty}) -> i8 {{\nb0:\n  v0:{ty} = param 0\n  v1:{ty} = {mask}\n  v2:{ty} = and v0, v1\n  \
             v3:{ty} = iconst 0\n  v4:i8 = icmp {cond} v2, v3\n  ret v4\n}}\n"
        );
        ryvex_x64::compile_function(&parse::module(&text).unwrap().functions[0]).unwrap().code
    };
    let cases: [(&str, &str, &str, &[u8]); 7] = [
        // test dil, 4; sete
        ("i32", "iconst 4", "eq", &[0x40, 0xf6, 0xc7, 4, 0x0f, 0x94]),
        // test edi, 0x100; setne
        ("i32", "iconst 256", "ne", &[0xf7, 0xc7, 0, 1, 0, 0, 0x0f, 0x95]),
        // test edi, 0x80; setl: the sign is bit 31, not that of the byte.
        ("i32", "iconst 128", "slt", &[0xf7, 0xc7, 0x80, 0, 0, 0, 0x0f, 0x9c]),
        // test rdi, -4096; setg
        ("i64", "iconst -4096", "sgt", &[0x48, 0xf7, 0xc7, 0, 0xf0, 0xff, 0xff, 0x0f, 0x9f]),
        // bt rdi, 40; setae, setb
        ("i64", "iconst 1099511627776", "eq", &[0x48, 0x0f, 0xba, 0xe7, 40, 0x0f, 0x93]),
        ("i64", "iconst 1099511627776", "ne", &[0x48, 0x0f, 0xba, 0xe7, 40, 0x0f, 0x92]),
        // test edi, esi; setne
        ("i32", "param 1", "ne", &[0x85, 0xf7, 0x0f, 0x95]),
    ];
    for (ty, mask, cond, want) in cases {
        let code = code(ty, mask, cond);
        assert!(code.windows(want.len()).any(|w| w == want), "{ty} {mask} {cond}: {code:02x?}");
    }
}

/// The bytes of `f` of the parameters `params`, whose blocks are `body`.
fn code_of(params: &str, ret: &str, body: &str) -> Vec<u8> {
    let text = format!("export fn @f({params}){ret} {{\n{body}}}\n");
    let m = parse::module(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    ryvex_x64::compile_function(&m.functions[0]).unwrap().code
}

/// Comparisons and tests of what a load reads are made in memory, whatever
/// its size, past other loads, but not past a store. (The bytes are those
/// of llvm-mc.)
#[test]
fn comparisons_read_memory() {
    let icmp = |ty: &str, op: &str, k: i64, cond: &str, between: &str| {
        let made = if op.is_empty() { String::new() } else { format!("  v4:{ty} = {op}\n") };
        let x = if op.is_empty() { "v2" } else { "v4" };
        code_of(
            "ptr, ptr",
            " -> i8",
            &format!(
                "b0:\n  v0:ptr = param 0\n  v1:ptr = param 1\n  v2:{ty} = load v0+4\n{between}  \
                 v3:{ty} = iconst {k}\n{made}  v5:i8 = icmp {cond} {x}, v3\n  ret v5\n"
            ),
        )
    };
    let cases: [(&str, &str, i64, &str, &[u8]); 7] = [
        // cmp byte [rdi + 4], 69; sete
        ("i8", "", 69, "eq", &[0x80, 0x7f, 4, 69, 0x0f, 0x94]),
        // cmp byte [rdi + 4], -128; setl
        ("i8", "", -128, "slt", &[0x80, 0x7f, 4, 0x80, 0x0f, 0x9c]),
        // cmp word [rdi + 4], -1; setb
        ("i16", "", -1, "ult", &[0x66, 0x83, 0x7f, 4, 0xff, 0x0f, 0x92]),
        // test byte [rdi + 5], 1; setne
        ("i32", "and v2, v6", 0, "ne", &[0xf6, 0x47, 5, 1, 0x0f, 0x95]),
        // test dword [rdi + 4], 0x101; sete
        ("i32", "and v2, v7", 0, "eq", &[0xf7, 0x47, 4, 1, 1, 0, 0, 0x0f, 0x94]),
        // test byte [rdi + 9], 1; sete: a bit above 31.
        ("i64", "and v2, v8", 0, "eq", &[0xf6, 0x47, 9, 1, 0x0f, 0x94]),
        // test qword [rdi + 4], -4096; setne
        ("i64", "and v2, v9", 0, "ne", &[0x48, 0xf7, 0x47, 4, 0, 0xf0, 0xff, 0xff, 0x0f, 0x95]),
    ];
    for (ty, op, k, cond, want) in cases {
        let masks = match op.rsplit_once("v").and_then(|(_, n)| n.parse().ok()) {
            Some(n @ 6..=9) => format!("  v{n}:{ty} = iconst {}\n", [256i64, 257, 1 << 40, -4096][n - 6]),
            _ => String::new(),
        };
        let has = |code: &[u8]| code.windows(want.len()).any(|w| w == want);
        let code = icmp(ty, op, k, cond, &masks);
        assert!(has(&code), "{ty} {op} {k} {cond}: {code:02x?}");
        // Past another load, not past a store.
        let code = icmp(ty, op, k, cond, &format!("{masks}  v10:i64 = load v1\n  store v10, v1+8\n"));
        assert!(!has(&code), "{ty} {op} {k} {cond}: {code:02x?}");
    }
    // A load that a branch reads: cmp dword [rdi], 0; jcc. And with a load
    // between them.
    for between in ["", "  v2:i64 = load v0+8\n"] {
        let code = code_of(
            "ptr",
            " -> i32",
            &format!(
                "b0:\n  v0:ptr = param 0\n  v1:i32 = load v0\n{between}  v3:i32 = iconst 3\n  v4:i32 = iconst 4\n  \
                 br v1, b1, b2\nb1:\n  ret v3\nb2:\n  ret v4\n"
            ),
        );
        assert!(code.windows(3).any(|w| w == [0x83, 0x3f, 0]), "{code:02x?}");
    }
    // A pointer moved in memory: add qword [rdi], 16; and by a value of the
    // other side: add [rdi], rsi.
    for (other, want) in [("iconst 16", &[0x48u8, 0x83, 7, 16][..]), ("param 1", &[0x48, 0x01, 0x37])] {
        let code = code_of(
            "ptr, i64",
            "",
            &format!(
                "b0:\n  v0:ptr = param 0\n  v3:i64 = {other}\n  v1:ptr = load v0\n  v2:i64 = bitcast v1\n  \
                 v4:i64 = add v2, v3\n  v5:ptr = bitcast v4\n  store v5, v0\n  ret\n"
            ),
        );
        assert!(code.windows(want.len()).any(|w| w == want), "{code:02x?}");
    }
}

/// The same, run: each comparison of each size, of values whose bits above
/// or below would change it.
#[test]
fn comparisons_in_memory_as_the_interpreter() {
    let mut text = String::from("data mut @xs align 8 = zeroes 32\nexport fn @main() -> i32 {\nb0:\n");
    text += "  v0:ptr = addr @xs\n  v1:i64 = iconst -9114861777597660799\n  store v1, v0\n  v2:i64 = iconst 0\n";
    text += "  v3:i64 = iconst 31\n  jump b1\nb1:\n";
    let (mut v, mut block) = (4, 1);
    let mut sum = 2;
    for (ty, bytes) in [("i8", 1), ("i16", 2), ("i32", 4), ("i64", 8)] {
        for cond in ["eq", "ne", "slt", "sge", "sgt", "ult", "uge", "ugt"] {
            for (k, mask) in [(1i64, 0i64), (-127, 0), (0, 0), (0, 1), (0, 0x80), (0, -128)] {
                let off = (v as i64 * bytes) % 8;
                text += &format!("  v{v}:{ty} = load v0+{off}\n  v{}:{ty} = iconst {k}\n", v + 1);
                let mut x = v;
                if mask != 0 {
                    text += &format!("  v{}:{ty} = iconst {mask}\n  v{}:{ty} = and v{v}, v{}\n", v + 2, v + 3, v + 2);
                    x = v + 3;
                }
                text += &format!("  v{}:i8 = icmp {cond} v{x}, v{}\n", v + 4, v + 1);
                // Half of them by a branch.
                if (v / 7) % 2 == 0 {
                    text += &format!("  v{}:i64 = zext v{}\n", v + 5, v + 4);
                } else {
                    let b = block;
                    text += &format!(
                        "  br v{}, b{}, b{}\nb{}:\n  jump b{}\nb{}:\n  v{}:i64 = phi [b{b}: v2], [b{}: v3]\n",
                        v + 4,
                        b + 1,
                        b + 2,
                        b + 1,
                        b + 2,
                        b + 2,
                        v + 5,
                        b + 1
                    );
                    block += 2;
                }
                text += &format!("  v{}:i64 = mul v{sum}, v3\n  v{}:i64 = add v{}, v{}\n", v + 6, v + 7, v + 6, v + 5);
                sum = v + 7;
                v += 9;
            }
        }
    }
    text += &format!(
        "  v{v}:i64 = lshr v{sum}, v3\n  v{}:i64 = xor v{v}, v{sum}\n  v{}:i64 = iconst 251\n  \
         v{}:i64 = urem v{}, v{}\n  v{}:i32 = trunc v{}\n  ret v{}\n}}\n",
        v + 1,
        v + 2,
        v + 3,
        v + 1,
        v + 2,
        v + 4,
        v + 3,
        v + 4
    );
    check("compared-in-memory", &text);
}

/// A `switch` whose table has an entry for all that three bits may be is
/// not compared with the length of the table.
#[test]
fn a_table_of_all_the_values_needs_no_comparison() {
    let f = "fn @f(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 7
  v2:i64 = iconst 3
  v3:i64 = iconst 0
  jump b1
b1:
  v4:i64 = phi [b0: v0], [b2: v7], [b3: v7], [b4: v7], [b5: v7]
  v5:i64 = phi [b0: v3], [b2: v8], [b3: v9], [b4: v10], [b5: v11]
  v6:i64 = and v4, v1
  v7:i64 = lshr v4, v2
  switch v6, [0: b7, 1: b2, 2: b3, 3: b4, 4: b5, 5: b2], b6
b2:
  v8:i64 = add v5, v4
  jump b1
b3:
  v9:i64 = xor v5, v7
  jump b1
b4:
  v10:i64 = mul v5, v4
  jump b1
b5:
  v11:i64 = sub v4, v5
  jump b1
b6:
  v12:i64 = neg v5
  ret v12
b7:
  ret v5
}
";
    let mut main = String::from("export fn @main() -> i64 {\nb0:\n");
    let programs = [0u64, 1, 0o1234, 0o4321, 0o54321, 0o6_1234, 0o7_4321, 0o1234_5123_4512, !0];
    for (k, x) in programs.iter().enumerate() {
        main += &format!("  v{}:i64 = iconst {}\n  v{}:i64 = call @f(v{0})\n", 2 * k, *x as i64, 2 * k + 1);
        main += &format!("  call @print(v{})\n", 2 * k + 1);
    }
    main += "  v99:i64 = iconst 0\n  ret v99\n}\n";
    // With the function that prints a number, of arith.
    let arith = include_str!("arith.ry-ir");
    let print = &arith[arith.find("data @nl").unwrap()..arith.find("fn @many").unwrap()];
    let text = format!("{print}\n{f}{main}");
    let m = parse::module(&text).unwrap();
    let code = ryvex_x64::compile_function(m.function("f").unwrap()).unwrap().code;
    // cmp r, 7
    assert!(!code.windows(3).any(|w| w[0] == 0x83 && w[1] >= 0xf8 && w[2] == 7), "{code:02x?}");
    check("all_in_a_table", &text);
}

/// Comparisons whose 0 or 1 is stored, or tested with other bits: `setcc`
/// alone writes the byte read, no `movzx` after it. The one also read as a
/// whole integer keeps its own.
#[test]
fn comparisons_read_as_a_byte() {
    let text = r#"
data mut @flags align 1 = zeroes 8
fn @both(i32, i32, i32, f64) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = param 1
  v2:i32 = param 2
  v3:f64 = param 3
  v4:ptr = addr @flags
  v5:i8 = icmp eq v0, v1
  v6:i32 = zext v5
  v7:i32 = and v6, v2
  br v7, b1, b2
b1:
  v8:i8 = fcmp oeq v3, v3
  store v8, v4+1
  v9:i8 = icmp slt v0, v2
  store v9, v4+2
  v10:i32 = iconst 40
  ret v10
b2:
  v11:i8 = icmp ugt v0, v1
  v12:i8 = icmp slt v1, v2
  v13:i8 = and v11, v12
  br v13, b3, b4
b3:
  v14:i32 = iconst 30
  ret v14
b4:
  v15:i32 = iconst 0
  ret v15
}
fn @kept(i32, i32, i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = param 1
  v2:i32 = param 2
  v3:i8 = icmp eq v0, v1
  v4:i32 = zext v3
  v5:i32 = and v4, v2
  br v5, b1, b2
b1:
  v6:i32 = add v4, v1
  ret v6
b2:
  ret v4
}
export fn @main() -> i32 {
b0:
  v0:i32 = iconst 513
  v1:i32 = iconst 256
  v2:i32 = iconst 515
  v3:f64 = fconst 1.5
  v4:i32 = call @both(v0, v0, v2, v3)
  v5:i32 = call @both(v0, v0, v1, v3)
  v6:i32 = call @both(v0, v1, v2, v3)
  v7:i32 = call @kept(v1, v1, v0)
  v8:i32 = call @kept(v1, v1, v1)
  v9:i32 = call @kept(v0, v1, v0)
  v10:ptr = addr @flags
  v11:i32 = load v10
  v12:i32 = iconst 8
  v13:i32 = lshr v11, v12
  v14:i32 = add v4, v5
  v15:i32 = add v14, v6
  v16:i32 = add v15, v7
  v17:i32 = add v16, v8
  v18:i32 = add v17, v9
  v19:i32 = add v18, v13
  v20:i32 = lshr v19, v12
  v21:i32 = xor v19, v20
  v22:i32 = iconst 255
  v23:i32 = and v21, v22
  ret v23
}
"#;
    check("bytes", text);
    let m = parse::module(text).unwrap();
    let movzx = |name: &str| {
        let code = ryvex_x64::compile_function(m.function(name).unwrap()).unwrap().code;
        code.windows(2).filter(|w| w == &[0x0f, 0xb6]).count()
    };
    assert_eq!((movzx("both"), movzx("kept")), (0, 1));
}

/// Low bits made by a `movzx`, which leaves the flags, are tested before a
/// jump: those of the instruction before are not theirs.
#[test]
fn low_bits_by_movzx_are_tested_before_a_jump() {
    let function = |ty: &str, mask: u32| {
        format!(
            r#"
fn @f_{ty}_{mask}({ty}, {ty}) -> {ty} {{
b0:
  v0:{ty} = param 0
  v1:{ty} = param 1
  v2:{ty} = add v0, v1
  v3:{ty} = iconst {mask}
  v4:{ty} = and v2, v3
  br v4, b1, b2
b1:
  v5:{ty} = udiv v2, v4
  ret v5
b2:
  v6:{ty} = xor v2, v3
  v7:{ty} = or v6, v4
  ret v7
}}
"#
        )
    };
    let kinds = [("i32", 255), ("i64", 255), ("i32", 65535), ("i64", 65535)];
    let mut text: String = kinds.iter().map(|&(ty, mask)| function(ty, mask)).collect();
    text += "export fn @main() -> i64 {\nb0:\n  v0:i64 = iconst 1\n";
    let mut next = 1;
    for (ty, mask) in kinds {
        for a in [0u64, 1, 0x100, 0x1_0000, 0x1_0007, 0xffff_ff00] {
            let v = next;
            let (r, more) = match ty {
                "i32" => (v + 3, format!("  v{}:i64 = zext v{}\n", v + 3, v + 2)),
                _ => (v + 2, String::new()),
            };
            text += &format!(
                "  v{v}:{ty} = iconst {a}\n  v{}:{ty} = iconst 0\n  v{}:{ty} = call @f_{ty}_{mask}(v{v}, v{})\n{more}",
                v + 1,
                v + 2,
                v + 1
            );
            let sum = if v == 1 { 0 } else { v - 1 };
            text += &format!("  v{}:i64 = iconst 31\n  v{}:i64 = mul v{sum}, v{}\n", r + 1, r + 2, r + 1);
            text += &format!("  v{}:i64 = add v{}, v{r}\n", r + 3, r + 2);
            next = r + 4;
        }
    }
    let (sum, shift, high) = (next - 1, next, next + 1);
    text += &format!("  v{shift}:i64 = iconst 32\n  v{high}:i64 = lshr v{sum}, v{shift}\n");
    text += &format!("  v{0}:i64 = xor v{high}, v{sum}\n  v{1}:i64 = iconst 251\n", high + 1, high + 2);
    text += &format!("  v{0}:i64 = urem v{1}, v{2}\n  ret v{0}\n}}\n", high + 3, high + 1, high + 2);
    check("low_bits_tested", &text);
}

/// A shift takes its count from the integer a conversion made it of, and the
/// low bits of a value read again after are one `movzx`.
#[test]
fn counts_without_conversions_and_masks_by_movzx() {
    let text = r#"
fn @shifts(i64, i32, i8, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i32 = param 1
  v2:i8 = param 2
  v3:i64 = param 3
  v4:i64 = sext v1
  v5:i64 = lshr v0, v4
  v6:i64 = shl v0, v4
  v7:i64 = sext v2
  v8:i64 = ashr v0, v7
  v9:i32 = trunc v0
  v10:i32 = trunc v3
  v11:i32 = shl v9, v10
  v12:i64 = zext v11
  v13:i64 = add v5, v6
  v14:i64 = xor v13, v8
  v15:i64 = add v14, v12
  ret v15
}
fn @kept(i64, i32) -> i64 {
b0:
  v0:i64 = param 0
  v1:i32 = param 1
  v2:i64 = sext v1
  v3:i64 = lshr v0, v2
  v4:i64 = add v3, v2
  ret v4
}
fn @masks(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 255
  v2:i64 = and v0, v1
  v3:i64 = iconst 65535
  v4:i64 = and v0, v3
  v5:i64 = mul v2, v4
  v6:i64 = iconst 4096
  v7:i64 = and v0, v6
  v8:i64 = add v5, v7
  v9:i64 = xor v8, v0
  ret v9
}
export fn @main() -> i64 {
b0:
  v0:i64 = iconst 11400714819323198485
  v1:i32 = iconst 7
  v2:i32 = iconst 4294967293
  v3:i8 = iconst 250
  v4:i8 = iconst 9
  v5:i64 = iconst 4294967333
  v6:i64 = iconst 30064771040
  v7:i64 = call @shifts(v0, v1, v3, v5)
  v8:i64 = call @shifts(v7, v2, v4, v6)
  v9:i64 = call @kept(v8, v1)
  v10:i64 = call @kept(v9, v2)
  v11:i64 = call @masks(v10)
  v12:i64 = add v11, v8
  v13:i64 = iconst 32
  v14:i64 = lshr v12, v13
  v15:i64 = xor v12, v14
  v16:i64 = iconst 16
  v17:i64 = lshr v15, v16
  v18:i64 = xor v15, v17
  v19:i64 = iconst 8
  v20:i64 = lshr v18, v19
  v21:i64 = xor v18, v20
  v22:i64 = iconst 255
  v23:i64 = and v21, v22
  ret v23
}
"#;
    check("counts", text);
    let m = parse::module(text).unwrap();
    let code = |name: &str| ryvex_x64::compile_function(m.function(name).unwrap()).unwrap().code;
    // `movslq` (REX.W 63), `movsbq` (REX.W 0f be).
    let signed = |name: &str| {
        let code = code(name);
        code.windows(2).filter(|w| w[0] & 0xf8 == 0x48 && w[1] == 0x63).count()
            + code.windows(3).filter(|w| w[0] & 0xf8 == 0x48 && w[1..] == [0x0f, 0xbe]).count()
    };
    assert_eq!((signed("shifts"), signed("kept")), (0, 1));
    let masks = code("masks");
    let has = |b: [u8; 2]| masks.windows(2).any(|w| w == b);
    assert!(has([0x0f, 0xb6]) && has([0x0f, 0xb7]), "{masks:02x?}");
}
