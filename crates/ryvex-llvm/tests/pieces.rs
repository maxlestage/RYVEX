//! Vectors wider or narrower than a register (`ryvex-llvm`'s `pieces`,
//! `keep`, `shuffles` and `places`), in hand-written LLVM IR: what the IR
//! comes to, the bytes it reads and writes, and values run by the
//! interpreter. Random functions are compared with clang by the tests of
//! `ryvex-fuzz` (`lanes`).

use ryvex_ir::{BinOp, Function, Inst, Type, Value, interp, vector, verify};
use ryvex_llvm::Arch;

/// The module of a text, for the processor its functions say.
fn import(text: &str, arch: Arch) -> ryvex_ir::Module {
    let target = ryvex_llvm::Target::new(arch, ryvex_llvm::Os::Linux);
    let m = ryvex_llvm::import_for(text, target).unwrap_or_else(|e| panic!("{}: {e}\n{text}", arch.name())).module;
    verify::module(&m).unwrap_or_else(|e| panic!("{}: {e}\n{text}", arch.name()));
    m
}

/// The function `@f` of `text`.
fn function(text: &str, arch: Arch) -> Function {
    import(text, arch).functions.into_iter().find(|f| f.name == "f").expect("@f")
}

const BOTH: [Arch; 2] = [Arch::X86_64, Arch::Aarch64];

/// The instructions of a function, in order.
fn insts(f: &Function) -> impl Iterator<Item = (Value, &Inst)> {
    f.blocks.iter().flat_map(|b| &b.insts).map(|&v| (v, f.inst(v)))
}

/// What `main` returns for each processor, before and after the optimizer:
/// always the same. `text` writes `#0` where a function has attributes.
fn value(text: &str) -> i64 {
    let mut all = vec![];
    for (arch, cpu) in
        [(Arch::X86_64, "x86-64"), (Arch::X86_64, "x86-64-v2"), (Arch::X86_64, "x86-64-v3"), (Arch::Aarch64, "generic")]
    {
        let text = format!("{text}\nattributes #0 = {{ noinline \"target-cpu\"=\"{cpu}\" }}\n");
        let m = import(&text, arch);
        let mut opt = m.clone();
        ryvex_opt::optimize(&mut opt, ryvex_opt::Level::O2);
        for m in [&m, &opt] {
            all.push(interp::run(m, "main", &[], 10_000_000).unwrap_or_else(|e| panic!("{cpu}: {e}\n{text}")).code);
        }
    }
    assert!(all.iter().all(|&x| x == all[0]), "{all:?}\n{text}");
    all[0]
}

/// A narrow vector is read and written by one access of its bytes, no more.
#[test]
fn narrow_vectors_touch_their_bytes_alone() {
    for (ty, op, bytes) in [
        ("<2 x i8>", "add", 2u32),
        ("<4 x i8>", "xor", 4),
        ("<8 x i8>", "sub", 8),
        ("<2 x i16>", "mul", 4),
        ("<4 x i16>", "add", 8),
        ("<2 x i32>", "mul", 8),
        ("<2 x float>", "fmul", 8),
    ] {
        let text = format!(
            "define void @f(ptr %p, ptr %q) {{\n  %x = load {ty}, ptr %p, align 1\n  \
             %y = load {ty}, ptr %q, align 1\n  %z = {op} {ty} %x, %y\n  store {ty} %z, ptr %p, align 1\n  \
             store {ty} splat ({}), ptr %q, align 1\n  ret void\n}}\n",
            if ty.contains("float") { "float 1.0".into() } else { format!("{} 1", &ty[5..ty.len() - 1]) }
        );
        for arch in BOTH {
            let f = function(&text, arch);
            let sizes: Vec<(u32, i32)> = insts(&f)
                .filter_map(|(v, i)| match *i {
                    Inst::Load(_, at) => Some((f.ty(v).expect("a type").bytes(), at)),
                    Inst::Store(x, _, at) => Some((f.ty(x).expect("a type").bytes(), at)),
                    _ => None,
                })
                .collect();
            assert_eq!(sizes, vec![(bytes, 0); 4], "{f}");
            assert_eq!(insts(&f).filter(|(_, i)| matches!(i, Inst::VBin(..))).count(), 1, "{f}");
        }
    }
}

/// The lanes above a narrow vector of floats hold zeros where an operation
/// reads them, and ones below a division.
#[test]
fn no_operation_on_floats_that_are_not_there() {
    let text = "define void @f(ptr %p, ptr %q) {\n  %w = load <4 x float>, ptr %p, align 4\n  \
                %x = shufflevector <4 x float> %w, <4 x float> poison, <2 x i32> <i32 0, i32 1>\n  \
                %y = load <2 x float>, ptr %q, align 4\n  %a = fadd <2 x float> %x, %y\n  \
                %b = fdiv <2 x float> %a, %x\n  %c = fdiv <2 x float> %b, %y\n  \
                store <2 x float> %c, ptr %p, align 4\n  ret void\n}\n";
    let f = function(text, Arch::X86_64);
    // The bits of the lanes 2 and 3 of a vector, when they are known.
    fn above(f: &Function, v: Value) -> Option<[u64; 2]> {
        let lane = f.ty(v)?.lane()?;
        let of = |v: Value, i: usize| -> Option<u64> {
            match (i, f.inst(v)) {
                (_, Inst::VConst(k)) => Some(vector::lane_bits(k, lane, i as u32)),
                (2 | 3, _) => above(f, v).map(|x| x[i - 2]),
                _ => None,
            }
        };
        match f.inst(v) {
            Inst::VConst(_) => Some([of(v, 2)?, of(v, 3)?]),
            Inst::VShuffle(a, b, k) => {
                let pick = |i: usize| of(if k[i] < 4 { *a } else { *b }, k[i] as usize % 4);
                Some([pick(2)?, pick(3)?])
            }
            Inst::Cast(_, x) => {
                // The doubleword put in a vector of zeros.
                let Inst::VInsert(z, _, 0) = f.inst(*x) else { return None };
                matches!(f.inst(*z), Inst::VConst(k) if *k == [0; 32]).then_some([0, 0])
            }
            Inst::VBin(..) => Some([0, 0]),
            _ => None,
        }
    }
    let one = u64::from(1f32.to_bits());
    let mut found = 0;
    for (_, i) in insts(&f) {
        if let Inst::VBin(op, a, b) = *i {
            found += 1;
            assert_eq!(above(&f, a), Some([0, 0]), "{f}");
            assert_eq!(above(&f, b), Some(if op == BinOp::FDiv { [one; 2] } else { [0; 2] }), "{f}");
        }
    }
    assert_eq!(found, 3, "{f}");
}

/// Wide vectors are computed by registers, from the loads to the end of the
/// loop.
#[test]
fn wide_vectors_are_not_taken_apart() {
    let text = "declare i32 @llvm.vector.reduce.add.v16i32(<16 x i32>)
define i32 @f(ptr %p, ptr %o, i64 %n) {
entry:
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %j, %loop ]
  %s = phi <16 x i32> [ zeroinitializer, %entry ], [ %t, %loop ]
  %at = getelementptr i8, ptr %p, i64 %i
  %b = load <16 x i8>, ptr %at, align 1
  %w = zext <16 x i8> %b to <16 x i32>
  %x = shl <16 x i32> %w, splat (i32 3)
  %c = icmp slt <16 x i32> %x, splat (i32 900)
  %y = select <16 x i1> %c, <16 x i32> %x, <16 x i32> splat (i32 900)
  %z = trunc <16 x i32> %y to <16 x i8>
  store <16 x i8> %z, ptr %o, align 1
  %m = icmp eq <16 x i8> %b, splat (i8 7)
  %e = zext <16 x i1> %m to <16 x i32>
  %u = add <16 x i32> %s, %e
  %t = add <16 x i32> %u, %y
  %j = add i64 %i, 16
  %k = icmp ult i64 %j, %n
  br i1 %k, label %loop, label %end
end:
  %r = call i32 @llvm.vector.reduce.add.v16i32(<16 x i32> %t)
  ret i32 %r
}
";
    for arch in BOTH {
        let f = function(text, arch);
        let count = |of: &dyn Fn(&Inst) -> bool| insts(&f).filter(|(_, i)| of(i)).count();
        assert_eq!(count(&|i| matches!(i, Inst::VExtract(..))), 1, "{f}");
        assert_eq!(count(&|i| matches!(i, Inst::VInsert(..))), 0, "{f}");
        // The index, and two registers of 32 bytes or four of 16.
        let pieces = if arch == Arch::X86_64 { 2 } else { 4 };
        assert_eq!(count(&|i| matches!(i, Inst::Phi(_))), 1 + pieces, "{f}");
    }
}

/// What the processor has no instruction for is computed on elements read
/// as such, and a loop does not hold it as vectors.
#[test]
fn what_is_taken_apart_is_so_from_the_start() {
    let text = "define void @f(ptr %p, i64 %n) {
entry:
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %j, %loop ]
  %s = phi <8 x i16> [ zeroinitializer, %entry ], [ zeroinitializer, %loop ]
  %a = phi <4 x i8> [ zeroinitializer, %entry ], [ %d, %loop ]
  %at = getelementptr i8, ptr %p, i64 %i
  %b = load <4 x i8>, ptr %at, align 1
  %c = add <4 x i8> %b, %a
  %d = sdiv <4 x i8> %c, splat (i8 3)
  store <4 x i8> %d, ptr %at, align 1
  %j = add i64 %i, 4
  %k = icmp ult i64 %j, %n
  br i1 %k, label %loop, label %end
end:
  ret void
}
";
    for arch in BOTH {
        let f = function(text, arch);
        let vectors = insts(&f).filter(|(v, i)| f.ty(*v).is_some_and(Type::is_vector) && !matches!(i, Inst::Phi(_)));
        assert!(vectors.map(|(_, i)| i).all(|i| matches!(i, Inst::VConst(_))), "{f}");
        assert_eq!(insts(&f).filter(|(_, i)| matches!(i, Inst::Phi(_))).count(), 6, "{f}");
    }
}

/// The lanes tested one by one are read where they are tested.
#[test]
fn lanes_go_where_they_are_read() {
    let mut text = String::from(
        "define void @f(ptr %p) {\nentry:\n  %w = load <4 x i32>, ptr %p, align 4\n  \
         %x = mul <4 x i32> %w, %w\n  %m = icmp slt <4 x i32> %x, splat (i32 9)\n  br label %b0\n",
    );
    for i in 0..4 {
        let next = i + 1;
        text += &format!(
            "b{i}:\n  %m{i} = extractelement <4 x i1> %m, i32 {i}\n  br i1 %m{i}, label %c{i}, label %b{next}\nc{i}:\n  \
             %p{i} = getelementptr i32, ptr %p, i32 {i}\n  store i32 5, ptr %p{i}, align 4\n  br label %b{next}\n"
        );
    }
    text += "b4:\n  ret void\n}\n";
    for arch in BOTH {
        let f = function(&text, arch);
        let lanes: Vec<usize> = f
            .blocks
            .iter()
            .map(|b| b.insts.iter().filter(|&&v| matches!(f.inst(v), Inst::VExtract(..))).count())
            .filter(|&n| n > 0)
            .collect();
        assert!(lanes.len() >= 4 && lanes.iter().all(|&n| n == 1), "{lanes:?}\n{f}");
    }
}

/// Values at the ends of the types through the conversions, the shuffles
/// and the reductions.
#[test]
fn values_through_pieces() {
    // A function of two vectors, called so that nothing is known of them.
    let run = |ty: &str, body: &str, x: &str, y: &str| {
        let declared = "declare i32 @llvm.vector.reduce.add.v4i32(<4 x i32>)\n\
                        declare i8 @llvm.vector.reduce.umax.v8i8(<8 x i8>)\n\
                        declare i16 @llvm.vector.reduce.smin.v16i16(<16 x i16>)\n\
                        declare i32 @llvm.vector.reduce.xor.v8i32(<8 x i32>)\n";
        value(&format!(
            "{declared}define internal i32 @t(ptr %p, ptr %q) #0 {{\n  %x = load {ty}, ptr %p, align 1\n  \
             %y = load {ty}, ptr %q, align 1\n{body}}}\n@a = global {ty} {x}\n@b = global {ty} {y}\n\
             define i32 @main() #0 {{\n  %r = call i32 @t(ptr @a, ptr @b)\n  ret i32 %r\n}}"
        ))
    };
    let (x, y) = ("<i8 -1, i8 127, i8 -128, i8 3>", "<i8 1, i8 2, i8 3, i8 4>");
    let sum = |op: &str| {
        format!(
            "  %w = {op} <4 x i8> %x to <4 x i32>\n  %r = call i32 @llvm.vector.reduce.add.v4i32(<4 x i32> %w)\n  ret i32 %r\n"
        )
    };
    assert_eq!(run("<4 x i8>", &sum("sext"), x, y), 1);
    assert_eq!(run("<4 x i8>", &sum("zext"), x, y), 255 + 127 + 128 + 3);
    // The end of one and the start of the other, as an integer.
    let joined = "  %s = shufflevector <4 x i8> %x, <4 x i8> %y, <4 x i32> <i32 3, i32 4, i32 5, i32 6>\n  \
                  %r = bitcast <4 x i8> %s to i32\n  ret i32 %r\n";
    assert_eq!(run("<4 x i8>", joined, x, y), 0x0302_0103);
    let most = "  %z = xor <8 x i8> %x, %y\n  %r = call i8 @llvm.vector.reduce.umax.v8i8(<8 x i8> %z)\n  \
                %e = zext i8 %r to i32\n  ret i32 %e\n";
    let (a, b) = ("<i8 1, i8 2, i8 3, i8 4, i8 5, i8 6, i8 -2, i8 8>", "zeroinitializer");
    assert_eq!(run("<8 x i8>", most, a, b), 254);
    // Numbers that a truncation cuts, and those it is told it does not.
    let wide = "<i32 65535, i32 -32768, i32 40000, i32 -1, i32 7, i32 65536, i32 32768, i32 -40000>";
    let cut = "  %t = trunc <8 x i32> %x to <8 x i16>\n  %w = sext <8 x i16> %t to <8 x i32>\n  \
               %u = add <8 x i32> %w, %y\n  %r = call i32 @llvm.vector.reduce.xor.v8i32(<8 x i32> %u)\n  ret i32 %r\n";
    let want = [65535i64, -32768, 40000, -1, 7, 65536, 32768, -40000].iter().fold(0, |r, &x| r ^ i64::from(x as i16));
    assert_eq!(run("<8 x i32>", cut, wide, "zeroinitializer"), want);
    let kept = "  %m = and <8 x i32> %x, splat (i32 65535)\n  %t = trunc nuw <8 x i32> %m to <8 x i16>\n  \
                %w = zext <8 x i16> %t to <8 x i32>\n  \
                %r = call i32 @llvm.vector.reduce.xor.v8i32(<8 x i32> %w)\n  ret i32 %r\n";
    let want = [65535i64, -32768, 40000, -1, 7, 65536, 32768, -40000].iter().fold(0, |r, &x| r ^ (x & 0xffff));
    assert_eq!(run("<8 x i32>", kept, wide, "zeroinitializer"), want);
    let least = "  %a = ashr <16 x i16> %x, splat (i16 1)\n  \
                 %r = call i16 @llvm.vector.reduce.smin.v16i16(<16 x i16> %a)\n  %e = sext i16 %r to i32\n  ret i32 %e\n";
    let list: Vec<String> = (0..16).map(|i| format!("i16 {}", if i == 11 { -30001 } else { 1000 - i })).collect();
    assert_eq!(run("<16 x i16>", least, &format!("<{}>", list.join(", ")), "zeroinitializer"), -15001);
}

/// A lane that a loop within the loop reads stays outside of it.
#[test]
fn no_lane_goes_into_a_loop() {
    let text = "define void @f(ptr %p, ptr %q, i64 %n) {
entry:
  br label %outer
outer:
  %i = phi i64 [ 0, %entry ], [ %i1, %after ]
  %at = getelementptr <4 x i32>, ptr %p, i64 %i
  %w = load <4 x i32>, ptr %at, align 4
  %x = mul <4 x i32> %w, %w
  %e = extractelement <4 x i32> %x, i32 2
  store <4 x i32> %x, ptr %at, align 4
  br label %inner
inner:
  %j = phi i64 [ 0, %outer ], [ %j1, %inner ]
  %to = getelementptr i32, ptr %q, i64 %j
  %y = load i32, ptr %to, align 4
  %z = mul i32 %y, %e
  store i32 %z, ptr %to, align 4
  %j1 = add i64 %j, 1
  %c = icmp ult i64 %j1, %n
  br i1 %c, label %inner, label %after
after:
  %i1 = add i64 %i, 1
  %d = icmp ult i64 %i1, %n
  br i1 %d, label %outer, label %end
end:
  ret void
}
";
    for arch in BOTH {
        let f = function(text, arch);
        let with = |of: &dyn Fn(&Inst) -> bool| f.blocks.iter().position(|b| b.insts.iter().any(|&v| of(f.inst(v))));
        let lane = with(&|i| matches!(i, Inst::VExtract(..))).expect("a lane");
        let product = with(&|i| matches!(i, Inst::VBin(..))).expect("a product");
        assert_eq!(lane, product, "{f}");
    }
}

/// The elements of a mask that is used whole too come from the signs of all
/// its lanes, taken once; and what is constant in an address goes in the
/// load.
#[test]
fn elements_of_masks_by_their_bits() {
    let mut text = String::from(
        "define i32 @f(ptr %p, i64 %i) {\n  %w = load <16 x i8>, ptr %p, align 1\n  \
         %x = add <16 x i8> %w, %w\n  %m = icmp slt <16 x i8> %x, splat (i8 9)\n  %s0 = add i32 0, 0\n",
    );
    for i in 0..4 {
        let next = i + 1;
        text += &format!(
            "  %m{i} = extractelement <16 x i1> %m, i32 {}\n  %a{i} = getelementptr i8, ptr %p, i64 {}\n  \
             %b{i} = getelementptr i8, ptr %a{i}, i64 %i\n  %c{i} = load i32, ptr %b{i}, align 1\n  \
             %d{i} = select i1 %m{i}, i32 %c{i}, i32 7\n  %s{next} = add i32 %s{i}, %d{i}\n",
            3 * i,
            100 + i
        );
    }
    text += "  %z = zext <16 x i1> %m to <16 x i8>\n  store <16 x i8> %z, ptr %p, align 1\n  ret i32 %s4\n}\n";
    let f = function(&text, Arch::X86_64);
    let ir = f.to_string();
    assert_eq!(ir.matches("pmovmskb").count(), 1, "{ir}");
    assert!(!ir.contains("vextract"), "{ir}");
    for arch in BOTH {
        let f = function(&text, arch);
        let mut at: Vec<i32> =
            insts(&f).filter_map(|(_, i)| if let Inst::Load(_, at) = *i { Some(at) } else { None }).collect();
        at.retain(|&x| x != 0);
        assert_eq!(at, [100, 101, 102, 103], "{f}");
    }
}

/// An atomic operation made of a loop cuts its block in several, whose last,
/// which computes `%v`, comes after the blocks that read its lanes. One lane
/// is read by two comparisons, each tested on a path of its own.
#[test]
fn lanes_of_a_block_that_comes_after_its_readers() {
    let text = "@b = global i32 5
@a = global <4 x i32> <i32 2, i32 3, i32 4, i32 5>
define internal i32 @f(ptr %p, i1 %c) #0 {
entry:
  br label %x
z:
  %m0 = extractelement <4 x i1> %m, i32 0
  br i1 %m0, label %yes, label %no
t:
  %n0 = extractelement <4 x i1> %n, i32 0
  br i1 %n0, label %no, label %yes
yes:
  ret i32 1
no:
  ret i32 2
y:
  %m = icmp slt <4 x i32> %v, splat (i32 9)
  %n = icmp slt <4 x i32> %v, splat (i32 3)
  br i1 %c, label %z, label %t
x:
  %w = load <4 x i32>, ptr %p, align 4
  %k = atomicrmw uinc_wrap ptr @b, i32 7 seq_cst
  %v = mul <4 x i32> %w, %w
  store <4 x i32> %v, ptr %p, align 4
  br label %y
}
define i32 @main() #0 {
  %r = call i32 @f(ptr @a, i1 C)
  ret i32 %r
}";
    // What the backends make of an atomic operation, for the interpreter.
    let alone = "
define i64 @__ryvex_atomic_load_4(ptr %p) {
  %x = load i32, ptr %p, align 4
  %r = zext i32 %x to i64
  ret i64 %r
}
define i64 @__ryvex_atomic_cas_4(ptr %p, i64 %was, i64 %new) {
  %r = call i64 @__ryvex_atomic_load_4(ptr %p)
  %same = icmp eq i64 %r, %was
  %n = trunc i64 %new to i32
  %o = trunc i64 %r to i32
  %x = select i1 %same, i32 %n, i32 %o
  store i32 %x, ptr %p, align 4
  ret i64 %r
}";
    for c in ["true", "false"] {
        assert_eq!(value(&format!("{}{alone}", text.replace("i1 C", &format!("i1 {c}")))), 1);
    }
}

/// One number in both lanes is `dup` on AArch64, not a table of the lanes.
#[test]
fn one_lane_everywhere_is_taken_as_such() {
    let text = "define void @f(ptr %p, double %a) {
  %i = insertelement <2 x double> poison, double %a, i64 0
  %s = shufflevector <2 x double> %i, <2 x double> poison, <2 x i32> zeroinitializer
  store <2 x double> %s, ptr %p, align 8
  ret void
}
";
    let f = function(text, Arch::Aarch64);
    let one = |(_, i): (Value, &Inst)| match i {
        Inst::VShuffle(_, _, k) => k[0] == k[1],
        Inst::VSplat(_) => true,
        _ => false,
    };
    assert!(insts(&f).any(one), "{f}");
}
