//! The intrinsics of x86-64 (`llvm.x86.*`): each one is an instruction of
//! the processor, which the functions of `<immintrin.h>` and those of
//! `core::arch` of Rust are where no operation of LLVM computes the same.
//!
//! Most are a line of [`TABLE`], and become one statement of inline
//! assembly whose operands are in registers the allocator chooses, as the C
//! front-end writes its own. In a function for AVX it is the encoding of
//! VEX, whose destination is apart; elsewhere that of SSE, whose first
//! source is the destination too. A few are operations of the IR.
//!
//! An intrinsic is refused in a function that is not made for the extension
//! it needs, as LLVM does, and when it is of AVX-512 or of an extension the
//! assembler of RYVEX does not know.

use crate::Error;
use crate::layout::show;
use crate::llvm::{Arg, Ty};
use crate::translate::Fx;
use ryvex_codegen::Arch;
use ryvex_codegen::cpu::Features;
use ryvex_ir::{Asm, AsmClass, AsmOperand, AsmPlace, BinOp, FCond, FmaOp, ICond, Inst, Lane, Type, UnOp, Value};

fn err<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error::new(0, msg))
}

/// `[EXTENSIONS]`, then for each intrinsic its name without `llvm.x86.` and
/// its instruction, whose sources are the arguments in order, or those that
/// letters after it name. Before the instruction, `~` says that it has no
/// encoding of VEX; one that starts with `v` has no other. After it, `!`
/// says that its first source is its destination too in every encoding;
/// `@`, that its last source is in xmm0 in the encoding of SSE;
/// `/`, that it works on 16 bytes at a time, and is written once for each of
/// a wider vector.
const TABLE: &str = "
[]
sse.cmp.ps cmpps
sse.cmp.ss cmpss
sse.max.ps maxps
sse.max.ss maxss
sse.min.ps minps
sse.min.ss minss
sse.rcp.ps rcpps
sse.rcp.ss rcpss aa
sse.rsqrt.ps rsqrtps
sse.rsqrt.ss rsqrtss aa
sse.cvtss2si cvtss2si
sse.cvtss2si64 cvtss2siq
sse.cvttss2si cvttss2si
sse.cvttss2si64 cvttss2siq
sse2.cmp.pd cmppd
sse2.cmp.sd cmpsd
sse2.max.pd maxpd
sse2.max.sd maxsd
sse2.min.pd minpd
sse2.min.sd minsd
sse2.cvtsd2si cvtsd2si
sse2.cvtsd2si64 cvtsd2siq
sse2.cvttsd2si cvttsd2si
sse2.cvttsd2si64 cvttsd2siq
sse2.cvtsd2ss cvtsd2ss
sse2.cvtpd2ps cvtpd2ps
sse2.cvtpd2dq cvtpd2dq
sse2.cvttpd2dq cvttpd2dq
sse2.cvtps2dq cvtps2dq
sse2.cvttps2dq cvttps2dq
sse2.packssdw.128 packssdw
sse2.packsswb.128 packsswb
sse2.packuswb.128 packuswb
sse2.pavg.b pavgb
sse2.pavg.w pavgw
sse2.pmadd.wd pmaddwd
sse2.pmulh.w pmulhw
sse2.pmulhu.w pmulhuw
sse2.psad.bw psadbw
sse2.psll.w psllw
sse2.psll.d pslld
sse2.psll.q psllq
sse2.psrl.w psrlw
sse2.psrl.d psrld
sse2.psrl.q psrlq
sse2.psra.w psraw
sse2.psra.d psrad
[sse3]
sse3.addsub.pd addsubpd
sse3.addsub.ps addsubps
sse3.hadd.pd haddpd
sse3.hadd.ps haddps
sse3.hsub.pd hsubpd
sse3.hsub.ps hsubps
[ssse3]
ssse3.phadd.w.128 phaddw
ssse3.phadd.d.128 phaddd
ssse3.phadd.sw.128 phaddsw
ssse3.phsub.w.128 phsubw
ssse3.phsub.d.128 phsubd
ssse3.phsub.sw.128 phsubsw
ssse3.pmadd.ub.sw.128 pmaddubsw
ssse3.pmul.hr.sw.128 pmulhrsw
ssse3.pshuf.b.128 pshufb
ssse3.psign.b.128 psignb
ssse3.psign.w.128 psignw
ssse3.psign.d.128 psignd
[sse4.1]
sse41.blendvpd blendvpd@
sse41.blendvps blendvps@
sse41.pblendvb pblendvb@
sse41.dppd dppd
sse41.dpps dpps
sse41.insertps insertps
sse41.mpsadbw mpsadbw
sse41.packusdw packusdw
sse41.phminposuw phminposuw
sse41.round.pd roundpd
sse41.round.ps roundps
sse41.round.sd roundsd
sse41.round.ss roundss
[crc32]
sse42.crc32.32.8 ~crc32b!
sse42.crc32.32.16 ~crc32w!
sse42.crc32.32.32 ~crc32l!
sse42.crc32.64.64 ~crc32q!
[aes]
aesni.aesenc aesenc
aesni.aesenclast aesenclast
aesni.aesdec aesdec
aesni.aesdeclast aesdeclast
aesni.aesimc aesimc
aesni.aeskeygenassist aeskeygenassist
[vaes]
aesni.aesenc.256 aesenc/
aesni.aesenclast.256 aesenclast/
aesni.aesdec.256 aesdec/
aesni.aesdeclast.256 aesdeclast/
aesni.aesenc.512 aesenc/
aesni.aesenclast.512 aesenclast/
aesni.aesdec.512 aesdec/
aesni.aesdeclast.512 aesdeclast/
[pclmul]
pclmulqdq pclmulqdq
[vpclmulqdq]
pclmulqdq.256 pclmulqdq/
pclmulqdq.512 pclmulqdq/
[sha]
sha1msg1 ~sha1msg1
sha1msg2 ~sha1msg2
sha1nexte ~sha1nexte
sha1rnds4 ~sha1rnds4
sha256msg1 ~sha256msg1
sha256msg2 ~sha256msg2
sha256rnds2 ~sha256rnds2@
[bmi]
bmi.bextr.32 bextrl
bmi.bextr.64 bextrq
[bmi2]
bmi.bzhi.32 bzhil
bmi.bzhi.64 bzhiq
bmi.pdep.32 pdepl
bmi.pdep.64 pdepq
bmi.pext.32 pextl
bmi.pext.64 pextq
[avx]
avx.addsub.pd.256 vaddsubpd
avx.addsub.ps.256 vaddsubps
avx.blendv.pd.256 vblendvpd
avx.blendv.ps.256 vblendvps
avx.hadd.pd.256 vhaddpd
avx.hadd.ps.256 vhaddps
avx.hsub.pd.256 vhsubpd
avx.hsub.ps.256 vhsubps
avx.cmp.pd.256 vcmppd
avx.cmp.ps.256 vcmpps
avx.cvt.pd2dq.256 vcvtpd2dq
avx.cvtt.pd2dq.256 vcvttpd2dq
avx.cvt.ps2dq.256 vcvtps2dq
avx.cvtt.ps2dq.256 vcvttps2dq
avx.dp.ps.256 vdpps
avx.max.pd.256 vmaxpd
avx.max.ps.256 vmaxps
avx.min.pd.256 vminpd
avx.min.ps.256 vminps
avx.rcp.ps.256 vrcpps
avx.rsqrt.ps.256 vrsqrtps
avx.round.pd.256 vroundpd
avx.round.ps.256 vroundps
avx.vpermilvar.pd vpermilpd
avx.vpermilvar.pd.256 vpermilpd
avx.vpermilvar.ps vpermilps
avx.vpermilvar.ps.256 vpermilps
avx.maskload.pd vmaskmovpd ba
avx.maskload.ps vmaskmovps ba
avx.maskload.pd.256 vmaskmovpd ba
avx.maskload.ps.256 vmaskmovps ba
[f16c]
vcvtps2ph.128 vcvtps2ph
vcvtps2ph.256 vcvtps2ph
[avx2]
avx2.maskload.d vpmaskmovd ba
avx2.maskload.q vpmaskmovq ba
avx2.maskload.d.256 vpmaskmovd ba
avx2.maskload.q.256 vpmaskmovq ba
avx2.mpsadbw vmpsadbw
avx2.pblendvb vpblendvb
avx2.phadd.w vphaddw
avx2.phadd.d vphaddd
avx2.phadd.sw vphaddsw
avx2.phsub.w vphsubw
avx2.phsub.d vphsubd
avx2.phsub.sw vphsubsw
avx2.packssdw vpackssdw
avx2.packsswb vpacksswb
avx2.packusdw vpackusdw
avx2.packuswb vpackuswb
avx2.pavg.b vpavgb
avx2.pavg.w vpavgw
avx2.permd vpermd ba
avx2.permps vpermps ba
avx2.pmadd.ub.sw vpmaddubsw
avx2.pmadd.wd vpmaddwd
avx2.pmul.hr.sw vpmulhrsw
avx2.pmulh.w vpmulhw
avx2.pmulhu.w vpmulhuw
avx2.psad.bw vpsadbw
avx2.pshuf.b vpshufb
avx2.psign.b vpsignb
avx2.psign.w vpsignw
avx2.psign.d vpsignd
avx2.psll.w vpsllw
avx2.psll.d vpslld
avx2.psll.q vpsllq
avx2.psrl.w vpsrlw
avx2.psrl.d vpsrld
avx2.psrl.q vpsrlq
avx2.psra.w vpsraw
avx2.psra.d vpsrad
avx2.psllv.d vpsllvd
avx2.psllv.d.256 vpsllvd
avx2.psllv.q vpsllvq
avx2.psllv.q.256 vpsllvq
avx2.psrlv.d vpsrlvd
avx2.psrlv.d.256 vpsrlvd
avx2.psrlv.q vpsrlvq
avx2.psrlv.q.256 vpsrlvq
avx2.psrav.d vpsravd
avx2.psrav.d.256 vpsravd
";

/// A line of [`TABLE`].
struct Row {
    extensions: &'static str,
    instruction: &'static str,
    /// The sources, if they are not the arguments in order.
    order: Option<&'static str>,
}

fn find(name: &str) -> Option<Row> {
    let mut extensions = "";
    for line in TABLE.lines() {
        if let Some(group) = line.strip_prefix('[') {
            extensions = group.trim_end_matches(']');
            continue;
        }
        let mut words = line.split(' ');
        if words.next() == Some(name) {
            return Some(Row { extensions, instruction: words.next()?, order: words.next() });
        }
    }
    None
}

/// A shift of each element by the same number, an `i32`: the extension it
/// needs, and the instruction.
fn shift(name: &str) -> Option<(&'static str, &'static str)> {
    Some(match name {
        "sse2.pslli.w" => ("", "psllw"),
        "sse2.pslli.d" => ("", "pslld"),
        "sse2.pslli.q" => ("", "psllq"),
        "sse2.psrli.w" => ("", "psrlw"),
        "sse2.psrli.d" => ("", "psrld"),
        "sse2.psrli.q" => ("", "psrlq"),
        "sse2.psrai.w" => ("", "psraw"),
        "sse2.psrai.d" => ("", "psrad"),
        "avx2.pslli.w" => ("avx2", "vpsllw"),
        "avx2.pslli.d" => ("avx2", "vpslld"),
        "avx2.pslli.q" => ("avx2", "vpsllq"),
        "avx2.psrli.w" => ("avx2", "vpsrlw"),
        "avx2.psrli.d" => ("avx2", "vpsrld"),
        "avx2.psrli.q" => ("avx2", "vpsrlq"),
        "avx2.psrai.w" => ("avx2", "vpsraw"),
        "avx2.psrai.d" => ("avx2", "vpsrad"),
        _ => return None,
    })
}

/// An argument or a result of a statement.
#[derive(Clone, Copy)]
enum Thing {
    /// A vector of the IR, or a number.
    Value(Value),
    /// The address of what is read.
    Memory(Value),
    Constant(i128),
}

/// A statement of assembly being written.
#[derive(Default)]
pub(crate) struct Text {
    pub lines: Vec<String>,
    pub operands: Vec<AsmOperand>,
    pub clobbers: Vec<String>,
    pub volatile: bool,
    pub memory: bool,
}

impl Text {
    pub fn push(&mut self, o: AsmOperand) -> usize {
        self.operands.push(o);
        self.operands.len() - 1
    }

    /// An output in any register of its kind, the one of `tied` if there is
    /// one: its name in the text.
    fn write(&mut self, ty: Type, tied: Option<Value>, early: bool) -> String {
        let n = self.push(AsmOperand::Out { ty, place: any(ty), early });
        if let Some(value) = tied {
            self.push(AsmOperand::Tied { value, to: n as u32 });
        }
        format!("%{}{n}", width(ty))
    }

    fn read(&mut self, fx: &Fx, x: Thing) -> String {
        match x {
            Thing::Constant(n) => format!("${n}"),
            Thing::Memory(addr) => format!("%{}", self.push(AsmOperand::Mem { addr, offset: 0 })),
            Thing::Value(value) => {
                let ty = fx.ty(value);
                format!("%{}{}", width(ty), self.push(AsmOperand::In { value, place: any(ty) }))
            }
        }
    }
}

fn fixed(register: &str) -> AsmPlace {
    AsmPlace::Fixed(register.into())
}

/// Any register for a value of a type.
fn any(ty: Type) -> AsmPlace {
    AsmPlace::Class(if ty.is_vector() { AsmClass::Vector } else { AsmClass::Int })
}

/// The letter that names the register of a type.
fn width(ty: Type) -> &'static str {
    match ty {
        Type::I8 => "b",
        Type::I16 => "w",
        Type::I32 => "k",
        _ => "",
    }
}

impl Fx<'_, '_> {
    /// Whether the function is made for processors with these extensions,
    /// by the names LLVM has for them.
    fn has_extensions(&self, names: &str) -> bool {
        let own = crate::features_of(self.cx.m, self.lf);
        let text = self.lf.string_attr(self.cx.m, "target-features").unwrap_or("");
        let has = |name: &str| match Features::named(name) {
            Some(f) => own.has(f),
            // One that RYVEX chooses no instruction by.
            None => text.split(',').rfind(|x| x.get(1..) == Some(name)).is_some_and(|x| x.starts_with('+')),
        };
        names.split(' ').filter(|n| !n.is_empty()).all(has)
    }

    fn need(&self, name: &str, extensions: &str) -> Result<(), Error> {
        if self.has_extensions(extensions) {
            return Ok(());
        }
        err(format!("the intrinsic @{name} in a function that is not made for the extension {extensions}"))
    }

    /// Whether the function has the encodings of VEX.
    fn vex(&self) -> bool {
        self.has_extensions("avx")
    }

    /// Ends a statement: the values of its outputs, in order.
    pub(crate) fn statement(&mut self, t: Text) -> Vec<Value> {
        let outs: Vec<Type> = t
            .operands
            .iter()
            .filter_map(|o| match o {
                AsmOperand::Out { ty, .. } => Some(*ty),
                _ => None,
            })
            .collect();
        let asm = Asm {
            template: t.lines.join("\n\t"),
            intel: false,
            volatile: t.volatile || outs.is_empty(),
            memory: t.memory,
            anywhere: true,
            operands: t.operands,
            clobbers: t.clobbers,
        };
        let v = self.push(Inst::Asm(Box::new(asm)), outs.first().copied());
        let mut out = vec![];
        for (i, &ty) in outs.iter().enumerate() {
            out.push(if i == 0 { v } else { self.push(Inst::Result(v, i as u32), Some(ty)) });
        }
        out
    }

    /// The vector of the IR of a vector type, for an operand.
    fn vector_type(&self, name: &str, ty: &Ty) -> Result<Type, Error> {
        match self.vector_lanes(ty) {
            Some((vt, _)) => Ok(vt),
            None => err(format!("the intrinsic @{name} on {} is not supported", show(ty))),
        }
    }

    /// An argument of a statement.
    fn thing(&mut self, name: &str, a: &Arg) -> Result<Thing, Error> {
        Ok(match self.lay().resolve(&a.ty)? {
            Ty::Vector(..) => {
                let vt = self.vector_type(name, &a.ty)?;
                let v = self.operand(&a.ty, &a.value)?;
                Thing::Value(self.pack(vt, &v))
            }
            Ty::Ptr => Thing::Memory(self.arg1(a)?),
            _ => Thing::Value(self.arg1(a)?),
        })
    }

    /// The elements of a result, or the number it is.
    fn elements(&mut self, v: Value) -> Vec<Value> {
        if self.ty(v).is_vector() { self.unpack(v) } else { vec![v] }
    }

    /// One instruction: `sources` in the order of Intel, whose first one is
    /// the destination too if the encoding says so.
    fn instruction(&mut self, instruction: &str, ret: Type, mut sources: Vec<Thing>) -> Value {
        let old = instruction.starts_with('~');
        let word = instruction.trim_start_matches('~').trim_end_matches(['!', '/', '@']);
        let vectors =
            ret.is_vector() || sources.iter().any(|s| matches!(s, Thing::Value(v) if self.ty(*v).is_vector()));
        let vex = word.starts_with('v') || vectors && !old && self.vex();
        let prefix = if vex && !word.starts_with('v') { "v" } else { "" };
        let several = sources.iter().filter(|s| !matches!(s, Thing::Constant(_))).count() > 1;
        let tied = instruction.ends_with('!') || vectors && several && !vex;
        let mut t = Text { memory: sources.iter().any(|s| matches!(s, Thing::Memory(_))), ..Text::default() };
        let first = match (tied, sources.first()) {
            (true, Some(&Thing::Value(v))) => {
                sources.remove(0);
                Some(v)
            }
            _ => None,
        };
        let to = t.write(ret, first, false);
        let mut words = vec![];
        if let (true, false, Some(&Thing::Value(value))) = (instruction.ends_with('@'), vex, sources.last()) {
            sources.pop();
            t.push(AsmOperand::In { value, place: fixed("xmm0") });
            words.push("%%xmm0".to_string());
        }
        words.extend(sources.into_iter().rev().map(|s| t.read(self, s)));
        words.push(to);
        t.lines.push(format!("{prefix}{word} {}", words.join(", ")));
        self.statement(t)[0]
    }

    /// A row of the table.
    fn row(&mut self, name: &str, row: &Row, ret: &Ty, args: &[Arg]) -> Result<Vec<Value>, Error> {
        self.need(name, row.extensions)?;
        if row.instruction.ends_with('/') {
            return self.by_sixteen(name, row, ret, args);
        }
        let mut things = vec![];
        for (i, a) in args.iter().enumerate() {
            // The way of an instruction is a number in it.
            let last = i + 1 == args.len() && matches!(self.lay().resolve(&a.ty)?, Ty::Int(8 | 32));
            let vectors = args.iter().any(|a| matches!(self.lay().resolve(&a.ty), Ok(Ty::Vector(..))));
            things.push(match self.const_arg(a) {
                Some(n) if last && vectors => Thing::Constant(n & 255),
                None if last && vectors => return err(format!("@{name} with a way that is not a constant")),
                _ => self.thing(name, a)?,
            });
        }
        let order = row.order.map(|o| o.bytes().map(|b| usize::from(b - b'a')).collect());
        let order: Vec<usize> = order.unwrap_or_else(|| (0..things.len()).collect());
        let Some(sources) = order.iter().map(|&i| things.get(i).copied()).collect::<Option<Vec<Thing>>>() else {
            return err(format!("@{name}: missing argument"));
        };
        let ty = match self.lay().resolve(ret)? {
            Ty::Vector(..) => self.vector_type(name, ret)?,
            _ => self.scalar(ret)?.ty(),
        };
        let r = self.instruction(row.instruction, ty, sources);
        Ok(self.elements(r))
    }

    /// An instruction on each 16 bytes of vectors of `i64`.
    fn by_sixteen(&mut self, name: &str, row: &Row, ret: &Ty, args: &[Arg]) -> Result<Vec<Value>, Error> {
        let vt = Type::Vector(Lane::I64);
        let (n, elem) = self.lanes(ret)?;
        if !matches!(self.lay().resolve(&elem)?, Ty::Int(64)) {
            return err(format!("@{name}: unexpected type {}", show(ret)));
        }
        let mut vectors = vec![];
        let mut way = None;
        for a in args {
            match self.const_arg(a) {
                Some(k) if matches!(self.lay().resolve(&a.ty)?, Ty::Int(_)) => way = Some(Thing::Constant(k & 255)),
                _ => vectors.push(self.operand(&a.ty, &a.value)?),
            }
        }
        if vectors.iter().any(|v| v.len() != n) {
            return err(format!("@{name}: unexpected arguments"));
        }
        let mut out = vec![];
        for i in (0..n).step_by(2) {
            let mut sources: Vec<Thing> = vec![];
            for v in &vectors {
                let part = self.pack(vt, &v[i..i + 2]);
                sources.push(Thing::Value(part));
            }
            sources.extend(way);
            let r = self.instruction(row.instruction, vt, sources);
            out.extend(self.unpack(r));
        }
        Ok(out)
    }

    /// An intrinsic of x86: `name` is the whole name.
    pub(crate) fn x86_intrinsic(&mut self, name: &str, ret: &Ty, args: &[Arg]) -> Result<Vec<Value>, Error> {
        if self.cx.target.arch != Arch::X86_64 {
            return err(format!("the intrinsic @{name} is not supported on this target"));
        }
        let own = name.strip_prefix("llvm.x86.").unwrap_or(name);
        if let Some(row) = find(own) {
            return self.row(name, &row, ret, args);
        }
        if let Some((extensions, instruction)) = shift(own) {
            self.need(name, extensions)?;
            let [x, by] = args else { return err(format!("@{name}: unexpected arguments")) };
            let vt = self.vector_type(name, ret)?;
            let x = self.thing(name, x)?;
            // The number alone in a vector, as the instruction reads it.
            let by = self.arg1(by)?;
            let zero = self.iconst(Type::I32, 0);
            let by = self.pack(Type::Vector(Lane::I32), &[by, zero, zero, zero]);
            let r = self.instruction(instruction, vt, vec![x, Thing::Value(by)]);
            return Ok(self.unpack(r));
        }
        if let Some(r) = self.x86_compare(name, own, args)? {
            return Ok(r);
        }
        let parts: Vec<&str> = own.split('.').collect();
        match parts[..] {
            ["avx", "vzeroupper" | "vzeroall"] => {
                // No value of the program is in the registers they clear,
                // and the backend writes `vzeroupper` where the convention
                // wants it.
                self.need(name, "avx")?;
                Ok(vec![])
            }
            ["sse2", "mfence"] | ["sse2", "lfence"] | ["sse", "sfence"] => {
                let t = Text { lines: vec![parts[1].into()], volatile: true, memory: true, ..Text::default() };
                self.statement(t);
                Ok(vec![])
            }
            ["sse", "ldmxcsr" | "stmxcsr"] | ["sse2", "clflush"] | ["clflushopt"] if args.len() == 1 => {
                let p = self.arg1(&args[0])?;
                let mut t = Text { volatile: true, memory: true, ..Text::default() };
                let at = t.read(self, Thing::Memory(p));
                t.lines.push(format!("{} {at}", parts[parts.len() - 1]));
                self.statement(t);
                Ok(vec![])
            }
            ["rdtsc"] | ["rdtscp"] | ["xgetbv"] => self.x86_counter(name, own, args),
            [step @ ("rdrand" | "rdseed"), bits] => {
                self.need(name, if step == "rdrand" { "rdrnd" } else { step })?;
                let (ty, letter) = match bits {
                    "16" => (Type::I16, 'w'),
                    "32" => (Type::I32, 'l'),
                    _ => (Type::I64, 'q'),
                };
                let mut t = Text { volatile: true, ..Text::default() };
                let x = t.write(ty, None, false);
                let done = t.write(Type::I8, None, false);
                t.lines = vec![format!("{step}{letter} {x}"), format!("setc {done}")];
                let r = self.statement(t);
                Ok(vec![r[0], self.resize(r[1], Type::I32)])
            }
            ["addcarry" | "subborrow", _] if args.len() == 3 => {
                let carry = self.arg1(&args[0])?;
                let (x, y) = (self.arg1(&args[1])?, self.arg1(&args[2])?);
                let zero = self.zero(self.ty(carry));
                let carry = self.icmp(ICond::Ne, carry, zero);
                let more = self.resize(carry, self.ty(x));
                let (r, a, b) = if parts[0] == "addcarry" {
                    let sum = self.bin(BinOp::Add, x, y);
                    let a = self.icmp(ICond::Ult, sum, x);
                    let r = self.bin(BinOp::Add, sum, more);
                    (r, a, self.icmp(ICond::Ult, r, sum))
                } else {
                    let d = self.bin(BinOp::Sub, x, y);
                    let a = self.icmp(ICond::Ult, x, y);
                    (self.bin(BinOp::Sub, d, more), a, self.icmp(ICond::Ult, d, more))
                };
                Ok(vec![self.bin(BinOp::Or, a, b), r])
            }
            // `a * b + c` rounded once in the elements of odd number, and
            // `a * b - c` in the others.
            ["fma", "vfmaddsub", ..] if args.len() == 3 => {
                self.need(name, "fma")?;
                let mut v = vec![];
                for a in args {
                    v.push(self.operand(&a.ty, &a.value)?);
                }
                let mut out = vec![];
                for (i, ((&a, &b), &c)) in v[0].iter().zip(&v[1]).zip(&v[2]).enumerate() {
                    let t = self.ty(c);
                    let c = if i % 2 == 0 { self.push(Inst::Unary(UnOp::FNeg, c), Some(t)) } else { c };
                    out.push(self.push(Inst::Fma(FmaOp::Fused, a, b, c), Some(t)));
                }
                Ok(out)
            }
            // A read of memory no alignment is promised of.
            ["sse3", "ldu", "dq"] | ["avx", "ldu", "dq", "256"] => {
                let p = self.arg1(&args[0])?;
                self.access_align = 1;
                let r = self.load_value(ret, p);
                self.access_align = 0;
                r
            }
            ["sse2", "maskmov", "dqu"] if args.len() == 3 => {
                let (x, mask) = (self.thing(name, &args[0])?, self.thing(name, &args[1])?);
                let p = self.arg1(&args[2])?;
                let mut t = Text { volatile: true, memory: true, ..Text::default() };
                t.push(AsmOperand::In { value: p, place: fixed("rdi") });
                let (mask, x) = (t.read(self, mask), t.read(self, x));
                let v = if self.vex() { "v" } else { "" };
                t.lines.push(format!("{v}maskmovdqu {mask}, {x}"));
                self.statement(t);
                Ok(vec![])
            }
            ["avx" | "avx2", "maskstore", lane, ..] if args.len() == 3 => {
                self.need(name, parts[0])?;
                let p = self.arg1(&args[0])?;
                let (mask, x) = (self.thing(name, &args[1])?, self.thing(name, &args[2])?);
                let mut t = Text { volatile: true, memory: true, ..Text::default() };
                let (mask, x) = (t.read(self, mask), t.read(self, x));
                let to = t.read(self, Thing::Memory(p));
                let word = match lane {
                    "ps" => "vmaskmovps",
                    "pd" => "vmaskmovpd",
                    "d" => "vpmaskmovd",
                    _ => "vpmaskmovq",
                };
                t.lines.push(format!("{word} {x}, {mask}, {to}"));
                self.statement(t);
                Ok(vec![])
            }
            ["avx2", "gather", index, lane, ..] if args.len() == 5 => self.x86_gather(name, [index, lane], ret, args),
            _ => err(format!("the intrinsic @{name} is not supported")),
        }
    }

    /// `rdtsc`, `rdtscp`, `xgetbv`: 64 bits in two registers of 32.
    fn x86_counter(&mut self, name: &str, own: &str, args: &[Arg]) -> Result<Vec<Value>, Error> {
        let mut t = Text { lines: vec![own.into()], volatile: true, ..Text::default() };
        for register in ["rax", "rdx"] {
            t.push(AsmOperand::Out { ty: Type::I32, place: fixed(register), early: false });
        }
        match own {
            "rdtscp" => {
                t.push(AsmOperand::Out { ty: Type::I32, place: fixed("rcx"), early: false });
            }
            "xgetbv" => {
                self.need(name, "xsave")?;
                let [which] = args else { return err(format!("@{name}: unexpected arguments")) };
                let which = self.arg1(which)?;
                t.push(AsmOperand::In { value: which, place: fixed("rcx") });
            }
            _ => {}
        }
        let r = self.statement(t);
        let (lo, hi) = (self.resize(r[0], Type::I64), self.resize(r[1], Type::I64));
        let hi = self.bin_k(BinOp::Shl, hi, 32);
        let mut out = vec![self.bin(BinOp::Or, hi, lo)];
        out.extend(r.get(2));
        Ok(out)
    }

    /// The comparisons that give an `i32`: of the first elements
    /// (`comieq`), of the bits of two vectors (`ptest`), and those of
    /// strings; `None` for another intrinsic.
    fn x86_compare(&mut self, name: &str, own: &str, args: &[Arg]) -> Result<Option<Vec<Value>>, Error> {
        let parts: Vec<&str> = own.split('.').collect();
        let word = parts.get(1).copied().unwrap_or("");
        if let ("sse" | "sse2", Some(cond)) =
            (parts[0], word.strip_prefix("ucomi").or_else(|| word.strip_prefix("comi")))
        {
            let cond = match cond {
                "eq" => FCond::Eq,
                "neq" => FCond::Ne,
                "lt" => FCond::Lt,
                "le" => FCond::Le,
                "gt" => FCond::Gt,
                "ge" => FCond::Ge,
                _ => return Ok(None),
            };
            let [a, b] = args else { return err(format!("@{name}: unexpected arguments")) };
            let (a, b) = (self.operand(&a.ty, &a.value)?, self.operand(&b.ty, &b.value)?);
            let r = self.fcmp(cond, a[0], b[0]);
            return Ok(Some(vec![self.resize(r, Type::I32)]));
        }
        // The flag that is the answer: Z, C, or neither.
        let test = ["ptest", "vtest"].iter().find_map(|t| word.strip_prefix(t));
        if let Some(flag) = test {
            let flag = match flag {
                "z" => "e",
                "c" => "b",
                "nzc" => "a",
                _ => return Ok(None),
            };
            self.need(name, if parts[0] == "sse41" { "sse4.1" } else { "avx" })?;
            let instruction = match parts.get(2) {
                Some(&"ps") => "vtestps",
                Some(&"pd") => "vtestpd",
                _ if self.vex() => "vptest",
                _ => "ptest",
            };
            let [a, b] = args else { return err(format!("@{name}: unexpected arguments")) };
            let (a, b) = (self.thing(name, a)?, self.thing(name, b)?);
            let mut t = Text::default();
            let to = t.write(Type::I8, None, false);
            let (b, a) = (t.read(self, b), t.read(self, a));
            t.lines = vec![format!("{instruction} {b}, {a}"), format!("set{flag} {to}")];
            let r = self.statement(t)[0];
            return Ok(Some(vec![self.resize(r, Type::I32)]));
        }
        let Some(kind) = word.strip_prefix("pcmpestr").or_else(|| word.strip_prefix("pcmpistr")) else {
            return Ok(None);
        };
        self.need(name, "sse4.2")?;
        let explicit = word.starts_with("pcmpestr");
        let (a, b, way) = match (explicit, args) {
            (true, [a, _, b, _, way]) => (a, b, way),
            (false, [a, b, way]) => (a, b, way),
            _ => return err(format!("@{name}: unexpected arguments")),
        };
        let Some(way) = self.const_arg(way) else {
            return err(format!("@{name} with a way that is not a constant"));
        };
        let (a, b) = (self.thing(name, a)?, self.thing(name, b)?);
        // The mask in xmm0, the index in ecx, or a flag.
        let mut t = Text::default();
        let mask = kind == "m128";
        let index = kind == "i128";
        let bytes = Type::Vector(Lane::I8);
        let mut set = None;
        if mask {
            t.push(AsmOperand::Out { ty: bytes, place: fixed("xmm0"), early: false });
        } else if index {
            t.push(AsmOperand::Out { ty: Type::I32, place: fixed("rcx"), early: false });
        } else {
            let flag = match kind {
                "ia128" => "a",
                "ic128" => "b",
                "io128" => "o",
                "is128" => "s",
                "iz128" => "e",
                _ => return Ok(None),
            };
            set = Some(format!("set{flag} {}", t.write(Type::I8, None, false)));
            t.clobbers.push("rcx".into());
        }
        if explicit {
            for (i, register) in [(1, "rax"), (3, "rdx")] {
                let value = self.arg1(&args[i])?;
                t.push(AsmOperand::In { value, place: fixed(register) });
            }
        }
        let (b, a) = (t.read(self, b), t.read(self, a));
        let v = if self.vex() { "v" } else { "" };
        let ending = if mask { 'm' } else { 'i' };
        t.lines.push(format!("{v}{}{ending} ${}, {b}, {a}", &word[..8], way & 255));
        t.lines.extend(set);
        let r = self.statement(t)[0];
        Ok(Some(if mask { self.unpack(r) } else { vec![self.resize(r, Type::I32)] }))
    }

    /// A gather of AVX2: the elements whose bit of the mask is set, read at
    /// the base plus their index, the others passed through.
    fn x86_gather(
        &mut self,
        name: &str,
        [index, lane]: [&str; 2],
        ret: &Ty,
        args: &[Arg],
    ) -> Result<Vec<Value>, Error> {
        self.need(name, "avx2")?;
        let kind = match lane {
            "ps" | "pd" => "vgather",
            _ => "vpgather",
        };
        let Some(scale @ (1 | 2 | 4 | 8)) = self.const_arg(&args[4]) else {
            return err(format!("@{name}: a scale that is not 1, 2, 4 or 8"));
        };
        let vt = self.vector_type(name, ret)?;
        let old = self.operand(&args[0].ty, &args[0].value)?;
        let old = self.pack(vt, &old);
        let base = self.arg1(&args[1])?;
        let indices = self.thing(name, &args[2])?;
        let mask_ty = self.vector_type(name, &args[3].ty)?;
        let mask = self.operand(&args[3].ty, &args[3].value)?;
        let mask = self.pack(mask_ty, &mask);
        let mut t = Text { memory: true, ..Text::default() };
        let to = t.write(vt, Some(old), true);
        // The instruction clears it.
        let mask = t.write(mask_ty, Some(mask), true);
        let base = t.push(AsmOperand::In { value: base, place: AsmPlace::Class(AsmClass::Int) });
        let indices = t.read(self, indices);
        t.lines.push(format!("{kind}{index}{lane} {mask}, (%{base},{indices},{scale}), {to}"));
        let r = self.statement(t)[0];
        Ok(self.unpack(r))
    }

    /// `llvm.pext` and `llvm.pdep`, for every processor since LLVM 23:
    /// the bits a mask chooses put together, or spread. With BMI2 only.
    pub(crate) fn bits_of_mask(&mut self, name: &str, op: &str, ty: &Ty, args: &[Arg]) -> Result<Vec<Value>, Error> {
        if self.cx.target.arch != Arch::X86_64 || !self.has_extensions("bmi2") {
            return err(format!("the intrinsic @{name} is not supported but on x86-64 with BMI2"));
        }
        let [x, mask] = args else { return err(format!("@{name}: unexpected arguments")) };
        let t = self.scalar(ty)?.ty();
        let long = t == Type::I64;
        let (x, mask) = (self.arg1(x)?, self.arg1(mask)?);
        let wide = if long { Type::I64 } else { Type::I32 };
        let (x, mask) = (self.resize(x, wide), self.resize(mask, wide));
        let word = format!("{op}{}", if long { 'q' } else { 'l' });
        let r = self.instruction(&word, wide, vec![Thing::Value(x), Thing::Value(mask)]);
        Ok(vec![self.resize(r, t)])
    }
}
