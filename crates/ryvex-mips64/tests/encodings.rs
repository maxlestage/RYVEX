//! The instructions the backend writes, each compared with what `llvm-mc`
//! assembles from its text. Skipped, with a message, when `llvm-mc` cannot
//! be found.

use ryvex_codegen::overalign;
use ryvex_codegen::regalloc::Reg;
use ryvex_ir::ByteOrder;
use ryvex_mips64::inst::*;
use std::path::PathBuf;
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-mips64-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The `.text` of an ELF object of 64 bits, of the byte order given.
fn text_of(order: ByteOrder, obj: &[u8]) -> Vec<u8> {
    let u16_at = |o: usize| order.read(&obj[o..o + 2]) as usize;
    let u32_at = |o: usize| order.read(&obj[o..o + 4]) as usize;
    let u64_at = |o: usize| order.read(&obj[o..o + 8]) as usize;
    let (shoff, shnum, shstrndx) = (u64_at(0x28), u16_at(0x3c), u16_at(0x3e));
    let header = |i: usize| shoff + 64 * i;
    let names = u64_at(header(shstrndx) + 24);
    let text = (0..shnum)
        .find(|&i| obj[names + u32_at(header(i))..].starts_with(b".text\0"))
        .expect("an object has a .text section");
    obj[u64_at(header(text) + 24)..][..u64_at(header(text) + 32)].to_vec()
}

/// What `llvm-mc` assembles from `text` for the target of the byte order
/// given; `None` without `llvm-mc`.
fn assemble(order: ByteOrder, dir: &TempDir, text: &str) -> Option<Vec<u8>> {
    let triple =
        if order == ByteOrder::Big { "-triple=mips64-linux-gnuabi64" } else { "-triple=mips64el-linux-gnuabi64" };
    let source = dir.0.join("code.s");
    std::fs::write(&source, format!(".set noreorder\n.set noat\n.text\nstart:\n{text}\n")).unwrap();
    let out = Command::new("llvm-mc")
        .current_dir(&dir.0)
        .args([triple, "-mcpu=mips64r2", "-filetype=obj", "code.s", "-o", "code.o"])
        .output()
        .ok()?;
    assert!(out.status.success(), "llvm-mc:\n{text}\n{}", String::from_utf8_lossy(&out.stderr));
    Some(text_of(order, &std::fs::read(dir.0.join("code.o")).unwrap()))
}

fn r(n: u8) -> Reg {
    Reg::phys(n)
}

/// A frame with a slot of 12 bytes, one of 20 bytes aligned to 64, and s0
/// saved.
fn frame() -> Frame {
    Frame {
        slot_offsets: vec![-48, -128],
        slot_places: vec![overalign::place(12, 4, 16), overalign::place(20, 64, 16)],
        spill_base: -48,
        saved: vec![S0],
        size: 144,
        outgoing: 0,
        home: 0,
        pic: false,
        bare: false,
    }
}

/// The code of instructions that follow the block 0, with every jump
/// between blocks in the form `form`.
fn code(order: ByteOrder, insts: &[Inst], form: u8) -> Vec<u8> {
    let mut asm = Asm::with_first_form(order, 1, vec![], form);
    asm.block_at[0] = 0;
    for i in insts {
        asm.emit(i, &frame(), None);
    }
    asm.finish().expect("the jumps reach");
    asm.code
}

/// The text of a case on the big-endian target, from that of the
/// little-endian one: the instructions that read or write the two ends of a
/// misaligned value trade their addresses. Nothing else differs.
fn on_big(text: &str) -> String {
    // The two bytes of a value of 16 bits.
    let halves = [
        ("lbu $24, 9($4)\nlbu $2, 8($4)\n", "lbu $24, 8($4)\nlbu $2, 9($4)\n"),
        ("sb $2, 8($4)\ndsrl $24, $2, 8\nsb $24, 9($4)", "sb $2, 9($4)\ndsrl $24, $2, 8\nsb $24, 8($4)"),
    ];
    for (little, big) in halves {
        if text.starts_with(little) {
            return text.replacen(little, big, 1);
        }
    }
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    for i in 0..lines.len().saturating_sub(1) {
        if ["lwr ", "ldr ", "swr ", "sdr "].iter().any(|op| lines[i].starts_with(op)) {
            // "name register, address", twice.
            let (right, left) = (lines[i].clone(), lines[i + 1].clone());
            let (right, low) = right.split_once(", ").unwrap();
            let (left, high) = left.split_once(", ").unwrap();
            lines[i] = format!("{right}, {high}");
            lines[i + 1] = format!("{left}, {low}");
        }
    }
    lines.join("\n")
}

#[test]
fn instructions_as_llvm_mc_assembles_them() {
    for order in [ByteOrder::Little, ByteOrder::Big] {
        instructions_in(order)
    }
}

fn instructions_in(order: ByteOrder) {
    let big = order == ByteOrder::Big;
    let (v0, a0, a1) = (r(V0), r(A0), r(A1));
    let (f0, f12, f13) = (r(F0), r(F12), r(F12 + 1));
    let alu = |op| Inst::Alu { op, dst: v0, a: a0, b: a1 };
    let imm = |op, imm| Inst::AluImm { op, dst: v0, src: a0, imm };
    let li = |imm: i64| Inst::LoadImm { dst: v0, imm: imm as u64 };
    let load = |op, off, aligned| Inst::Load { op, dst: v0, base: a0, off, aligned };
    let store = |op, off, aligned| Inst::Store { op, src: v0, base: a0, off, aligned };
    let branch = |cond, a, b| Inst::Branch { cond, a, b, target: 0 };
    let div = |op, word, min| Inst::Div { op, word, dst: v0, a: a0, b: a1, min, check: true };
    let falu = |op, double| Inst::FAlu { op, double, dst: f0, a: f12, b: f13 };
    let fcmp = |cond, double| Inst::FCmp { cond, double, dst: v0, a: f12, b: f13 };
    let ftoi = |double, signed, bits| Inst::FToI { double, signed, bits, dst: v0, src: f12 };
    let zero = r(ZERO);
    let cases: Vec<(Inst, &str)> = vec![
        (alu(AluOp::Addu), "addu $2, $4, $5"),
        (alu(AluOp::Daddu), "daddu $2, $4, $5"),
        (alu(AluOp::Subu), "subu $2, $4, $5"),
        (alu(AluOp::Dsubu), "dsubu $2, $4, $5"),
        (alu(AluOp::Slt), "slt $2, $4, $5"),
        (alu(AluOp::Sltu), "sltu $2, $4, $5"),
        (alu(AluOp::And), "and $2, $4, $5"),
        (alu(AluOp::Or), "or $2, $4, $5"),
        (alu(AluOp::Xor), "xor $2, $4, $5"),
        (alu(AluOp::Nor), "nor $2, $4, $5"),
        (alu(AluOp::Sllv), "sllv $2, $4, $5"),
        (alu(AluOp::Srlv), "srlv $2, $4, $5"),
        (alu(AluOp::Srav), "srav $2, $4, $5"),
        (alu(AluOp::Dsllv), "dsllv $2, $4, $5"),
        (alu(AluOp::Dsrlv), "dsrlv $2, $4, $5"),
        (alu(AluOp::Dsrav), "dsrav $2, $4, $5"),
        (alu(AluOp::Mul), "mul $2, $4, $5"),
        (alu(AluOp::Dmul), "dmult $4, $5\nmflo $2"),
        (alu(AluOp::Mulh), "mult $4, $5\nmfhi $2"),
        (alu(AluOp::Mulhu), "multu $4, $5\nmfhi $2"),
        (alu(AluOp::Dmulh), "dmult $4, $5\nmfhi $2"),
        (alu(AluOp::Dmulhu), "dmultu $4, $5\nmfhi $2"),
        (imm(ImmOp::Addiu, -3), "addiu $2, $4, -3"),
        (imm(ImmOp::Daddiu, 32767), "daddiu $2, $4, 32767"),
        (imm(ImmOp::Slti, -32768), "slti $2, $4, -32768"),
        (imm(ImmOp::Sltiu, 1), "sltiu $2, $4, 1"),
        (imm(ImmOp::Andi, 65535), "andi $2, $4, 65535"),
        (imm(ImmOp::Ori, 4660), "ori $2, $4, 4660"),
        (imm(ImmOp::Xori, 255), "xori $2, $4, 255"),
        (imm(ImmOp::Sll, 5), "sll $2, $4, 5"),
        (imm(ImmOp::Srl, 31), "srl $2, $4, 31"),
        (imm(ImmOp::Sra, 1), "sra $2, $4, 1"),
        (imm(ImmOp::Dsll, 5), "dsll $2, $4, 5"),
        (imm(ImmOp::Dsll, 37), "dsll32 $2, $4, 5"),
        (imm(ImmOp::Dsrl, 31), "dsrl $2, $4, 31"),
        (imm(ImmOp::Dsrl, 32), "dsrl32 $2, $4, 0"),
        (imm(ImmOp::Dsra, 8), "dsra $2, $4, 8"),
        (imm(ImmOp::Dsra, 63), "dsra32 $2, $4, 31"),
        (Inst::Mov { dst: v0, src: a0 }, "or $2, $4, $zero"),
        (Inst::Zext { dst: v0, src: a0, bits: 8 }, "andi $2, $4, 255"),
        (Inst::Zext { dst: v0, src: a0, bits: 16 }, "andi $2, $4, 65535"),
        (Inst::Zext { dst: v0, src: a0, bits: 32 }, "dext $2, $4, 0, 32"),
        (Inst::Field { dst: v0, src: a0, low: 12, bits: 9 }, "dext $2, $4, 12, 9"),
        (Inst::Field { dst: v0, src: a0, low: 31, bits: 32 }, "dext $2, $4, 31, 32"),
        (Inst::Field { dst: v0, src: a0, low: 0, bits: 40 }, "dextm $2, $4, 0, 40"),
        (Inst::Field { dst: v0, src: a0, low: 1, bits: 63 }, "dextm $2, $4, 1, 63"),
        (Inst::Field { dst: v0, src: a0, low: 32, bits: 32 }, "dextu $2, $4, 32, 32"),
        (Inst::Field { dst: v0, src: a0, low: 60, bits: 3 }, "dextu $2, $4, 60, 3"),
        (Inst::Clear { dst: v0, src: a0, bits: 12 }, "move $2, $4\ndins $2, $zero, 0, 12"),
        (Inst::Clear { dst: v0, src: v0, bits: 32 }, "dins $2, $zero, 0, 32"),
        (Inst::Clear { dst: v0, src: v0, bits: 33 }, "dinsm $2, $zero, 0, 33"),
        (Inst::Clear { dst: v0, src: v0, bits: 63 }, "dinsm $2, $zero, 0, 63"),
        (Inst::Sext { dst: v0, src: a0, bits: 8 }, "seb $2, $4"),
        (Inst::Sext { dst: v0, src: a0, bits: 16 }, "seh $2, $4"),
        (Inst::Sext { dst: v0, src: a0, bits: 32 }, "sll $2, $4, 0"),
        (Inst::ZeroIfZero { dst: v0, cond: a0 }, "movz $2, $zero, $4"),
        (li(-1), "daddiu $2, $zero, -1"),
        (li(65535), "ori $2, $zero, 65535"),
        (li(0x1234_5678), "lui $2, 0x1234\nori $2, $2, 0x5678"),
        (li(-0x8000_0000), "lui $2, 0x8000"),
        (li(0x1_0000_0000), "daddiu $2, $zero, 1\ndsll32 $2, $2, 0"),
        (
            li(0x1234_5678_9abc_def0),
            "lui $2, 0x1234\nori $2, $2, 0x5678\ndsll $2, $2, 16\nori $2, $2, 0x9abc\ndsll $2, $2, 16\nori $2, $2, 0xdef0",
        ),
        (li(0x0001_0000_0000_ffff), "lui $2, 1\ndsll32 $2, $2, 0\nori $2, $2, 0xffff"),
        (load(LoadOp::Bu, 8, false), "lbu $2, 8($4)"),
        (load(LoadOp::Hu, 8, true), "lhu $2, 8($4)"),
        (load(LoadOp::W, -8, true), "lw $2, -8($4)"),
        (load(LoadOp::D, 32760, true), "ld $2, 32760($4)"),
        (load(LoadOp::D, 65536, true), "lui $1, 1\ndaddu $1, $1, $4\nld $2, 0($1)"),
        (load(LoadOp::Hu, 8, false), "lbu $24, 9($4)\nlbu $2, 8($4)\ndsll $24, $24, 8\nor $2, $2, $24"),
        (load(LoadOp::W, 8, false), "lwr $2, 8($4)\nlwl $2, 11($4)"),
        (load(LoadOp::D, 8, false), "ldr $2, 8($4)\nldl $2, 15($4)"),
        // The last byte is beyond 16 bits.
        (load(LoadOp::D, 32764, false), "daddiu $1, $zero, 32764\ndaddu $1, $1, $4\nldr $2, 0($1)\nldl $2, 7($1)"),
        // The destination is the base.
        (
            Inst::Load { op: LoadOp::W, dst: a0, base: a0, off: 0, aligned: false },
            "lwr $24, 0($4)\nlwl $24, 3($4)\nor $4, $24, $zero",
        ),
        (store(StoreOp::B, 8, false), "sb $2, 8($4)"),
        (store(StoreOp::H, 8, true), "sh $2, 8($4)"),
        (store(StoreOp::W, 8, true), "sw $2, 8($4)"),
        (store(StoreOp::D, 8, true), "sd $2, 8($4)"),
        (store(StoreOp::H, 8, false), "sb $2, 8($4)\ndsrl $24, $2, 8\nsb $24, 9($4)"),
        (store(StoreOp::W, 8, false), "swr $2, 8($4)\nswl $2, 11($4)"),
        (store(StoreOp::D, 8, false), "sdr $2, 8($4)\nsdl $2, 15($4)"),
        (Inst::FLoad { double: false, dst: f0, base: a0, off: 8, aligned: true }, "lwc1 $f0, 8($4)"),
        (Inst::FLoad { double: true, dst: f0, base: a0, off: 8, aligned: true }, "ldc1 $f0, 8($4)"),
        (
            Inst::FLoad { double: false, dst: f0, base: a0, off: 8, aligned: false },
            "lwr $24, 8($4)\nlwl $24, 11($4)\nmtc1 $24, $f0",
        ),
        (
            Inst::FLoad { double: true, dst: f0, base: a0, off: 8, aligned: false },
            "ldr $24, 8($4)\nldl $24, 15($4)\ndmtc1 $24, $f0",
        ),
        (Inst::FStore { double: false, src: f0, base: a0, off: 8, aligned: true }, "swc1 $f0, 8($4)"),
        (Inst::FStore { double: true, src: f0, base: a0, off: 8, aligned: true }, "sdc1 $f0, 8($4)"),
        (
            Inst::FStore { double: false, src: f0, base: a0, off: 8, aligned: false },
            "mfc1 $24, $f0\nswr $24, 8($4)\nswl $24, 11($4)",
        ),
        (
            Inst::FStore { double: true, src: f0, base: a0, off: 8, aligned: false },
            "dmfc1 $24, $f0\nsdr $24, 8($4)\nsdl $24, 15($4)",
        ),
        (Inst::LeaFrame { dst: v0, at: FrameRef::Slot(0) }, "daddiu $2, $30, -48"),
        // Aligned to 64 in the 68 bytes from fp - 128.
        (
            Inst::LeaFrame { dst: v0, at: FrameRef::Slot(1) },
            "daddiu $2, $30, -80\ndaddiu $1, $zero, -64\nand $2, $2, $1",
        ),
        (
            Inst::ZeroSlot { slot: 1, size: 20 },
            "sd $zero, -128($30)\nsd $zero, -120($30)\nsd $zero, -112($30)\nsd $zero, -104($30)\nsd $zero, -96($30)\nsd $zero, -88($30)\nsd $zero, -80($30)\nsd $zero, -72($30)\nsw $zero, -64($30)",
        ),
        (
            Inst::ZeroSlot { slot: 0, size: 15 },
            "sd $zero, -48($30)\nsw $zero, -40($30)\nsh $zero, -36($30)\nsb $zero, -34($30)",
        ),
        (
            Inst::ZeroSlot { slot: 0, size: 72 },
            "daddiu $24, $30, 24\ndaddiu $1, $30, -48\n1: sd $zero, 0($1)\ndaddiu $1, $1, 8\nbne $1, $24, 1b\nnop",
        ),
        (Inst::LoadFrame { w: Width::X, dst: v0, at: FrameRef::Spill(1) }, "ld $2, -64($30)"),
        (Inst::LoadFrame { w: Width::D, dst: f0, at: FrameRef::InArg(2) }, "ldc1 $f0, 16($30)"),
        (Inst::StoreFrame { w: Width::S, src: f0, at: FrameRef::Spill(0) }, "swc1 $f0, -56($30)"),
        (Inst::StoreArg { w: Width::X, src: v0, off: 24 }, "sd $2, 24($29)"),
        (
            Inst::LeaSym { dst: v0, sym: "sym".into() },
            "lui $2, %highest(sym)\ndaddiu $2, $2, %higher(sym)\ndsll $2, $2, 16\ndaddiu $2, $2, %hi(sym)\ndsll $2, $2, 16\ndaddiu $2, $2, %lo(sym)",
        ),
        (Inst::CallSym { sym: "sym".into(), args: vec![], rets: vec![] }, "jal sym\nnop"),
        (Inst::CallReg { target: a0, args: vec![], rets: vec![] }, "or $25, $4, $zero\njalr $25\nnop"),
        (Inst::Syscall { args: vec![], rets: vec![] }, "syscall\ndsubu $1, $zero, $2\nmovn $2, $1, $7"),
        (Inst::Jump { target: 0 }, "b start\nnop"),
        (branch(Cond::Eq, a0, a1), "beq $4, $5, start\nnop"),
        (branch(Cond::Ne, a0, a1), "bne $4, $5, start\nnop"),
        (branch(Cond::Lt, a0, a1), "slt $1, $4, $5\nbne $1, $zero, start\nnop"),
        (branch(Cond::Ge, a0, a1), "slt $1, $4, $5\nbeq $1, $zero, start\nnop"),
        (branch(Cond::Ltu, a0, a1), "sltu $1, $4, $5\nbne $1, $zero, start\nnop"),
        (branch(Cond::Geu, a0, a1), "sltu $1, $4, $5\nbeq $1, $zero, start\nnop"),
        (branch(Cond::Lt, a0, zero), "bltz $4, start\nnop"),
        (branch(Cond::Ge, a0, zero), "bgez $4, start\nnop"),
        (branch(Cond::Lt, zero, a1), "bgtz $5, start\nnop"),
        (branch(Cond::Ge, zero, a1), "blez $5, start\nnop"),
        (
            Inst::Ret { rets: vec![] },
            "ld $16, -24($30)\nld $31, -8($30)\nor $1, $30, $zero\nld $30, -16($1)\nor $29, $1, $zero\njr $31\nnop",
        ),
        (Inst::Trap, "break"),
        (div(DivOp::Div, false, None), "teq $5, $zero, 7\nddiv $zero, $4, $5\nmflo $2"),
        (div(DivOp::Modu, false, None), "teq $5, $zero, 7\nddivu $zero, $4, $5\nmfhi $2"),
        (div(DivOp::Divu, true, None), "teq $5, $zero, 7\ndivu $zero, $4, $5\nmflo $2"),
        (
            div(DivOp::Mod, true, Some(i32::MIN as i64)),
            "teq $5, $zero, 7\nlui $1, 0x8000\nxor $1, $1, $4\nnor $24, $5, $zero\nor $1, $1, $24\nteq $1, $zero, 6\ndiv $zero, $4, $5\nmfhi $2",
        ),
        (falu(FOp::Add, false), "add.s $f0, $f12, $f13"),
        (falu(FOp::Sub, true), "sub.d $f0, $f12, $f13"),
        (falu(FOp::Mul, true), "mul.d $f0, $f12, $f13"),
        (falu(FOp::Div, false), "div.s $f0, $f12, $f13"),
        (Inst::FNeg { double: false, dst: f0, src: f12 }, "neg.s $f0, $f12"),
        (Inst::FNeg { double: true, dst: f0, src: f12 }, "neg.d $f0, $f12"),
        (Inst::FSqrt { double: false, dst: f0, src: f12 }, "sqrt.s $f0, $f12"),
        (Inst::FSqrt { double: true, dst: f0, src: f12 }, "sqrt.d $f0, $f12"),
        (Inst::FMov { double: false, dst: f0, src: f12 }, "mov.s $f0, $f12"),
        (Inst::FMov { double: true, dst: f0, src: f12 }, "mov.d $f0, $f12"),
        (fcmp(FloatCond::Eq, true), "c.eq.d $f12, $f13\nori $2, $zero, 1\nmovf $2, $zero, $fcc0"),
        (fcmp(FloatCond::Lt, false), "c.olt.s $f12, $f13\nori $2, $zero, 1\nmovf $2, $zero, $fcc0"),
        (fcmp(FloatCond::Le, true), "c.ole.d $f12, $f13\nori $2, $zero, 1\nmovf $2, $zero, $fcc0"),
        (fcmp(FloatCond::Une, false), "c.eq.s $f12, $f13\nori $2, $zero, 1\nmovt $2, $zero, $fcc0"),
        (Inst::CvtIF { double: true, unsigned: false, dst: f0, src: a0 }, "dmtc1 $4, $f0\ncvt.d.l $f0, $f0"),
        (
            Inst::CvtIF { double: false, unsigned: true, dst: f0, src: a0 },
            "bltz $4, 1f\nnop\ndmtc1 $4, $f0\ncvt.s.l $f0, $f0\nb 2f\nnop\n1: dsrl $1, $4, 1\nandi $24, $4, 1\nor $1, $1, $24\ndmtc1 $1, $f0\ncvt.s.l $f0, $f0\nadd.s $f0, $f0, $f0\n2:",
        ),
        (Inst::CvtFF { to_double: true, dst: f0, src: f12 }, "cvt.d.s $f0, $f12"),
        (Inst::CvtFF { to_double: false, dst: f0, src: f12 }, "cvt.s.d $f0, $f12"),
        (Inst::MovIF { double: false, dst: f0, src: a0 }, "mtc1 $4, $f0"),
        (Inst::MovIF { double: true, dst: f0, src: a0 }, "dmtc1 $4, $f0"),
        (Inst::MovFI { double: false, dst: v0, src: f12 }, "mfc1 $2, $f12"),
        (Inst::MovFI { double: true, dst: v0, src: f12 }, "dmfc1 $2, $f12"),
        (
            ftoi(true, true, 64),
            "or $2, $zero, $zero\nc.eq.d $f12, $f12\nbc1f 9f\nnop\nlui $1, 0x43e0\ndsll32 $1, $1, 0\ndmtc1 $1, $f23\ndaddiu $2, $zero, -1\ndsrl $2, $2, 1\nc.ole.d $f23, $f12\nbc1t 9f\nnop\nneg.d $f23, $f23\nlui $2, 0x8000\ndsll32 $2, $2, 0\nc.ole.d $f12, $f23\nbc1t 9f\nnop\ntrunc.l.d $f23, $f12\ndmfc1 $2, $f23\n9:",
        ),
        (
            ftoi(false, false, 64),
            "or $2, $zero, $zero\ndmtc1 $zero, $f23\nc.ule.s $f12, $f23\nbc1t 9f\nnop\nlui $1, 0x5f00\nmtc1 $1, $f23\nc.olt.s $f12, $f23\nbc1t 8f\nnop\nadd.s $f22, $f23, $f23\ndaddiu $2, $zero, -1\nc.ole.s $f22, $f12\nbc1t 9f\nnop\nsub.s $f22, $f12, $f23\ntrunc.l.s $f23, $f22\ndmfc1 $2, $f23\nlui $1, 0x8000\ndsll32 $1, $1, 0\ndaddu $2, $2, $1\nb 9f\nnop\n8: trunc.l.s $f23, $f12\ndmfc1 $2, $f23\n9:",
        ),
        (
            ftoi(false, true, 8),
            "or $2, $zero, $zero\nc.eq.s $f12, $f12\nbc1f 9f\nnop\nlui $1, 0x5f00\nmtc1 $1, $f23\ndaddiu $2, $zero, -1\ndsrl $2, $2, 1\nc.ole.s $f23, $f12\nbc1t 9f\nnop\nneg.s $f23, $f23\nlui $2, 0x8000\ndsll32 $2, $2, 0\nc.ole.s $f12, $f23\nbc1t 9f\nnop\ntrunc.l.s $f23, $f12\ndmfc1 $2, $f23\n9: daddiu $1, $zero, 127\nslt $24, $1, $2\nmovn $2, $1, $24\ndaddiu $1, $zero, -128\nslt $24, $2, $1\nmovn $2, $1, $24\nandi $2, $2, 255",
        ),
        (
            Inst::FSelect { double: true, dst: f0, cond: a0, a: f12, b: f13 },
            "mov.d $f23, $f13\nmovn.d $f23, $f12, $4\nmov.d $f0, $f23",
        ),
        (
            Inst::FSelect { double: false, dst: f0, cond: a0, a: f12, b: f13 },
            "mov.s $f23, $f13\nmovn.s $f23, $f12, $4\nmov.s $f0, $f23",
        ),
    ];
    let dir = TempDir::new("encodings");
    let mut moved = 0;
    for (inst, text) in &cases {
        let text = if big { on_big(text) } else { text.to_string() };
        moved += usize::from(big && !cases.iter().any(|c| c.1 == text));
        let Some(want) = assemble(order, &dir, &text) else {
            eprintln!("no llvm-mc: skipped");
            return;
        };
        assert_eq!(code(order, std::slice::from_ref(inst), 0), want, "{inst:?} ({order:?})\n{text}");
    }
    // The cases that differ between the two targets.
    assert_eq!(moved, if big { 12 } else { 0 });
    // The long forms of the jumps between blocks.
    // The address of the block 0, from the instruction after the delay
    // slot of the `bal`.
    let far = |back: i32| format!("bal 1f\nlui $1, 0\n1: daddiu $1, $1, {back}\ndaddu $1, $1, $31\njr $1\nnop");
    let long = [
        (Inst::Jump { target: 0 }, far(-8)),
        (branch(Cond::Eq, a0, a1), format!("bne $4, $5, 2f\nnop\n{}\n2:", far(-16))),
        (branch(Cond::Lt, a0, a1), format!("slt $1, $4, $5\nbeq $1, $zero, 2f\nnop\n{}\n2:", far(-20))),
    ];
    for (inst, text) in &long {
        let want = assemble(order, &dir, text).expect("found above");
        assert_eq!(code(order, std::slice::from_ref(inst), 1), want, "{inst:?} ({order:?})\n{text}");
    }
    // The entry of an executable.
    let want = assemble(
        order,
        &dir,
        "ld $4, 0($29)\ndaddiu $5, $29, 8\ndsrl $29, $29, 4\ndsll $29, $29, 4\nor $30, $zero, $zero\njal main\nnop\nor $4, $2, $zero\ndaddiu $2, $zero, 5205\nsyscall\nbreak",
    );
    assert_eq!(ryvex_mips64::start_in(order, true).code, want.expect("found above"));
}
