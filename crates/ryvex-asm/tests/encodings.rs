//! The bytes of the assembler against those of the assemblers of the system,
//! for thousands of forms made here: every instruction the assembler takes
//! must be one of theirs, with the same bytes. `clang` and `as` are used
//! where they are; without them there is nothing to compare with.

use ryvex_asm::{Machine, assemble, file};
use std::path::PathBuf;
use std::process::Command;

/// The bytes a slot of an instruction of x86 is filled to.
const SLOT: usize = 16;

/// The section `.text` of an ELF object of either size.
fn text_section(elf: &[u8]) -> Vec<u8> {
    let wide = elf[4] == 2;
    let read = |at: usize, n: usize| elf[at..at + n].iter().rev().fold(0usize, |a, &b| a << 8 | b as usize);
    let word = if wide { 8 } else { 4 };
    let (table, size, count, names) = if wide {
        (read(40, 8), read(58, 2), read(60, 2), read(62, 2))
    } else {
        (read(32, 4), read(46, 2), read(48, 2), read(50, 2))
    };
    let section = |i: usize| {
        let at = table + i * size;
        let offset = if wide { 24 } else { 16 };
        (read(at, 4), read(at + offset, word), read(at + offset + word, word))
    };
    let strings = section(names).1;
    for i in 0..count {
        let (name, offset, len) = section(i);
        if elf[strings + name..].starts_with(b".text\0") {
            return elf[offset..offset + len].to_vec();
        }
    }
    panic!("no .text");
}

struct Tool {
    name: &'static str,
    args: &'static [&'static str],
}

/// The bytes a tool gives for a text, or what it says; nothing when it is
/// not there.
fn run(tool: &Tool, name: &str, text: &str) -> Option<Result<Vec<u8>, String>> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let (source, object) = (dir.join(format!("{name}-{}.s", tool.name)), dir.join(format!("{name}-{}.o", tool.name)));
    std::fs::write(&source, text).unwrap();
    let out = Command::new(tool.name).args(tool.args).arg(&source).arg("-o").arg(&object).output().ok()?;
    if !out.status.success() {
        return Some(Err(String::from_utf8_lossy(&out.stderr).into_owned()));
    }
    Some(Ok(text_section(&std::fs::read(&object).unwrap())))
}

/// The bytes a tool gives for each line, nothing for those it refuses.
fn slots(tool: &Tool, name: &str, head: &str, lines: &[&str], x86: bool) -> Option<Vec<Option<Vec<u8>>>> {
    let mut refused = vec![false; lines.len()];
    // One run finds the lines in error, another has the bytes of the rest;
    // some errors show only once the others are gone.
    for _ in 0..8 {
        let mut text = head.to_string();
        for (line, refused) in lines.iter().zip(&refused) {
            // One line for each, whatever is in it.
            text += &if *refused { ".long 0".to_string() } else { line.replace('\n', ";") };
            text += if x86 { "; .balign 16, 0xcc\n" } else { "\n" };
        }
        match run(tool, name, &text)? {
            Ok(bytes) => {
                let slot = if x86 { SLOT } else { 4 };
                assert_eq!(bytes.len(), lines.len() * slot, "{name}: {}", tool.name);
                return Some(bytes.chunks(slot).zip(refused).map(|(b, r)| (!r).then(|| b.to_vec())).collect());
            }
            Err(e) => {
                let first = head.lines().count() + 1;
                let mut found = false;
                for line in e.lines() {
                    let Some((_, rest)) = line.split_once(".s:") else { continue };
                    let n: Option<usize> = rest.split(':').next().and_then(|n| n.parse().ok());
                    if let Some(n) = n.filter(|n| *n >= first && !line.contains("arning")) {
                        found |= !std::mem::replace(&mut refused[n - first], true);
                    }
                }
                assert!(found, "{name}: {}: {e}", tool.name);
            }
        }
    }
    panic!("{name}: {} never ends", tool.name);
}

/// Compares every line the assembler takes. `floor` is how many it must
/// take at least.
fn compare(name: &str, machine: Machine, intel: bool, lines: &[String], tools: &[Tool], floor: usize) {
    let x86 = machine.is_x86();
    let mut head = String::new();
    if intel {
        head += ".intel_syntax noprefix\n";
    }
    if !x86 {
        head += ".arch armv8.6-a+crypto+sha3+crc+lse+rng+fp16+i8mm\n";
    }
    let (mut ours, mut taken, mut refused) = (vec![], vec![], vec![]);
    for line in lines {
        match assemble(machine, intel, line, 0) {
            Ok(mut code) => {
                taken.push(line.as_str());
                if x86 {
                    code.bytes.resize(SLOT, 0xcc);
                }
                ours.push(code.bytes);
            }
            Err(e) => refused.push(format!("{line}: {e}")),
        }
    }
    eprintln!("{name}: {} forms taken, {} refused", taken.len(), refused.len());
    if std::env::var_os("RYVEX_ASM_REFUSED").is_some() {
        // What of it the other assemblers take.
        let lines: Vec<&str> = refused.iter().map(|r| r.split_once(": ").expect("an error").0).collect();
        for tool in tools {
            let Some(theirs) = slots(tool, &format!("{name}-refused"), &head, &lines, x86) else { continue };
            for (r, t) in refused.iter().zip(theirs) {
                if let Some(t) = t {
                    eprintln!("  {} takes {r} {t:02x?}", tool.name);
                }
            }
        }
    }
    // In a file too, whose lines are those the tools have.
    let mut text = String::from(if intel { ".intel_syntax noprefix\n" } else { "" });
    for line in &taken {
        text += &line.replace('\n', ";");
        text += if x86 { "; .balign 16, 0xcc\n" } else { "\n" };
    }
    let object = file::assemble(machine, &text, name, &file::Options::default());
    let object = object.unwrap_or_else(|e| panic!("{name}: {} refused in a file: {}", e.len(), e[0]));
    let slot = if x86 { SLOT } else { 4 };
    let theirs: Vec<&[u8]> = object.sections[0].bytes.chunks(slot).collect();
    assert_eq!(theirs.len(), ours.len(), "{name}: in a file");
    for ((line, ours), theirs) in taken.iter().zip(&ours).zip(theirs) {
        assert_eq!(ours, theirs, "{name}: {line} in a file");
    }
    let mut results = vec![];
    for tool in tools {
        match slots(tool, name, &head, &taken, x86) {
            None => eprintln!("{name}: no {} to compare with", tool.name),
            Some(theirs) => results.push((tool.name, theirs)),
        }
    }
    let mut bad: Vec<String> = vec![];
    for (i, line) in taken.iter().enumerate() {
        // The two assemblers differ in a few forms of one length, and in
        // what they know: one of them is enough.
        if !results.is_empty() && !results.iter().any(|(_, theirs)| theirs[i].as_ref() == Some(&ours[i])) {
            let hex = |b: &[u8]| {
                let end = b.iter().rposition(|x| *x != 0xcc).map_or(0, |n| n + 1);
                b[..end].iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ")
            };
            let mut text = format!("{line}: {}", hex(&ours[i]));
            for (tool, theirs) in &results {
                text += &match &theirs[i] {
                    Some(b) => format!(" | {tool} {}", hex(b)),
                    None => format!(" | {tool} refuses it"),
                };
            }
            bad.push(text);
        }
    }
    assert!(bad.is_empty(), "{name}: {} differ\n{}", bad.len(), bad[..bad.len().min(60)].join("\n"));
    assert!(taken.len() >= floor, "{name}: only {} forms", taken.len());
}

const X64: [Tool; 2] = [
    Tool { name: "clang", args: &["--target=x86_64-linux-gnu", "-c", "-x", "assembler"] },
    Tool { name: "as", args: &["--64"] },
];
const X32: [Tool; 2] = [
    Tool { name: "clang", args: &["--target=i686-linux-gnu", "-c", "-x", "assembler"] },
    Tool { name: "as", args: &["--32"] },
];
const ARM: [Tool; 2] = [
    Tool { name: "clang", args: &["--target=aarch64-linux-gnu", "-c", "-x", "assembler"] },
    Tool { name: "aarch64-linux-gnu-as", args: &[] },
];

/// Every pair of `a` and `b`.
fn pairs<'a>(a: &'a [&'a str], b: &'a [&'a str]) -> impl Iterator<Item = (&'a str, &'a str)> {
    a.iter().flat_map(move |x| b.iter().map(move |y| (*x, *y)))
}

/// The general registers of a size with their suffix, a few of each kind.
fn sizes(long: bool) -> Vec<(&'static str, Vec<&'static str>)> {
    if long {
        vec![
            ("b", vec!["%al", "%cl", "%sil", "%r8b", "%r13b", "%ah", "%bh"]),
            ("w", vec!["%ax", "%cx", "%bp", "%r9w", "%r12w"]),
            ("l", vec!["%eax", "%ecx", "%edi", "%r8d", "%r15d"]),
            ("q", vec!["%rax", "%rbx", "%rsp", "%r11", "%r13"]),
        ]
    } else {
        vec![
            ("b", vec!["%al", "%cl", "%dl", "%ah", "%bh"]),
            ("w", vec!["%ax", "%cx", "%bp"]),
            ("l", vec!["%eax", "%ecx", "%esp", "%edi"]),
        ]
    }
}

fn memory(long: bool) -> Vec<&'static str> {
    if long {
        vec![
            "(%rax)",
            "(%rsp)",
            "(%rbp)",
            "(%r12)",
            "(%r13)",
            "8(%rbx)",
            "-129(%r9)",
            "0x1000(%rsp)",
            "(%rax,%rcx)",
            "4(%r8,%r9,4)",
            "(%rbp,%r13,8)",
            "0x40(,%rdx,2)",
            "%fs:0x28",
            "%gs:8(%rax)",
            "(%eax)",
            "128(%rsp,%rbp,1)",
            "0x1234",
            "16(%rip)",
        ]
    } else {
        vec![
            "(%eax)",
            "(%esp)",
            "(%ebp)",
            "8(%ebx)",
            "-129(%esi)",
            "(%eax,%ecx)",
            "4(%edi,%ebx,4)",
            "0x40(,%edx,2)",
            "%gs:0x14",
            "%fs:8(%eax)",
            "0x1234",
            "0x80001234",
        ]
    }
}

/// The instructions of general registers, in the syntax of AT&T.
fn general(long: bool) -> Vec<String> {
    let mut out = vec![];
    let mem = memory(long);
    let sizes = sizes(long);
    let ccs = [
        "o", "no", "b", "c", "nae", "ae", "nb", "nc", "e", "z", "ne", "nz", "be", "na", "a", "nbe", "s", "ns", "p",
        "np", "l", "nge", "ge", "nl", "le", "ng", "g", "nle",
    ];
    for (s, regs) in &sizes {
        let imms: &[&str] = match *s {
            "b" => &["$0", "$1", "$-1", "$127", "$0x80", "$255"],
            "w" => &["$1", "$-1", "$127", "$128", "$0xffff", "$-32768"],
            "l" => &["$1", "$-1", "$127", "$128", "$0x12345678", "$0xffffffff", "$-129"],
            _ => &["$1", "$-1", "$127", "$128", "$0x12345678", "$-2147483648"],
        };
        for op in ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp", "mov", "test", "xchg", "xadd", "cmpxchg"] {
            for (a, b) in pairs(regs, regs) {
                out.push(format!("{op}{s} {a}, {b}"));
                out.push(format!("{op} {a}, {b}"));
            }
            for (r, m) in pairs(regs, &mem) {
                out.push(format!("{op}{s} {r}, {m}"));
                out.push(format!("{op}{s} {m}, {r}"));
            }
            if ["xchg", "xadd", "cmpxchg"].contains(&op) {
                out.extend(regs.iter().map(|r| format!("lock; {op}{s} {r}, (%{}cx)", if long { "r" } else { "e" })));
                continue;
            }
            for i in imms {
                out.extend(regs.iter().chain(&mem).map(|r| format!("{op}{s} {i}, {r}")));
            }
        }
        for op in ["not", "neg", "mul", "div", "idiv", "imul", "inc", "dec"] {
            out.extend(regs.iter().chain(&mem).map(|r| format!("{op}{s} {r}")));
            out.extend(
                mem.iter().filter(|_| ["not", "neg", "inc", "dec"].contains(&op)).map(|m| format!("lock {op}{s} {m}")),
            );
        }
        for op in ["add", "or", "adc", "sbb", "and", "sub", "xor"] {
            out.extend(regs.iter().map(|r| format!("lock {op}{s} {r}, 4(%{}dx)", if long { "r" } else { "e" })));
        }
        for op in ["shl", "shr", "sar", "sal", "rol", "ror", "rcl", "rcr"] {
            for r in regs.iter().chain(&mem) {
                out.extend(["$1, ", "$5, ", "%cl, ", ""].iter().map(|by| format!("{op}{s} {by}{r}")));
            }
        }
        if *s == "b" {
            continue;
        }
        for op in ["imul", "bsf", "bsr", "tzcnt", "lzcnt", "popcnt", "adcx", "adox"] {
            for (a, r) in pairs(&[&regs[..], &mem[..]].concat(), regs) {
                out.push(format!("{op}{s} {a}, {r}"));
            }
        }
        for cc in ccs {
            out.push(format!("cmov{cc} {}, {}", regs[0], regs[1]));
            out.push(format!("cmov{cc}{s} {}, {}", mem[3], regs[2]));
        }
        for i in imms {
            out.push(format!("imul{s} {i}, {}, {}", regs[1], regs[2]));
            out.push(format!("imul{s} {i}, {}, {}", mem[5], regs[0]));
            out.push(format!("imul{s} {i}, {}", regs[2]));
        }
        for op in ["shld", "shrd"] {
            for (a, b) in pairs(regs, &[&regs[..], &mem[..]].concat()) {
                out.push(format!("{op}{s} $3, {a}, {b}"));
                out.push(format!("{op}{s} %cl, {a}, {b}"));
            }
        }
        for op in ["bt", "bts", "btr", "btc"] {
            for r in regs.iter().chain(&mem) {
                out.push(format!("{op}{s} {}, {r}", regs[1]));
                out.push(format!("{op}{s} $9, {r}"));
                out.push(format!("lock {op}{s} $9, {}", mem[0]));
            }
        }
        for m in &mem {
            out.push(format!("lea{s} {m}, {}", regs[2]));
            out.push(format!("movbe{s} {m}, {}", regs[1]));
            out.push(format!("movbe{s} {}, {m}", regs[1]));
            out.push(format!("movnti {}, {m}", regs[1]));
            out.push(format!("nop{s} {m}"));
            out.push(format!("push{s} {m}"));
            out.push(format!("pop{s} {m}"));
        }
        for r in regs {
            out.push(format!("bswap {r}"));
            out.push(format!("push {r}"));
            out.push(format!("pop{s} {r}"));
            out.push(format!("rdrand {r}"));
            out.push(format!("rdseed {r}"));
            for sr in ["%ds", "%es", "%ss", "%fs", "%gs", "%cs"] {
                out.push(format!("mov {sr}, {r}"));
                out.push(format!("mov {r}, {sr}"));
            }
            for x in ["%xmm0", "%xmm7", "%xmm9"] {
                for op in ["movd", "movq", "movmskps", "movmskpd", "pmovmskb", "cvttss2si", "cvtsd2si", "cvttsd2si"] {
                    out.push(format!("{op} {x}, {r}"));
                    out.push(format!("v{op} {x}, {r}"));
                }
                for op in ["movd", "movq", "cvtsi2sd", "cvtsi2ss"] {
                    out.push(format!("{op} {r}, {x}"));
                }
                out.push(format!("cvtsi2sd{s} {r}, {x}"));
                out.push(format!("vcvtsi2sd{s} {r}, %xmm2, {x}"));
            }
        }
        if ["l", "q"].contains(s) {
            for op in ["andn", "bextr", "bzhi", "shlx", "sarx", "shrx", "pdep", "pext", "mulx"] {
                for (a, b) in pairs(regs, regs) {
                    out.push(format!("{op} {a}, {b}, {}", regs[1]));
                    out.push(format!("{op}{s} {a}, {}, {b}", mem[8]));
                    out.push(format!("{op}{s} {}, {a}, {b}", mem[3]));
                }
            }
            for op in ["blsr", "blsi", "blsmsk"] {
                out.extend(pairs(regs, regs).map(|(a, b)| format!("{op} {a}, {b}")));
                out.push(format!("{op}{s} {}, {}", mem[1], regs[3]));
            }
            out.push(format!("rorx $5, {}, {}", regs[1], regs[3]));
        }
    }
    // Extensions, between every two sizes.
    for (from, regs) in &sizes {
        for (to, dst) in &sizes {
            for op in ["movz", "movs"] {
                for r in dst {
                    for a in regs.iter().chain(&mem) {
                        out.push(format!("{op}{from}{to} {a}, {r}"));
                    }
                }
                out.push(format!("{op}{from} {}, {}", regs[1], dst[1]));
                out.push(format!("{op}x {}, {}", regs[0], dst[1]));
            }
            out.push(format!("crc32{from} {}, {}", regs[1], dst[1]));
            out.push(format!("crc32{from} {}, {}", mem[3], dst[1]));
        }
    }
    for cc in ccs {
        for r in sizes[0].1.iter().chain(&mem) {
            out.push(format!("set{cc} {r}"));
        }
    }
    let plain = "nop pause hlt cld std cli sti clc stc cmc lahf sahf cpuid rdtsc rdtscp rdpmc rdmsr wrmsr syscall sysenter \
        ud2 int3 lfence mfence sfence cltd cwtl cbtw cwtd cltq cqto leave xgetbv xsetbv xend xtest clac stac monitor mwait \
        clts invd wbinvd emms endbr64 endbr32 vzeroupper vzeroall fninit fnclex fwait fnop fchs fabs ftst fxam fld1 fldl2t \
        fldl2e fldpi fldlg2 fldln2 fldz f2xm1 fyl2x fptan fpatan fprem1 fprem fsqrt fsincos frndint fscale fsin fcos ret \
        retq pushf popf pushfq popfq pushfl popfl swapgs iretq sysretq rdpkru wrpkru finit fclex wait fxch faddp fmulp \
        movsb movsw movsl movsq stosb stosw stosl stosq lodsb lodsw lodsl lodsq scasb scasw scasl scasq cmpsb cmpsw cmpsl \
        cmpsq insb insw insl outsb outsw outsl";
    for p in plain.split_whitespace() {
        out.push(p.into());
        if ["movs", "stos", "lods", "scas", "cmps"].iter().any(|s| p.starts_with(s) && p.len() == 5) {
            out.extend(["rep", "repe", "repne", "repz;", "repnz;", "rep\n"].iter().map(|r| format!("{r} {p}")));
        }
    }
    let of_memory = "prefetchnta prefetcht0 prefetcht1 prefetcht2 prefetchw clflush clflushopt clwb ldmxcsr stmxcsr fxsave \
        fxrstor fxsave64 fxrstor64 xsave xrstor xsaveopt xsavec xsave64 xrstor64 xsaveopt64 xsavec64 cmpxchg8b cmpxchg16b \
        invlpg sgdt sidt lgdt lidt fldcw fnstcw fldenv fnstenv fnsave frstor flds fldl fldt fsts fstl fstps fstpl fstpt \
        filds fildl fildll fists fistl fistps fistpl fistpll fadds faddl fnstsw fstsw fstcw fstenv fsave";
    for (op, m) in pairs(&of_memory.split_whitespace().collect::<Vec<_>>(), &mem) {
        out.push(format!("{op} {m}"));
    }
    // The arithmetic of the x87.
    for op in ["add", "mul", "sub", "subr", "div", "divr", "com", "comp"] {
        for (p, s) in pairs(&["f", "fi"], &["s", "l"]) {
            out.extend(mem.iter().map(|m| format!("{p}{op}{s} {m}")));
        }
        for s in ["", "p"] {
            out.push(format!("f{op}{s}"));
            for r in ["%st(1)", "%st(2), %st", "%st, %st(3)", "%st(5), %st(0)", "%st(0), %st(7)", "%st, %st"] {
                out.push(format!("f{op}{s} {r}"));
            }
        }
    }
    for cc in ["b", "e", "be", "u", "nb", "ne", "nbe", "nu"] {
        out.push(format!("fcmov{cc} %st(3), %st"));
    }
    out.extend("fcompp fucompp fxtract fdecstp fincstp fyl2xp1 fnstsw fstsw".split(' ').map(String::from));
    out.push("ffreep %st(2)".into());
    for m in &mem {
        out.extend(["fisttps", "fisttpl", "fisttpll", "fbld", "fbstp"].iter().map(|op| format!("{op} {m}")));
    }
    let (from, to) = if long { ("(%rsi)", "(%rdi)") } else { ("(%esi)", "(%edi)") };
    for (s, a) in [("b", "%al"), ("w", "%ax"), ("l", "%eax"), ("q", "%rax")] {
        out.push(format!("movs{s} {from}, %es:{to}"));
        out.push(format!("rep movs{s} {from}, {to}"));
        out.push(format!("cmps{s} %es:{to}, {from}"));
        out.push(format!("rep stos{s} {a}, %es:{to}"));
        out.push(format!("lods{s} {from}, {a}"));
        out.push(format!("repne scas{s} %es:{to}, {a}"));
    }
    let more = "jmp *%rax|jmp *%r11|jmp *8(%rax)|call *%rbx|call *(%r12)|jmp *%eax|call *4(%ecx)|push $1|push $-129|pushq $300|\
        pushl $300|push %fs|pop %gs|push %ds|pop %es|int $0x80|int $3|in %dx, %al|in %dx, %eax|outb %al, $0x80|outb %al, %dx|\
        inb %dx, %al|outl %eax, %dx|inw %dx, %ax|movabs $0x123456789abcdef0, %rax|movabsq $-1, %r9|movq $0x123456789abc, %rdx|\
        mov $0xffffffff, %rax|mov %cr0, %rax|mov %rax, %cr3|mov %cr4, %r9|mov %cr2, %eax|mov %ecx, %cr0|mov %db7, %rax|\
        fnstsw %ax|fstsw %ax|fxch %st(1)|fld %st(3)|fstp %st(0)|fstp %st(1)|fst %st(2)|ffree %st(1)|fucomi %st(1), %st|\
        fucomip %st(1), %st|fucompi %st(2), %st|fcompi %st(3), %st|fcomi %st(2), %st|fcomip %st(1), %st|rdfsbase %rax|wrgsbase %r9|rdgsbase %ecx|xabort $1|ret $8|\
        data16 nop|rep; nop|rep ret|cs nop|lock; addl $0, 0(%rsp)|lock; addl $0,0(%esp)|movq %xmm1, (%rax)|movq (%rax), %xmm3|\
        movq %mm0, %mm3|movq %mm1, (%rcx)|movd %eax, %mm1|movd %mm2, %ecx|movq %rax, %mm2|movslq %ecx, %rax|movslq (%rax), %r8|\
        xchg %eax, %eax|xchg %ax, %ax|xchg %rax, %rax|xchg %r8, %rax|xchg %r8d, %eax|testb $1, %ah|push %rsp|pushw %ax|popw %cx";
    out.extend(more.split('|').map(|s| s.trim().to_string()));
    out
}

/// The instructions of vectors: every name with the operands of each kind;
/// those the assembler does not take it says.
fn vectors(long: bool) -> Vec<String> {
    let mut out = vec![];
    let xmm: &[&str] =
        if long { &["%xmm0", "%xmm1", "%xmm7", "%xmm8", "%xmm15"] } else { &["%xmm0", "%xmm1", "%xmm7"] };
    let ymm: &[&str] = if long { &["%ymm0", "%ymm3", "%ymm9"] } else { &["%ymm0", "%ymm3"] };
    let mem = memory(long);
    let two = "sqrtps sqrtpd sqrtss sqrtsd rsqrtps rsqrtss rcpps rcpss andps andpd andnps andnpd orps orpd xorps xorpd addps \
        addpd addss addsd mulps mulpd mulss mulsd subps subpd subss subsd minps minpd minss minsd divps divpd divss divsd maxps \
        maxpd maxss maxsd unpcklps unpcklpd unpckhps unpckhpd addsubps addsubpd haddps haddpd hsubps hsubpd ucomiss ucomisd \
        comiss comisd cvtps2pd cvtpd2ps cvtss2sd cvtsd2ss cvtdq2ps cvtps2dq cvttps2dq cvtdq2pd cvttpd2dq cvtpd2dq punpcklbw \
        punpcklwd punpckldq packsswb pcmpgtb pcmpgtw pcmpgtd packuswb punpckhbw punpckhwd punpckhdq packssdw punpcklqdq \
        punpckhqdq pcmpeqb pcmpeqw pcmpeqd paddq pmullw psubusb psubusw pminub pand paddusb paddusw pmaxub pandn pavgb pavgw \
        pmulhuw pmulhw psubsb psubsw pminsw por paddsb paddsw pmaxsw pxor pmuludq pmaddwd psadbw psubb psubw psubd psubq paddb \
        paddw paddd pshufb phaddw phaddd phaddsw pmaddubsw phsubw phsubd phsubsw psignb psignw psignd pmulhrsw pabsb pabsw \
        pabsd pblendvb blendvps blendvpd ptest pmovsxbw pmovsxbd pmovsxbq pmovsxwd pmovsxwq pmovsxdq pmuldq pcmpeqq movntdqa \
        packusdw pmovzxbw pmovzxbd pmovzxbq pmovzxwd pmovzxwq pmovzxdq pcmpgtq pminsb pminsd pminuw pminud pmaxsb pmaxsd \
        pmaxuw pmaxud pmulld phminposuw aesimc aesenc aesenclast aesdec aesdeclast sha1nexte sha1msg1 sha1msg2 sha256rnds2 \
        sha256msg1 sha256msg2 movaps movapd movups movupd movdqa movdqu movlps movlpd movhps movhpd movntps movntpd movntdq \
        lddqu movddup movsldup movshdup psrlw psrld psrlq psraw psrad psllw pslld psllq movss movsd movhlps movlhps movd movq \
        maskmovdqu cmpltps cmpeqpd cmpneqsd cmpunordss cmpnlepd cmpordps";
    let imm = "sha1rnds4 pshufd pshufhw pshuflw shufps shufpd cmpps cmppd cmpss cmpsd palignr pclmulqdq roundps roundpd roundss \
        roundsd blendps blendpd pblendw insertps dpps dppd mpsadbw aeskeygenassist pcmpestrm pcmpestri pcmpistrm pcmpistri \
        pinsrb pinsrw pinsrd pinsrq pextrb pextrw pextrd pextrq extractps";
    let mm = ["%mm0", "%mm5"];
    for op in two.split_whitespace() {
        out.extend(
            pairs(xmm, xmm).chain(pairs(&mem, &xmm[1..4.min(xmm.len())])).map(|(a, b)| format!("{op} {a}, {b}")),
        );
        out.extend(pairs(&xmm[1..3], &mem).map(|(a, b)| format!("{op} {a}, {b}")));
        out.extend(pairs(&mm, &mm).chain(pairs(&mem[..3], &mm)).map(|(a, b)| format!("{op} {a}, {b}")));
        for regs in [xmm, ymm] {
            for (a, b) in pairs(regs, regs) {
                out.push(format!("v{op} {a}, {b}"));
                out.extend(regs.iter().map(|c| format!("v{op} {a}, {b}, {c}")));
            }
            for m in &mem {
                out.push(format!("v{op} {m}, {}", regs[1]));
                out.push(format!("v{op} {}, {m}", regs[1]));
                out.push(format!("v{op} {m}, {}, {}", regs[1], regs[regs.len() - 1]));
            }
        }
        out.push(format!("v{op} %xmm3, %ymm1, %ymm2"));
    }
    for op in imm.split_whitespace() {
        for (a, b) in pairs(xmm, xmm).chain(pairs(&mem, &xmm[..3])).chain(pairs(&xmm[..3], &mem)) {
            out.push(format!("{op} $3, {a}, {b}"));
            out.push(format!("v{op} $1, {a}, {b}"));
            out.push(format!("v{op} $1, {a}, {}, {b}", xmm[1]));
        }
        out.push(format!("{op} $2, %mm1, %mm2"));
        out.push(format!("{op} $2, %ecx, %mm2"));
        out.push(format!("{op} $2, {}, %mm2", mem[1]));
        out.push(format!("{op} $2, %mm3, %edx"));
        out.push(format!("v{op} $2, %ymm1, %ymm2"));
        out.push(format!("v{op} $2, %ymm1, %ymm2, %ymm3"));
        for r in ["%eax", "%edi", "%r9d", "%rcx", "%r10"] {
            out.push(format!("{op} $1, {r}, {}", xmm[2]));
            out.push(format!("{op} $1, {}, {r}", xmm[2]));
            out.push(format!("v{op} $1, {r}, %xmm3, {}", xmm[2]));
            out.push(format!("v{op} $1, {}, {r}", xmm[2]));
        }
    }
    for op in ["psrlw", "psrld", "psrlq", "psraw", "psrad", "psllw", "pslld", "psllq", "psrldq", "pslldq"] {
        for x in xmm {
            out.push(format!("{op} $4, {x}"));
            out.push(format!("v{op} $4, {x}, %xmm2"));
        }
        out.push(format!("{op} $4, %mm3"));
        out.extend(ymm.iter().map(|y| format!("v{op} $4, %ymm1, {y}")));
    }
    let avx = "vpsrlvd vpsrlvq vpsravd vpsllvd vpsllvq vpermd vpermps vpermilps vpermilpd";
    let fused = ["madd", "msub", "nmadd", "nmsub", "maddsub", "msubadd"].iter().flat_map(|k| {
        ["132", "213", "231"]
            .iter()
            .flat_map(move |o| ["ps", "pd", "ss", "sd"].iter().map(move |t| format!("vf{k}{o}{t}")))
    });
    for op in avx.split_whitespace().map(String::from).chain(fused) {
        for regs in [xmm, ymm] {
            out.extend(pairs(regs, regs).map(|(a, b)| format!("{op} {a}, {}, {b}", regs[1])));
            out.push(format!("{op} {}, {}, {}", mem[9], regs[0], regs[1]));
        }
    }
    // The masks, the choices, the gathers and the conversions of AVX.
    for op in ["vmaskmovps", "vmaskmovpd", "vpmaskmovd", "vpmaskmovq"] {
        for regs in [xmm, ymm] {
            for m in &mem {
                out.push(format!("{op} {m}, {}, {}", regs[1], regs[regs.len() - 1]));
                out.push(format!("{op} {}, {}, {m}", regs[regs.len() - 1], regs[0]));
            }
            out.push(format!("{op} {0}, {0}, {0}", regs[0]));
        }
    }
    for op in ["vpblendvb", "vblendvps", "vblendvpd"] {
        for regs in [xmm, ymm] {
            out.extend(pairs(regs, regs).map(|(a, b)| format!("{op} {a}, {b}, {}, {a}", regs[1])));
            out.extend(mem.iter().map(|m| format!("{op} {}, {m}, {}, {}", regs[1], regs[0], regs[1])));
        }
        out.push(format!("{op} %ymm1, %xmm1, %xmm2, %xmm3"));
    }
    for op in ["vfmaddss", "vfmaddsd"] {
        out.extend(pairs(xmm, xmm).map(|(a, b)| format!("{op} {a}, {b}, {}, {a}", xmm[1])));
        out.extend(mem.iter().map(|m| format!("{op} {}, {m}, {}, {}", xmm[1], xmm[0], xmm[1])));
        out.extend(mem.iter().map(|m| format!("{op} {m}, {}, {}, {}", xmm[1], xmm[0], xmm[1])));
        out.push(format!("{op} %xmm1, %ymm1, %xmm2, %xmm3"));
    }
    let bases = if long { ["(%rax,", "8(%r9,", "(%rbp,", "(,"] } else { ["(%eax,", "8(%ecx,", "(%ebp,", "(,"] };
    for op in ["dd", "dq", "qd", "qq"]
        .map(|x| format!("vpgather{x}"))
        .iter()
        .chain(&["dps", "dpd", "qps", "qpd"].map(|x| format!("vgather{x}")))
    {
        for (b, scale) in bases.iter().zip([1, 2, 4, 8]) {
            for i in ["%xmm4", "%ymm4", if long { "%xmm12" } else { "%xmm5" }, "%eax"] {
                for (m, d) in [("%xmm1", "%xmm2"), ("%ymm1", "%ymm3"), ("%ymm1", "%xmm3")] {
                    out.push(format!("{op} {m}, {b}{i},{scale}), {d}"));
                }
            }
        }
    }
    out.push("paddb (%rax,%xmm1,2), %xmm3".into());
    out.push("vpaddb (%rax,%xmm1,2), %xmm3, %xmm4".into());
    for (a, b) in pairs(&["%xmm1", "%ymm2", "8(%rax)", "16(%ecx)"], &["%xmm3", "%ymm7", "(%rdx)", "(%ebx)"]) {
        for op in ["vtestps", "vtestpd", "vcvtph2ps", "vcvtpd2psx", "vcvtpd2psy", "vcvtpd2dqx", "vcvtpd2dqy"] {
            out.push(format!("{op} {a}, {b}"));
        }
        out.push(format!("vcvttpd2dqy {a}, {b}"));
        out.push(format!("vcvtps2ph $4, {a}, {b}"));
        out.push(format!("vpermilps $0x1b, {a}, {b}"));
        out.push(format!("vpermilpd $5, {a}, {b}"));
    }
    for op in [
        "vbroadcastss",
        "vbroadcastsd",
        "vpbroadcastb",
        "vpbroadcastw",
        "vpbroadcastd",
        "vpbroadcastq",
        "vbroadcasti128",
    ] {
        for d in ["%xmm2", "%ymm2"] {
            out.push(format!("{op} {}, {d}", mem[4]));
            out.push(format!("{op} %xmm1, {d}"));
        }
    }
    let more = "vpermq $0x4e, %ymm1, %ymm2|vpermq $1, (%rax), %ymm9|vpblendd $3, %xmm1, %xmm2, %xmm3|vpblendd $3, %ymm1, %ymm2, %ymm3|\
        vinserti128 $1, %xmm1, %ymm2, %ymm3|vinserti128 $1, 16(%rax), %ymm2, %ymm3|vextracti128 $1, %ymm1, %xmm2|\
        vextracti128 $1, %ymm9, (%rcx)|vinsertf128 $1, %xmm1, %ymm2, %ymm3|vextractf128 $1, %ymm1, %xmm2|\
        vperm2i128 $0x20, %ymm1, %ymm2, %ymm3|vperm2f128 $0x31, (%rax), %ymm2, %ymm3|vpermpd $3, %ymm1, %ymm2|\
        pblendvb %xmm0, %xmm1, %xmm2|sha256rnds2 %xmm0, %xmm3, %xmm4|movntq %mm1, (%rax)|pshufw $3, %mm1, %mm2|\
        pmovmskb %mm1, %eax|cvtsi2sdl (%rax), %xmm1|cvtsi2sdq (%rax), %xmm1|cvtsi2ssl 4(%esp), %xmm1|cvttsd2siq %xmm1, %rax|\
        cvttss2sil %xmm1, %eax|vpmovmskb %ymm1, %eax|vmovmskps %ymm8, %eax|vpsllw %xmm1, %ymm2, %ymm3|vcvttss2si %xmm1, %rax";
    out.extend(more.split('|').map(|s| s.trim().to_string()));
    out
}

/// The syntax of Intel, as Rust has it.
fn intel() -> Vec<String> {
    let list = "mov rax, rbx|mov eax, 5|mov qword ptr [rax], rbx|mov dword ptr [rax + 4], 7|mov al, byte ptr [rcx + rdx*4 - 8]|\
        mov rax, [rsp]|mov rax, qword ptr fs:[0]|mov rax, qword ptr gs:[0x60]|mov rcx, qword ptr [rax + r8*8]|\
        movzx eax, byte ptr [rdi]|movzx eax, bl|movsx rax, cx|movsxd rax, ecx|movsxd rax, dword ptr [rbx]|lea rax, [rbx + rcx*2 + 3]|\
        lea rsi, [rip + 16]|add rax, 1|sub rsp, 0x100|and rsp, -16|xor eax, eax|cmp byte ptr [rax], 0|test al, al|imul rax, rbx, 10|\
        imul rax, rbx|imul rcx|mul rdx|div r8|shl rax, 3|shr eax, cl|sar r9d, 1|rol eax, 7|bswap rax|xchg rax, rbx|\
        lock xadd dword ptr [rdi], eax|lock cmpxchg qword ptr [rdi], rsi|lock cmpxchg16b xmmword ptr [rdi]|cmpxchg16b [rsi]|\
        setne al|sete byte ptr [rax]|cmove rax, rbx|push rbx|pop rbx|push 5|syscall|cpuid|rdtsc|rep movsb|rep stosb|rep stosq|\
        call rax|call qword ptr [rax]|jmp rcx|jmp qword ptr [rax + 8]|ret|int 0x80|int3|ud2|nop|pause|mfence|adc rax, rbx|sbb rdx, 0|\
        bsf rax, rcx|bsr ecx, edx|popcnt rax, rbx|tzcnt eax, ecx|movd xmm0, eax|movq xmm0, rax|movq rax, xmm3|\
        movaps xmm0, xmm1|movups xmm0, xmmword ptr [rax]|movdqa [rax], xmm3|movdqu xmmword ptr [rax + 16], xmm9|\
        addps xmm0, xmm1|mulsd xmm1, qword ptr [rax]|cvtsi2sd xmm0, rax|cvtsi2sd xmm0, dword ptr [rax]|cvttsd2si rax, xmm1|\
        pshufd xmm0, xmm1, 0x1b|pxor xmm2, xmm2|vpaddd ymm0, ymm1, ymm2|vaddps ymm0, ymm1, ymmword ptr [rax]|vzeroupper|\
        shld rax, rbx, 3|bt eax, 5|bts qword ptr [rax], 7|mulx rax, rbx, rcx|andn eax, ebx, ecx|rorx eax, ebx, 5|\
        stmxcsr dword ptr [rsp]|ldmxcsr [rsp + 4]|fxsave64 [rdi]|in al, dx|out dx, al|out dx, eax|in eax, dx|mov cr3, rax|mov rax, cr0|\
        mov ds, ax|mov ax, ds|prefetcht0 [rax]|clflush [rax]|rdrand rax|xgetbv|inc dword ptr [rax]|dec rcx|neg rax|not byte ptr [rcx]|\
        movabs rax, 0x123456789abcdef0|mov rax, 0x123456789abcdef0|mov r8, -1|or byte ptr [rip + 5], 1|xchg byte ptr [rax], cl|\
        vpmovsxbw ymm1, xmmword ptr [rax]|vpmovzxbq xmm1, word ptr [rax]|vcvtdq2pd ymm1, xmmword ptr [rax]|\
        vcvtpd2ps xmm1, ymmword ptr [rax]|vcvtpd2ps xmm1, xmmword ptr [rax]|vgatherdps ymm1, dword ptr [rax + ymm2*4], ymm3|\
        vmaskmovps ymm1, ymm2, ymmword ptr [rax]|vpblendvb xmm1, xmm2, xmm3, xmm4|vcvtps2ph qword ptr [rax], xmm3, 0|\
        mov qword ptr [rax + rsp], rcx|mov [rbp + rax], ecx|pop qword ptr [rax]|push qword ptr [rbx]";
    let mut out: Vec<String> = list.split('|').map(|s| s.trim().to_string()).collect();
    let regs = ["rax", "ecx", "dx", "r8b", "r12", "xmm1", "ymm2", "5"];
    let mem = ["byte ptr [rax]", "word ptr [r12 + 8]", "dword ptr [rbp]", "qword ptr [r13 + rcx*4]", "[rsp + 0x80]"];
    let ops =
        "add sub and or xor cmp mov test lea movzx movsx xchg shl imul paddd movaps movd movq cvtsi2ss cvtss2si pinsrd";
    for op in ops.split_whitespace() {
        out.extend(
            pairs(&regs, &regs)
                .chain(pairs(&regs, &mem))
                .chain(pairs(&mem, &regs))
                .map(|(a, b)| format!("{op} {a}, {b}")),
        );
    }
    out
}

#[test]
fn x86_64_general() {
    compare("x64-general", Machine::X86_64, false, &general(true), &X64, 11000);
}

#[test]
fn x86_64_vectors() {
    compare("x64-vectors", Machine::X86_64, false, &vectors(true), &X64, 10000);
}

#[test]
fn x86_64_intel() {
    compare("x64-intel", Machine::X86_64, true, &intel(), &X64, 300);
}

#[test]
fn i686() {
    compare("x86-general", Machine::I686, false, &general(false), &X32, 5000);
    compare("x86-vectors", Machine::I686, false, &vectors(false), &X32, 5000);
}

/// The same comparison for the lines of a file in another mode, that a
/// directive gives.
fn compare_mode(name: &str, machine: Machine, mode: &str, lines: &[String], tools: &[Tool], floor: usize) {
    // Each alone first: a file with many mistakes says only the first ones.
    let options = file::Options::default();
    let alone = |line: &String| file::assemble(machine, &format!("{mode}\n{line}\n"), name, &options).is_err();
    let mut refused: Vec<bool> = lines.iter().map(alone).collect();
    let object = loop {
        let mut text = format!("{mode}\n");
        for (line, refused) in lines.iter().zip(&refused) {
            text += if *refused { ".long 0" } else { line };
            text += "; .balign 16, 0xcc\n";
        }
        match file::assemble(machine, &text, name, &options) {
            Ok(object) => break object,
            Err(faults) => faults.iter().for_each(|f| refused[f.line as usize - 2] = true),
        }
    };
    let ours: Vec<&[u8]> = object.sections[0].bytes.chunks(SLOT).collect();
    let taken: Vec<usize> = (0..lines.len()).filter(|&i| !refused[i]).collect();
    eprintln!("{name}: {} forms taken, {} refused", taken.len(), lines.len() - taken.len());
    let texts: Vec<&str> = taken.iter().map(|&i| lines[i].as_str()).collect();
    let head = format!("{mode}\n");
    let theirs: Vec<_> = tools.iter().filter_map(|t| slots(t, name, &head, &texts, true)).collect();
    let mut bad = vec![];
    for (n, &i) in taken.iter().enumerate() {
        if !theirs.is_empty() && !theirs.iter().any(|t| t[n].as_deref() == Some(ours[i])) {
            bad.push(format!(
                "{}: {:02x?}, not {:02x?}",
                lines[i],
                ours[i],
                theirs.iter().map(|t| &t[n]).collect::<Vec<_>>()
            ));
        }
    }
    assert!(bad.is_empty(), "{name}: {} differ\n{}", bad.len(), bad[..bad.len().min(60)].join("\n"));
    assert!(taken.len() >= floor, "{name}: only {} forms", taken.len());
}

/// The modes of 16 bits, where the prefixes of sizes say 32, and that of 32
/// in a file of 64.
#[test]
fn other_modes() {
    let mut lines = general(false);
    for m in ["(%bx)", "(%bx,%si)", "(%bp,%di)", "(%bp)", "4(%si)", "300(%bp,%si)", "%fs:(%di)"] {
        for (s, r) in [("b", "%cl"), ("w", "%cx"), ("l", "%ecx")] {
            lines.extend([format!("mov{s} {m}, {r}"), format!("add{s} {r}, {m}"), format!("cmp{s} $5, {m}")]);
        }
        lines.push(format!("lea {m}, %ax").replace("%fs:", ""));
    }
    let returns = ["ret", "retw", "retl", "lret", "lretw", "lretl"];
    lines.extend(returns.iter().flat_map(|r| [r.to_string(), format!("{r} $8"), format!("{r} $0x1234")]));
    lines
        .extend(["crc32b %cl, %edx", "crc32w %cx, %edx", "crc32l %ecx, %edx", "crc32b (%eax), %edx"].map(String::from));
    lines.extend(["rdpid %ecx", "nop", "pause", "xchg %eax, %ecx", "xchg %ax, %cx"].map(String::from));
    compare_mode("x86-code16", Machine::I686, ".code16", &lines, &X32, 5000);
    compare_mode("x86-code16gcc", Machine::I686, ".code16gcc", &lines, &X32, 5000);
    compare_mode("x64-code16", Machine::X86_64, ".code16", &lines, &X64, 5000);
    compare_mode("x64-code32", Machine::X86_64, ".code32", &lines, &X64, 5000);
}

/// The instructions of a system: descriptors, segments, virtual machines,
/// states of the processor, stacks of return addresses.
#[test]
fn x86_64_system() {
    let mut lines: Vec<String> = vec![];
    let alone = "vmlaunch vmresume vmxoff vmcall vmmcall serialize wbnoinvd clzero saveprevssp setssbsy encls enclu \
                 pconfig monitorx mwaitx lretq lret iret iretl iretq swapgs hlt cli sti clts rdmsr wrmsr rdtscp clac \
                 stac invd wbinvd sysretq sysexitq xgetbv xsetbv rdpmc";
    lines.extend(alone.split_whitespace().map(String::from));
    for m in ["(%rax)", "4096(%rsp)", "8(%r9,%rcx,4)", "foo(%rip)"] {
        let of_memory = "lgdt lidt sgdt sidt lgdtq sidtq verr verw sldt str smsw lmsw ltr lldt invlpg vmptrld vmclear \
                         vmxon vmptrst rstorssp clrssbsy cldemote xsaves64 xrstors64 xsave64 xrstor xsaveopt \
                         xsavec64 fxsave64 fxrstor64 ldmxcsr clwb clflushopt";
        lines.extend(of_memory.split_whitespace().map(|i| format!("{i} {m}")));
        for i in ["invpcid", "invept", "invvpid", "movdir64b", "enqcmd", "enqcmds", "lar", "lsl", "vmwrite"] {
            lines.extend(["%rax", "%r9"].map(|r| format!("{i} {m}, {r}")));
        }
        for i in ["vmread", "wrssq", "wrussq", "movdiri"] {
            lines.extend(["%rax", "%r9"].map(|r| format!("{i} {r}, {m}")));
        }
        lines.extend(["ljmpq", "ljmpl", "ljmpw", "lcallq", "lcalll", "lcallw"].map(|i| format!("{i} *{m}")));
        lines.push(format!("ud1 {m}, %rdi"));
    }
    for r in ["%ax", "%r9w", "%eax", "%r9d", "%rax", "%r9"] {
        lines.extend(["verr", "verw", "sldt", "str", "smsw", "lmsw", "ltr", "lldt"].map(|i| format!("{i} {r}")));
        lines.extend(
            ["rdpid", "rdsspd", "rdsspq", "incsspd", "incsspq", "umwait", "tpause"].map(|i| format!("{i} {r}")),
        );
        lines.extend(["umonitor", "rdfsbase", "wrgsbase"].map(|i| format!("{i} {r}")));
        lines.extend(["lar", "lsl", "vmread", "vmwrite", "ud1"].map(|i| format!("{i} {r}, {r}")));
        for c in ["%cr0", "%cr3", "%cr4", "%cr8", "%dr0", "%dr7"] {
            lines.extend([format!("mov {c}, {r}"), format!("mov {r}, {c}")]);
        }
        lines.extend(["%ds", "%es", "%fs", "%gs", "%ss"].map(|s| format!("mov {r}, {s}")));
    }
    compare("x64-system", Machine::X86_64, false, &lines, &X64, 200);
}

fn arm() -> Vec<String> {
    let mut out = vec![];
    let w = ["w0", "w9", "w30", "wzr", "wsp"];
    let x = ["x0", "x9", "x30", "xzr", "sp"];
    let imms = [
        "#0",
        "#1",
        "4095",
        "#4096",
        "#0x7000",
        "#0xff",
        "#0xffff0000",
        "#0x5555555555555555",
        "#-1",
        "#-16",
        "#0xfffffffffffffff0",
        "#65535",
        "#0x12340000",
        "#-65537",
        "#0xffffffff",
    ];
    let shifts = [
        "",
        ", lsl #3",
        ", lsr #31",
        ", asr #40",
        ", ror #7",
        ", uxtw",
        ", sxtw #2",
        ", uxtb",
        ", sxth #4",
        ", uxtx #1",
        ", sxtx",
        ", lsl #12",
    ];
    for regs in [w, x] {
        for op in ["add", "adds", "sub", "subs", "and", "orr", "eor", "ands", "bic", "orn", "eon", "bics"] {
            for (a, b) in pairs(&regs, &regs) {
                out.extend(imms.iter().map(|i| format!("{op} {a}, {b}, {i}")));
                for s in shifts {
                    out.push(format!("{op} {a}, {b}, {}{s}", regs[1]));
                    out.push(format!("{op} {a}, {b}, {}{s}", w[1]));
                }
                out.push(format!("{op} {a}, {b}, #5, lsl #12"));
            }
        }
        for op in ["cmp", "cmn", "tst", "neg", "negs", "mvn", "mov"] {
            for a in regs {
                out.extend(imms.iter().map(|i| format!("{op} {a}, {i}")));
                out.extend(pairs(&regs, &shifts).map(|(b, s)| format!("{op} {a}, {b}{s}")));
            }
        }
        let one = "rbit rev rev16 rev32 clz cls sxtb sxth sxtw uxtb uxth ngc ngcs";
        for op in one.split_whitespace() {
            out.push(format!("{op} {}, {}", regs[1], regs[2]));
            out.push(format!("{op} {}, w3", regs[1]));
        }
        let two = "adc adcs sbc sbcs mul mneg udiv sdiv lsl lsr asr ror lslv lsrv asrv rorv smulh umulh";
        for op in two.split_whitespace() {
            out.push(format!("{op} {}, {}, {}", regs[0], regs[1], regs[2]));
            out.extend(["#0", "#1", "#31", "#33"].iter().map(|i| format!("{op} {}, {}, {i}", regs[0], regs[1])));
        }
        for op in ["madd", "msub"] {
            out.push(format!("{op} {}, {}, {}, {}", regs[0], regs[1], regs[2], regs[3]));
        }
        for op in ["ubfm", "sbfm", "bfm", "ubfx", "sbfx", "bfxil", "ubfiz", "sbfiz", "bfi", "extr"] {
            for (a, b) in [(0, 1), (3, 8), (7, 24), (31, 1), (40, 20)] {
                out.push(format!("{op} {}, {}, #{a}, #{b}", regs[0], regs[1]));
            }
            out.push(format!("{op} {}, {}, {}, #9", regs[0], regs[1], regs[2]));
        }
        for cc in ["eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al"]
        {
            for op in ["csel", "csinc", "csinv", "csneg"] {
                out.push(format!("{op} {}, {}, {}, {cc}", regs[0], regs[1], regs[3]));
            }
            out.push(format!("cset {}, {cc}", regs[1]));
            out.push(format!("csetm {}, {cc}", regs[1]));
            for op in ["cinc", "cinv", "cneg"] {
                out.push(format!("{op} {}, {}, {cc}", regs[0], regs[1]));
            }
            out.push(format!("ccmp {}, {}, #4, {cc}", regs[0], regs[1]));
            out.push(format!("ccmn {}, #17, #15, {cc}", regs[0]));
            out.push(format!("fcsel d1, d2, d3, {cc}"));
            out.push(format!("fccmp s1, s2, #3, {cc}"));
        }
        for (i, s) in pairs(&["#0", "#0xffff", "#0x1234"], &["", ", lsl #16", ", lsl #48"]) {
            out.extend(["movz", "movk", "movn"].iter().map(|op| format!("{op} {}, {i}{s}", regs[1])));
        }
    }
    for op in ["smaddl", "umaddl", "smsubl", "umsubl"] {
        out.push(format!("{op} x1, w2, w3, x4"));
    }
    for op in ["smull", "umull", "smnegl", "umnegl"] {
        out.push(format!("{op} x1, w2, w3"));
    }
    for t in ["b", "h", "w", "cb", "ch", "cw"] {
        out.push(format!("crc32{t} w1, w2, w3"));
    }
    out.extend(["crc32x w1, w2, x3", "crc32cx w1, w2, x3"].map(String::from));
    let names = "ldr str ldrb strb ldrh strh ldrsb ldrsh ldrsw ldur stur ldurb sturb ldurh sturh ldursb ldursh ldursw";
    let places = [
        "[x1]",
        "[sp]",
        "[x1, #1]",
        "[x1, #8]",
        "[x2, #16]",
        "[x2, #4095]",
        "[x2, #32760]",
        "[x3, #-256]",
        "[x3, #-3]",
        "[x3, #255]!",
        "[x3, #-16]!",
        "[x3], #16",
        "[x3], #-8",
        "[x4, x5]",
        "[x4, x5, lsl #1]",
        "[x4, x5, lsl #2]",
        "[x4, x5, lsl #3]",
        "[x4, x5, lsl #4]",
        "[x4, w5, uxtw]",
        "[x4, w5, sxtw #2]",
        "[x4, w5, sxtw #3]",
        "[x4, x5, sxtx]",
        "[x4, w5, uxtw #0]",
        "[sp, #64]!",
        "[x4, x5, lsl #0]",
    ];
    let data = ["w0", "x0", "xzr", "b3", "h3", "s3", "d31", "q3"];
    for op in names.split_whitespace() {
        for (d, p) in pairs(&data, &places) {
            out.push(format!("{op} {d}, {p}"));
        }
    }
    for h in ["pldl1keep", "pldl2strm", "pstl1keep", "pstl3strm", "plil1keep", "#5"] {
        out.extend(
            ["[x1]", "[x1, #64]", "[x1, #-8]", "[x1, x2]", "[x1, x2, lsl #3]"].iter().map(|p| format!("prfm {h}, {p}")),
        );
    }
    for (a, b) in [("w1", "w2"), ("x1", "x2"), ("s1", "s2"), ("d8", "d9"), ("q1", "q2"), ("x29", "x30")] {
        for op in ["ldp", "stp", "ldnp", "stnp", "ldpsw"] {
            for p in [
                "[sp]",
                "[x3, #16]",
                "[x3, #-32]",
                "[sp, #-16]!",
                "[x3], #32",
                "[x3, #504]",
                "[x3, #1008]",
                "[x3, #252]",
            ] {
                out.push(format!("{op} {a}, {b}, {p}"));
            }
        }
    }
    for r in ["w1", "x1"] {
        let r2 = if r == "w1" { "w2" } else { "x2" };
        let (r3, r4, r5) = if r == "w1" { ("w3", "w4", "w5") } else { ("x3", "x4", "x5") };
        for s in ["", "b", "h"] {
            for op in ["ldxr", "ldaxr", "ldar", "stlr", "ldapr"] {
                out.push(format!("{op}{s} {r}, [x9]"));
                out.push(format!("{op}{s} {r}, [sp]"));
            }
            for op in ["stxr", "stlxr"] {
                out.push(format!("{op}{s} w7, {r}, [x9]"));
            }
            for o in ["", "a", "l", "al"] {
                let ops = "cas swp ldadd ldclr ldeor ldset ldsmax ldsmin ldumax ldumin";
                out.extend(ops.split_whitespace().map(|op| format!("{op}{o}{s} {r}, {r2}, [x9]")));
                out.extend(["stadd", "stclr", "steor", "stset"].iter().map(|op| format!("{op}{o}{s} {r}, [x9]")));
            }
        }
        for op in ["ldxp", "ldaxp"] {
            out.push(format!("{op} {r}, {r2}, [x9]"));
        }
        for op in ["stxp", "stlxp"] {
            out.push(format!("{op} w7, {r}, {r2}, [x9]"));
        }
        for op in ["casp", "caspa", "caspl", "caspal"] {
            out.push(format!("{op} {r2}, {r3}, {r4}, {r5}, [x9]"));
        }
    }
    let system = "nop|yield|wfe|wfi|sev|sevl|esb|csdb|hint #7|hint #34|bti|bti c|bti j|bti jc|clrex|clrex #2|isb|isb sy|isb #3|dmb ish|dmb ishld|\
        dmb ishst|dmb sy|dmb ld|dmb st|dmb osh|dmb oshld|dmb nshst|dmb #11|dsb ish|dsb sy|dsb ishst|dsb nsh|sb|svc #0|svc 0x80|hvc #1|smc #0|\
        brk #0xf003|brk 1|hlt #0xf000|udf #0|eret|paciasp|autiasp|pacibsp|autibsp|paciaz|autiaz|pacia1716|xpaclri|ret|ret x3|br x9|blr x10|\
        mrs x0, tpidr_el0|msr tpidr_el0, x1|msr nzcv, x2|msr fpcr, xzr|mrs x5, s3_3_c13_c0_2|msr s3_0_c1_c0_0, x4|msr daifset, #2|\
        msr daifclr, #15|msr spsel, #1|dc zva, x1|dc civac, x2|dc cvac, x2|dc cvau, x3|dc ivac, x3|dc isw, x3|dc cisw, x4|ic ivau, x5|ic iallu|\
        ic ialluis|tlbi vmalle1|tlbi vmalle1is|tlbi vae1, x0|tlbi vae1is, x1|tlbi aside1is, x2|tlbi vaae1is, x2|dit|adr x0, 0|adr x17, #16376|adr x1, #-1|adr x30, #1048575|adr x2, #-1048576";
    out.extend(system.split('|').map(|s| s.trim().to_string()));
    let registers = "nzcv daif fpcr fpsr dit ssbs tpidr_el0 tpidrro_el0 tpidr_el1 tpidr_el2 cntfrq_el0 cntpct_el0 cntvct_el0 cntp_tval_el0 \
        cntp_ctl_el0 cntp_cval_el0 cntv_tval_el0 cntv_ctl_el0 cntv_cval_el0 ctr_el0 dczid_el0 pmccntr_el0 pmcr_el0 pmcntenset_el0 pmuserenr_el0 \
        midr_el1 mpidr_el1 revidr_el1 id_aa64pfr0_el1 id_aa64pfr1_el1 id_aa64dfr0_el1 id_aa64isar0_el1 id_aa64isar1_el1 id_aa64isar2_el1 \
        id_aa64mmfr0_el1 id_aa64mmfr1_el1 id_aa64mmfr2_el1 sctlr_el1 actlr_el1 cpacr_el1 ttbr0_el1 ttbr1_el1 tcr_el1 spsr_el1 elr_el1 sp_el0 spsel \
        currentel esr_el1 far_el1 par_el1 mair_el1 vbar_el1 contextidr_el1 cntkctl_el1 ccsidr_el1 clidr_el1 csselr_el1 rndr rndrrs";
    for r in registers.split_whitespace() {
        out.push(format!("mrs x3, {r}"));
        out.push(format!("msr {r}, x3"));
    }
    // Floats of one lane.
    for t in ["s", "d", "h"] {
        for op in ["fmul", "fdiv", "fadd", "fsub", "fmax", "fmin", "fmaxnm", "fminnm", "fnmul"] {
            out.push(format!("{op} {t}1, {t}2, {t}31"));
        }
        for op in [
            "fmov", "fabs", "fneg", "fsqrt", "frintn", "frintp", "frintm", "frintz", "frinta", "frintx", "frinti",
            "fcmp", "fcmpe",
        ] {
            out.push(format!("{op} {t}1, {t}30"));
        }
        for op in ["fmadd", "fmsub", "fnmadd", "fnmsub"] {
            out.push(format!("{op} {t}1, {t}2, {t}3, {t}4"));
        }
        out.push(format!("fcmp {t}1, #0.0"));
        out.extend(
            ["1.0", "-2.5", "0.125", "31.0", "0.0", "0.1", "0.2421875"].iter().map(|n| format!("fmov {t}5, #{n}")),
        );
        out.extend(["s", "d", "h"].iter().map(|u| format!("fcvt {t}1, {u}2")));
        for r in ["w3", "x3", "wzr", "xzr"] {
            out.push(format!("scvtf {t}1, {r}"));
            out.push(format!("ucvtf {t}1, {r}"));
            out.push(format!("fmov {t}1, {r}"));
            out.push(format!("fmov {r}, {t}1"));
            for m in ["ns", "nu", "ps", "pu", "ms", "mu", "zs", "zu", "as", "au"] {
                out.push(format!("fcvt{m} {r}, {t}2"));
            }
        }
    }
    // Vectors.
    let lanes = ["8b", "16b", "4h", "8h", "2s", "4s", "1d", "2d"];
    let three = "shadd uhadd sqadd uqadd srhadd urhadd and bic orr orn eor bsl bit bif shsub uhsub sqsub uqsub cmgt cmhi cmge cmhs sshl ushl \
        sqshl uqshl srshl urshl smax umax smin umin sabd uabd saba uaba add sub cmtst cmeq mla mls mul pmul smaxp umaxp sminp uminp sqdmulh \
        sqrdmulh addp fmla fmls fadd fsub faddp fabd fmul fcmeq fcmge fcmgt fmax fmin fmaxnm fdiv uzp1 uzp2 trn1 trn2 zip1 zip2";
    for (op, l) in pairs(&three.split_whitespace().collect::<Vec<_>>(), &lanes) {
        out.push(format!("{op} v1.{l}, v2.{l}, v31.{l}"));
    }
    let two = "rev64 rev32 rev16 cls clz cnt not mvn rbit abs neg fabs fneg fsqrt scvtf ucvtf fcvtzs fcvtzu mov aese aesd aesmc aesimc sha1su1 \
        sha256su0 sha512su0";
    for (op, l) in pairs(&two.split_whitespace().collect::<Vec<_>>(), &lanes) {
        out.push(format!("{op} v1.{l}, v30.{l}"));
    }
    for (op, l) in pairs(&["cmgt", "cmge", "cmeq", "cmle", "cmlt"], &lanes) {
        out.push(format!("{op} v1.{l}, v30.{l}, #0"));
    }
    for op in ["saddlv", "uaddlv", "smaxv", "umaxv", "sminv", "uminv", "addv"] {
        for (t, l) in pairs(&["b", "h", "s", "d"], &lanes) {
            out.push(format!("{op} {t}1, v2.{l}"));
        }
    }
    for (op, l) in pairs(
        &"sshr ushr ssra usra srshr urshr srsra ursra sri shl sli sqshlu sqshl uqshl".split(' ').collect::<Vec<_>>(),
        &lanes,
    ) {
        out.extend([0, 1, 7, 8, 13, 31, 33, 64].iter().map(|n| format!("{op} v1.{l}, v2.{l}, #{n}")));
        out.push(format!("{op} d1, d2, #17"));
    }
    let narrow = [
        ("8b", "8h", ""),
        ("16b", "8h", "2"),
        ("4h", "4s", ""),
        ("8h", "4s", "2"),
        ("2s", "2d", ""),
        ("4s", "2d", "2"),
    ];
    for (n, wide, high) in narrow {
        for op in ["shrn", "rshrn", "sqshrun", "sqshrn", "uqshrn", "sqrshrn", "uqrshrn"] {
            out.extend([0, 1, 8, 16, 32].iter().map(|k| format!("{op}{high} v1.{n}, v2.{wide}, #{k}")));
        }
        for op in ["xtn", "sqxtn", "uqxtn", "sqxtun"] {
            out.push(format!("{op}{high} v1.{n}, v2.{wide}"));
        }
        for op in ["sxtl", "uxtl"] {
            out.push(format!("{op}{high} v1.{wide}, v2.{n}"));
            out.extend([0, 3, 9].iter().map(|k| format!("{}shll{high} v1.{wide}, v2.{n}, #{k}", &op[..1])));
        }
        for op in ["addl", "subl", "abal", "abdl", "mlal", "mlsl", "mull"] {
            for s in ["s", "u"] {
                out.push(format!("{s}{op}{high} v1.{wide}, v2.{n}, v3.{n}"));
                for t in ["h[7]", "s[3]", "h[2]", "s[1]"] {
                    out.push(format!("{s}{op}{high} v1.{wide}, v2.{n}, v3.{t}"));
                }
            }
        }
        for op in ["saddw", "uaddw", "ssubw", "usubw"] {
            out.push(format!("{op}{high} v1.{wide}, v2.{wide}, v3.{n}"));
        }
    }
    for (op, l) in pairs(&["mul", "mla", "mls", "fmla", "fmls", "fmul"], &lanes) {
        out.extend(
            ["h[7]", "s[3]", "h[2]", "s[1]", "d[1]", "d[0]"].iter().map(|t| format!("{op} v1.{l}, v2.{l}, v3.{t}")),
        );
    }
    for l in lanes {
        for r in ["w3", "x3", "v3.b[9]", "v3.h[5]", "v3.s[2]", "v3.d[1]"] {
            out.push(format!("dup v1.{l}, {r}"));
        }
        for (n, s) in pairs(
            &["#0", "#0x5a", "#255", "#0xff00ff00ff00ff00", "#0xffffffffffffffff"],
            &["", ", lsl #8", ", lsl #24", ", lsl #0", ", msl #8", ", msl #16"],
        ) {
            out.push(format!("movi v1.{l}, {n}{s}"));
            out.push(format!("mvni v1.{l}, {n}{s}"));
            out.push(format!("orr v1.{l}, {n}{s}"));
            out.push(format!("bic v1.{l}, {n}{s}"));
        }
        out.push(format!("fmov v1.{l}, #1.5"));
        out.push(format!("ext v1.{l}, v2.{l}, v3.{l}, #5"));
        out.push(format!("ext v1.{l}, v2.{l}, v3.{l}, #15"));
        out.push(format!("tbl v1.{l}, {{v2.16b}}, v3.{l}"));
        out.push(format!("tbl v1.{l}, {{v2.16b, v3.16b}}, v3.{l}"));
        out.push(format!("tbx v1.{l}, {{v2.16b-v5.16b}}, v3.{l}"));
        let lists = [
            format!("{{v1.{l}}}"),
            format!("{{v1.{l}, v2.{l}}}"),
            format!("{{v1.{l}, v2.{l}, v3.{l}}}"),
            format!("{{v30.{l}-v1.{l}}}"),
        ];
        for list in &lists {
            for op in ["ld1", "st1", "ld2", "st2", "ld3", "st3", "ld4", "st4", "ld1r", "ld2r", "ld3r", "ld4r"] {
                out.extend(
                    [
                        "[x1]",
                        "[sp]",
                        "[x1], x2",
                        "[x1], #16",
                        "[x1], #32",
                        "[x1], #8",
                        "[x1], #64",
                        "[x1], #4",
                        "[x1], #24",
                        "[x1], #48",
                    ]
                    .iter()
                    .map(|p| format!("{op} {list}, {p}")),
                );
            }
        }
    }
    for (t, i) in [("b", 0), ("b", 13), ("h", 0), ("h", 7), ("s", 0), ("s", 3), ("d", 0), ("d", 1)] {
        for op in ["ld1", "st1", "ld2", "st2", "ld3", "st3", "ld4", "st4"] {
            for list in [
                format!("{{v1.{t}}}"),
                format!("{{v1.{t}, v2.{t}}}"),
                format!("{{v1.{t}-v3.{t}}}"),
                format!("{{v1.{t}-v4.{t}}}"),
            ] {
                out.extend(
                    ["[x1]", "[x1], x2", "[x1], #1", "[x1], #8", "[x1], #4"]
                        .iter()
                        .map(|p| format!("{op} {list}[{i}], {p}")),
                );
            }
        }
        for r in ["w5", "x5", "wzr", "xzr"] {
            for op in ["mov", "umov", "smov"] {
                out.push(format!("{op} {r}, v2.{t}[{i}]"));
            }
            out.push(format!("mov v2.{t}[{i}], {r}"));
            out.push(format!("ins v2.{t}[{i}], {r}"));
        }
        out.push(format!("mov v2.{t}[{i}], v3.{t}[1]"));
        out.push(format!("mov {t}2, v3.{t}[{i}]"));
        out.push(format!("dup {t}2, v3.{t}[{i}]"));
    }
    let more = "fmov x1, v2.d[1]|fmov v2.d[1], x1|movi d1, #0xff00ff|movi d1, #0|addp d1, v2.2d|pmull v1.8h, v2.8b, v3.8b|pmull2 v1.8h, v2.16b, v3.16b|\
        pmull v1.1q, v2.1d, v3.1d|pmull2 v1.1q, v2.2d, v3.2d|eor3 v1.16b, v2.16b, v3.16b, v4.16b|bcax v1.16b, v2.16b, v3.16b, v4.16b|sha1h s1, s2|\
        sha1c q1, s2, v3.4s|sha1p q1, s2, v3.4s|sha1m q1, s2, v3.4s|sha256h q1, q2, v3.4s|sha256h2 q1, q2, v3.4s|sha1su0 v1.4s, v2.4s, v3.4s|\
        sha256su1 v1.4s, v2.4s, v3.4s|uxtw x1, w2";
    out.extend(more.split('|').map(|s| s.trim().to_string()));
    out
}

/// The vector instructions of one lane and those beyond ARMv8.0.
fn arm_more() -> Vec<String> {
    let mut out = vec![];
    let lanes = ["8b", "16b", "4h", "8h", "2s", "4s", "2d", "1d"];
    let scalars = ["b", "h", "s", "d"];
    let words = |s: &str| s.split_whitespace().map(str::to_string).collect::<Vec<_>>();
    let three = words(
        "sqadd uqadd sqsub uqsub sqshl uqshl sqrshl uqrshl sshl ushl srshl urshl add sub cmgt cmge cmhi cmhs cmeq cmtst \
         sqdmulh sqrdmulh sqrdmlah sqrdmlsh fmulx frecps frsqrts fabd fcmeq fcmge fcmgt facge facgt fmaxnm fminnm \
         fmaxnmp fminnmp fmaxp fminp faddp fmla fmls fmul",
    );
    for op in &three {
        out.extend(lanes.iter().map(|l| format!("{op} v1.{l}, v30.{l}, v7.{l}")));
        out.extend(scalars.iter().map(|t| format!("{op} {t}1, {t}30, {t}7")));
        for t in ["h[7]", "h[2]", "s[3]", "s[0]", "d[1]"] {
            out.extend(lanes.iter().map(|l| format!("{op} v1.{l}, v30.{l}, v7.{t}")));
            out.extend(scalars.iter().map(|w| format!("{op} {w}1, {w}30, v7.{t}")));
        }
    }
    let two = words(
        "suqadd usqadd sqabs sqneg abs neg frecpe frsqrte frecpx urecpe ursqrte scvtf ucvtf fcvtns fcvtnu fcvtms fcvtmu \
         fcvtas fcvtau fcvtps fcvtpu fcvtzs fcvtzu frintn frintp frintm frintz frinta frintx frinti frint32z frint32x \
         frint64z frint64x",
    );
    for op in &two {
        out.extend(lanes.iter().map(|l| format!("{op} v1.{l}, v30.{l}")));
        out.extend(scalars.iter().map(|t| format!("{op} {t}1, {t}30")));
        out.extend(["s", "d"].iter().map(|t| format!("{op} w1, {t}30")));
    }
    for op in ["cmgt", "cmge", "cmeq", "cmle", "cmlt", "fcmgt", "fcmge", "fcmeq", "fcmle", "fcmlt"] {
        for z in ["#0", "#0.0"] {
            out.extend(lanes.iter().map(|l| format!("{op} v1.{l}, v30.{l}, {z}")));
            out.extend(scalars.iter().map(|t| format!("{op} {t}1, {t}30, {z}")));
        }
    }
    for op in words("fmaxv fminv fmaxnmv fminnmv faddp fmaxp fminp fmaxnmp fminnmp addp") {
        for t in scalars {
            out.extend(lanes.iter().map(|l| format!("{op} {t}1, v2.{l}")));
        }
    }
    for op in words("saddlp uaddlp sadalp uadalp") {
        for d in lanes {
            out.extend(lanes.iter().map(|l| format!("{op} v1.{d}, v2.{l}")));
        }
    }
    let shifts =
        words("sshr ushr ssra usra srshr urshr srsra ursra sri shl sli sqshlu sqshl uqshl scvtf ucvtf fcvtzs fcvtzu");
    for op in &shifts {
        for k in [0, 1, 7, 8, 15, 16, 31, 32, 33, 64] {
            out.extend(scalars.iter().map(|t| format!("{op} {t}1, {t}2, #{k}")));
            out.extend(lanes.iter().map(|l| format!("{op} v1.{l}, v2.{l}, #{k}")));
        }
    }
    for (thin, wide) in [("b", "h"), ("h", "s"), ("s", "d")] {
        for op in ["sqxtn", "uqxtn", "sqxtun", "fcvtxn"] {
            out.push(format!("{op} {thin}1, {wide}2"));
        }
        for op in ["sqshrun", "sqshrn", "uqshrn", "sqrshrn", "uqrshrn", "sqrshrun"] {
            out.extend([0, 1, 8, 16, 32].iter().map(|k| format!("{op} {thin}1, {wide}2, #{k}")));
        }
        for op in ["sqdmull", "sqdmlal", "sqdmlsl"] {
            for m in ["h3", "s3", "v3.h[7]", "v3.h[2]", "v3.s[3]"] {
                out.push(format!("{op} {wide}1, {thin}2, {m}"));
            }
        }
    }
    let narrow = [
        ("8b", "8h", ""),
        ("16b", "8h", "2"),
        ("4h", "4s", ""),
        ("8h", "4s", "2"),
        ("2s", "2d", ""),
        ("4s", "2d", "2"),
    ];
    for (n, wide, high) in narrow {
        for op in ["addhn", "raddhn", "subhn", "rsubhn"] {
            out.push(format!("{op}{high} v1.{n}, v2.{wide}, v3.{wide}"));
        }
        for op in ["sqdmull", "sqdmlal", "sqdmlsl"] {
            for m in [format!("v3.{n}"), "v3.h[7]".into(), "v3.h[2]".into(), "v3.s[3]".into()] {
                out.push(format!("{op}{high} v1.{wide}, v2.{n}, {m}"));
            }
        }
        out.push(format!("fcvtl{high} v1.{wide}, v2.{n}"));
        out.push(format!("fcvtn{high} v1.{n}, v2.{wide}"));
        out.push(format!("fcvtxn{high} v1.{n}, v2.{wide}"));
        out.extend([8, 16, 32].iter().map(|k| format!("shll{high} v1.{wide}, v2.{n}, #{k}")));
        out.extend([0, 1, 8, 16, 32].iter().map(|k| format!("sqrshrun{high} v1.{n}, v2.{wide}, #{k}")));
    }
    for (d, n) in [("2s", "8b"), ("4s", "16b"), ("4s", "8b")] {
        for op in ["sdot", "udot", "usdot", "sudot", "smmla", "ummla", "usmmla"] {
            for m in [format!("v3.{n}"), "v3.4b[0]".into(), "v17.4b[3]".into()] {
                out.push(format!("{op} v1.{d}, v2.{n}, {m}"));
            }
        }
    }
    for l in lanes {
        for by in [0, 90, 180, 270] {
            out.push(format!("fcadd v1.{l}, v2.{l}, v3.{l}, #{by}"));
            out.push(format!("fcmla v1.{l}, v2.{l}, v3.{l}, #{by}"));
            out.push(format!("fcmla v1.{l}, v2.{l}, v3.s[1], #{by}"));
        }
    }
    // The floats of 16 bits.
    for (l, k) in [("4h", 4), ("8h", 8)] {
        for op in ["fadd", "fsub", "fmul", "fdiv", "fabd", "fmulx", "fmla", "fmls", "fcmeq", "fcmge", "fcmgt", "facge"]
            .iter()
            .chain(&["facgt", "fmax", "fmin", "fmaxnm", "fminnm", "fmaxp", "fminp", "fmaxnmp", "fminnmp", "faddp"])
            .chain(&["frecps", "frsqrts"])
        {
            for m in [format!("v29.{l}"), "v3.h[0]".into(), "v15.h[7]".into(), "v6.h[2]".into(), "v16.h[1]".into()] {
                out.push(format!("{op} v1.{l}, v30.{l}, {m}"));
            }
            out.push(format!("{op} v1.{l}, v2.{l}, v3.4s"));
        }
        for op in ["fneg", "fabs", "fsqrt", "frecpe", "frsqrte", "frintz", "frinta", "frinti", "frintm", "frintn"]
            .iter()
            .chain(&["frintp", "frintx", "scvtf", "ucvtf", "fcvtzs", "fcvtzu", "fcvtas", "fcvtau", "fcvtms", "fcvtmu"])
            .chain(&["fcvtns", "fcvtnu", "fcvtps", "fcvtpu", "frint32x", "frint64z", "frecpx"])
        {
            out.push(format!("{op} v1.{l}, v30.{l}"));
            out.extend([1, 7, 16, 17].iter().map(|n| format!("{op} v1.{l}, v30.{l}, #{n}")));
        }
        for op in ["fcmeq", "fcmge", "fcmgt", "fcmle", "fcmlt"] {
            out.push(format!("{op} v1.{l}, v30.{l}, #0.0"));
        }
        for op in ["fmaxv", "fminv", "fmaxnmv", "fminnmv"] {
            out.push(format!("{op} h1, v30.{l}"));
        }
        for by in [0, 90, 180, 270] {
            out.push(format!("fcadd v1.{l}, v2.{l}, v30.{l}, #{by}"));
            out.push(format!("fcmla v1.{l}, v2.{l}, v30.{l}, #{by}"));
            for i in 0..k / 2 {
                out.push(format!("fcmla v1.{l}, v2.{l}, v3.h[{i}], #{by}"));
            }
        }
        out.push(format!("fmov v1.{l}, #1.5"));
        out.push(format!("fmov v1.{l}, #-0.125"));
    }
    for op in
        ["fabd", "fmulx", "fmul", "fmla", "fmls", "fcmeq", "fcmge", "fcmgt", "facge", "facgt", "frecps", "frsqrts"]
    {
        for m in ["h29", "v3.h[0]", "v15.h[7]"] {
            out.push(format!("{op} h1, h30, {m}"));
        }
    }
    for op in ["frecpe", "frsqrte", "frecpx", "scvtf", "ucvtf", "fcvtzs", "fcvtzu", "fcvtas", "fcvtau", "fcvtms"]
        .iter()
        .chain(&["fcvtmu", "fcvtns", "fcvtnu", "fcvtps", "fcvtpu"])
    {
        out.push(format!("{op} h1, h30"));
        for r in ["w7", "x7"] {
            out.push(format!("{op} {r}, h30"));
            out.push(format!("{op} h30, {r}"));
            for n in [1, 16, 32, 64] {
                out.push(format!("{op} {r}, h30, #{n}"));
                out.push(format!("{op} h30, {r}, #{n}"));
            }
        }
        out.extend([1, 7, 16, 17].iter().map(|n| format!("{op} h1, h30, #{n}")));
    }
    for (r, n) in [("w7", 1), ("w7", 32), ("w7", 33), ("x7", 1), ("x7", 64), ("x7", 65), ("x7", 0)] {
        for f in ["s30", "d30"] {
            out.extend(["scvtf", "ucvtf"].map(|op| format!("{op} {f}, {r}, #{n}")));
            out.extend(["fcvtzs", "fcvtzu"].map(|op| format!("{op} {r}, {f}, #{n}")));
        }
    }
    for op in ["fcmeq", "fcmge", "fcmgt", "fcmle", "fcmlt"] {
        out.push(format!("{op} h1, h30, #0.0"));
    }
    let more = "sha512h q1, q2, v3.2d|sha512h2 q1, q2, v3.2d|sha512su0 v1.2d, v2.2d|sha512su1 v1.2d, v2.2d, v3.2d|\
        rax1 v1.2d, v2.2d, v3.2d|xar v1.2d, v2.2d, v3.2d, #0|xar v1.2d, v2.2d, v3.2d, #63|fjcvtzs w1, d2|\
        crc32b w1, w2, w3|crc32h w1, w2, w3|crc32w w1, w2, w3|crc32x w1, w2, x3|crc32cb w1, w2, w3|crc32ch w1, w2, w3|\
        crc32cw w1, w2, w3|crc32cx w1, w2, x3|dmb #11|dsb #7|isb #15|prfm #0, [x1]|prfm #17, [x1]|prfm #13, [x1]";
    out.extend(more.split('|').map(|s| s.trim().to_string()));
    out
}

#[test]
fn aarch64_single_lanes_and_later() {
    compare("a64-more", Machine::Aarch64, false, &arm_more(), &ARM, 2200);
}

#[test]
fn aarch64() {
    compare("a64", Machine::Aarch64, false, &arm(), &ARM, 5000);
}

/// Whole texts, with labels, jumps short and long, and data.
#[test]
fn texts() {
    let far = "nop\n".repeat(200);
    let x86 = [
        "1: dec %ecx\n jnz 1b\n jmp 2f\n nop\n2: ret".to_string(),
        format!("1:\n{far} jne 1b\n je 2f\n jmp .Lend\n{far}2: nop\n.Lend:\n"),
        // One that is long pushes another out of reach.
        format!("jmp 1f\njmp 2f\n{}1: {}2:", "nop\n".repeat(124), "nop\n".repeat(4)),
        "call 1f\n1: pop %eax\n .byte 1, 2, -1\n .word 0x1234\n .long 1b - 1f, 5\n 1: .quad 0x123456789abcdef0".into(),
        "nop /* a comment; here */ # another\n .p2align 4, 0x90\n .balign 8, 0\n .ascii \"a\\n\\0;#\"\n .asciz \"b\""
            .into(),
        "jecxz 1f\n loop 1f\n 1: .skip 3, 7\n .long (1 + 2) * 3 << 2, ~5, 'a'".into(),
        "lock\n incl (%ecx)\n rep; stosb\n lock; cmpxchgl %ecx, (%edx)".into(),
        "movb $1f - 2f, %al\n 2: nop; nop\n 1:".into(),
    ];
    let arm = [
        "1: ldxr w0, [x1]\n add w0, w0, #1\n stxr w2, w0, [x1]\n cbnz w2, 1b\n b.eq 2f\n b 1b\n 2: tbz x3, #40, 1b\n adr x1, 2b".to_string(),
        ".p2align 4\n nop\n .p2align 3\n .inst 0xd503201f\n .word 5\n .xword 6\n ldr x0, 1f\n 1: .hword 1, 2 // end".into(),
    ];
    for (machine, texts, tools) in
        [(Machine::X86_64, &x86[..], &X64), (Machine::I686, &x86[..], &X32), (Machine::Aarch64, &arm[..], &ARM)]
    {
        for (i, text) in texts.iter().enumerate() {
            // The two sizes do not have the same registers in addresses.
            let text = if machine == Machine::X86_64 {
                text.replace("(%e", "(%r").replace("pop %e", "pop %r").replace("jecxz", "jrcxz")
            } else {
                text.clone()
            };
            let ours = assemble(machine, false, &text, 0).unwrap_or_else(|e| panic!("{machine:?} {i}: {e}"));
            assert!(ours.relocs.is_empty(), "{machine:?} {i}");
            let theirs: Vec<_> =
                tools.iter().filter_map(|t| run(t, &format!("text-{machine:?}-{i}"), &format!("{text}\n"))).collect();
            assert!(
                theirs.is_empty() || theirs.contains(&Ok(ours.bytes.clone())),
                "{machine:?} {i}\n{:02x?}\n{theirs:02x?}",
                ours.bytes
            );
        }
    }
}

/// What must be refused rather than guessed.
#[test]
fn refused() {
    for text in [
        "frobnicate %eax",
        "movl %eax",
        "movl %rax, %ebx",
        "mov 4(%rax), (%rbx)",
        "movl $sym, %eax",
        ".pushsection .x",
        "jmp 7f",
        "7: 8: 7b",
        "lock movl %eax, (%rbx)",
        "movq $0x123456789, (%rax)",
        "addb $300, %al",
        "movb %ah, %r8b",
        "movl (%rax",
        "lock",
        "1: jmp 1c",
        "leal (%rsp, %rsp), %eax",
        "a: a: nop",
        "movl %eax, 0x123456789(%rbx)",
        "jmp 5",
        "int $300",
        "jecxz far",
        "mov %eax, sym@PLT",
    ] {
        assert!(assemble(Machine::X86_64, false, text, 0).is_err(), "{text}");
    }
    for text in ["movq %rax, %rbx", "incl %r8d", "mov %sil, %al", "syscallq", "cltq", "pushq %rax", "cmpxchg16b (%eax)"]
    {
        assert!(assemble(Machine::I686, false, text, 0).is_err(), "{text}");
    }
    for text in [
        "frob x0",
        "add x0, x1",
        "mov x0, #0x123456789",
        "ldr x0, [x1, #3000000]",
        "b 5",
        "ldr x0, =5",
        "stxr w0, w0, [x1]",
        "stlxr w0, w1, [x0]",
        "stxrb wzr, wzr, [x1]",
        "stlxr wzr, xzr, [sp]",
        "stxp w0, x1, x0, [x2]",
        "stxp w0, w1, w2, [x0]",
        "stlxp wzr, wzr, w1, [x2]",
        "stxp wzr, x1, xzr, [x2]",
        "ldr x1, [x1], #8",
        "strh w1, [x1, #2]!",
        "stp x0, x1, [x1, #-16]!",
        "ldp x1, x0, [x1], #16",
        "ldp x3, x3, [x1]",
        "ldpsw x3, x3, [x1]",
        "mrs x0, nothing",
        "uxtb x0, x1",
    ] {
        assert!(assemble(Machine::Aarch64, false, text, 0).is_err(), "{text}");
    }
}

/// The relocations to the symbols of the module.
#[test]
fn relocations() {
    use ryvex_codegen::RelocKind::*;
    let of = |m, t: &str| {
        let c = assemble(m, false, t, 0).unwrap_or_else(|e| panic!("{t}: {e}"));
        let r: Vec<_> = c.relocs.iter().map(|r| (r.offset, r.kind, r.symbol.clone(), r.addend)).collect();
        (c.bytes.len(), r)
    };
    let one = |n, at, k, s: &str, a| (n, vec![(at, k, s.to_string(), a)]);
    use Machine::*;
    assert_eq!(of(X86_64, "call f"), one(5, 1, Call32, "f", -4));
    assert_eq!(of(X86_64, "jne f+2"), one(6, 2, Call32, "f", -2));
    assert_eq!(of(X86_64, "movl x+4(%rip), %eax"), one(6, 2, PcRel32, "x", 0));
    assert_eq!(of(X86_64, "addl $5, x(%rip)"), one(7, 2, PcRel32, "x", -5));
    assert_eq!(of(X86_64, "lock; incl x(%rip)"), one(7, 3, PcRel32, "x", -4));
    assert_eq!(of(X86_64, "movabs $x, %rax"), one(10, 2, Abs64, "x", 0));
    assert_eq!(of(X86_64, ".quad x + 8"), one(8, 0, Abs64, "x", 8));
    assert_eq!(of(I686, "movl $x, %eax"), one(5, 1, Abs32, "x", 0));
    assert_eq!(of(I686, "movl x+4, %ecx"), one(6, 2, Abs32, "x", 4));
    assert_eq!(of(Aarch64, "nop; bl f"), one(8, 4, A64Call26, "f", 0));
    assert_eq!(
        of(Aarch64, "adrp x0, v+8; add x0, x0, :lo12:v+8"),
        (8, vec![(0, A64AdrPage21, "v".into(), 8), (4, A64AddLo12, "v".into(), 8)])
    );
}
