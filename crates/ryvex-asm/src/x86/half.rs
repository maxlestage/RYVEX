//! The code that a compiler wrote for i686, made code for the mode of 16
//! bits of the processor (`-m16`): the same instructions, with the prefixes
//! that say that their operands and their addresses are of 32 bits. The
//! assembler does as much with its own ([`to16`]); here the instructions
//! have to be told apart first.

use super::to16;

/// Where an instruction was, and where it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Moved {
    pub from: usize,
    pub to: usize,
    /// The bytes added before its opcode (-1: one was taken).
    pub by: isize,
}

/// The place of a distance in an instruction, and its bytes.
type Distance = (usize, usize);

/// What an instruction of i686 has: its size, whether it reads or writes
/// memory at an address of 32 bits, and where its distance is, with its
/// bytes, if it jumps. `None` for one that the compiler does not write: the
/// registers of SSE, a prefix without an instruction.
fn shape(code: &[u8]) -> Option<(usize, bool, Option<Distance>)> {
    let prefixes =
        code.iter().take_while(|b| matches!(b, 0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf0 | 0xf2 | 0xf3)).count();
    let word = if code[..prefixes].contains(&0x66) { 2 } else { 4 };
    let op = *code.get(prefixes)?;
    // The bytes before ModRM, whether it is there, those of the immediate,
    // and whether they are a distance.
    let (before, modrm, imm, jump) = if op == 0x0f {
        let op = *code.get(prefixes + 1)?;
        match op {
            0x05 | 0x06 | 0x08 | 0x09 | 0x0b | 0x30..=0x35 | 0xa0..=0xa2 | 0xa8..=0xaa | 0xc8..=0xcf => {
                (2, false, 0, false)
            }
            0x80..=0x8f => (2, false, 4, true),
            0xa4 | 0xac | 0xba => (2, true, 1, false),
            0x00..=0x03 | 0x0d | 0x18..=0x23 | 0x40..=0x4f | 0x90..=0x9f => (2, true, 0, false),
            0xa3 | 0xa5 | 0xab | 0xad..=0xb9 | 0xbb..=0xc1 | 0xc3 | 0xc7 => (2, true, 0, false),
            _ => return None,
        }
    } else {
        // `test` alone has an immediate, among those of its opcode.
        let test = code.get(prefixes + 1).is_some_and(|b| b >> 3 & 7 < 2);
        match op {
            0x00..=0x3f => match op & 7 {
                0..=3 => (1, true, 0, false),
                4 => (1, false, 1, false),
                5 => (1, false, word, false),
                _ => (1, false, 0, false),
            },
            0x62 | 0x63 | 0x84..=0x8f | 0xd0..=0xd3 | 0xd8..=0xdf | 0xfe | 0xff => (1, true, 0, false),
            0x68 | 0xa9 | 0xb8..=0xbf => (1, false, word, false),
            0x69 | 0x81 | 0xc7 => (1, true, word, false),
            0x6b | 0x80 | 0x82 | 0x83 | 0xc0 | 0xc1 | 0xc6 => (1, true, 1, false),
            0x70..=0x7f | 0xe0..=0xe3 | 0xeb => (1, false, 1, true),
            0xe8 | 0xe9 => (1, false, 4, true),
            0xa0..=0xa3 => (1, false, 4, false),
            0x6a | 0xa8 | 0xb0..=0xb7 | 0xcd | 0xd4 | 0xd5 | 0xe4..=0xe7 => (1, false, 1, false),
            0xc2 | 0xca => (1, false, 2, false),
            0xc8 => (1, false, 3, false),
            0x9a | 0xea => (1, false, 6, false),
            0xf6 => (1, true, usize::from(test), false),
            0xf7 => (1, true, if test { word } else { 0 }, false),
            0xc4 | 0xc5 => return None,
            _ => (1, false, 0, false),
        }
    };
    let mut size = prefixes + before;
    // Those of strings, whose registers are of the size of an address.
    let mut memory = matches!(op, 0x6c..=0x6f | 0xa0..=0xa7 | 0xaa..=0xaf | 0xd7 | 0xe0..=0xe3);
    if modrm {
        let m = *code.get(size)?;
        size += 1;
        let (mode, rm) = (m >> 6, m & 7);
        memory = mode != 3;
        if memory {
            let mut base = rm;
            if rm == 4 {
                base = code.get(size)? & 7;
                size += 1;
            }
            size += match mode {
                0 if base == 5 => 4,
                0 => 0,
                1 => 1,
                _ => 4,
            };
        }
    }
    let distance = jump.then_some((size, imm));
    size += imm;
    (size <= code.len()).then_some((size, memory, distance))
}

/// The code for the mode of 16 bits, and where its instructions moved. The
/// jumps inside the code reach the same instructions; the distances of the
/// others are left as they are, to be written later. `None` if there is an
/// instruction that is not known.
pub fn half(code: &[u8]) -> Option<(Vec<u8>, Vec<Moved>)> {
    let (mut out, mut moves, mut jumps) = (Vec::with_capacity(code.len() * 3 / 2), vec![], vec![]);
    let mut at = 0;
    while at < code.len() {
        let (size, memory, distance) = shape(&code[at..])?;
        let mut one = code[at..at + size].to_vec();
        let mut by = to16(&mut one) as isize;
        if memory {
            one.insert(0, 0x67);
            by += 1;
        }
        if let Some((place, bytes)) = distance {
            jumps.push((at + size, at + place, bytes, out.len() + one.len()));
        }
        moves.push(Moved { from: at, to: out.len(), by });
        out.extend(one);
        at += size;
    }
    let place = |from: usize| {
        if from == code.len() {
            return Some(out.len());
        }
        moves.binary_search_by_key(&from, |m| m.from).ok().map(|i| moves[i].to)
    };
    let mut written = vec![];
    for (end, place_from, bytes, end_to) in jumps {
        let mut distance = [0; 4];
        distance[..bytes].copy_from_slice(&code[place_from..place_from + bytes]);
        let distance = if bytes == 1 { i64::from(distance[0] as i8) } else { i64::from(i32::from_le_bytes(distance)) };
        // One of 0 is to be written yet, or goes to what follows it.
        if distance == 0 {
            continue;
        }
        let Some(to) = usize::try_from(end as i64 + distance).ok().and_then(place) else { continue };
        let distance = to as i64 - end_to as i64;
        if bytes == 1 && i8::try_from(distance).is_err() {
            return None;
        }
        written.push((end_to, bytes, distance));
    }
    for (end, bytes, distance) in written {
        out[end - bytes..end].copy_from_slice(&distance.to_le_bytes()[..bytes]);
    }
    Some((out, moves))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Machine, assemble, file};

    /// The same text, assembled for 32 bits then changed, and assembled
    /// after `.code16gcc`.
    #[test]
    fn as_the_assembler_writes_it() {
        let text = "push %ebx\nsub $12, %esp\nmov 20(%esp), %eax\nmovzwl 4(%eax), %ecx\nmovw $7, 2(%eax,%ecx,4)\n\
                    mov %cl, 3(%eax)\nmovb $5, 1(%ecx)\naddw %dx, %ax\naddw $1000, %cx\ncmp $1000, %edx\n\
                    test $64, %cl\ntestl $64, 4(%esi)\nnotl (%edi)\nimul $1000, %ecx, %edx\nshl $3, %eax\n\
                    sete %al\nbswap %ecx\nlea 8(%esp), %edx\ncltd\nidivl %ecx\nxchg %ax, %cx\n\
                    lock cmpxchg %ecx, (%edx)\nshld $4, %eax, %edx\ncall *%eax\ncall *4(%eax)\nadd $12, %esp\n\
                    pop %ebx\nret $4";
        let whole = assemble(Machine::I686, false, text, 0).unwrap().bytes;
        let (code, moves) = half(&whole).unwrap();
        assert_eq!(moves.len(), text.lines().count());
        let wanted = file::assemble(Machine::I686, &format!(".code16gcc\n{text}\n"), "x.s", &file::Options::default());
        let wanted = &wanted.unwrap().sections[0].bytes;
        assert_eq!(&code, wanted);
        // The registers of strings are of 32 bits too, which the text says
        // with a prefix of its own.
        assert_eq!(half(&[0xf3, 0xa5]).unwrap().0, [0x67, 0x66, 0xf3, 0xa5]);
    }

    /// A jump over instructions that grew, back and forward; and one to be
    /// written later.
    #[test]
    fn jumps() {
        // 1: inc eax; jne 1b; jmp 2f (32 bits); inc ecx; 2: jmp later
        let code = [0x40, 0x75, 0xfd, 0xe9, 1, 0, 0, 0, 0x41, 0xe9, 0, 0, 0, 0];
        let (out, moves) = half(&code).unwrap();
        assert_eq!(out, [0x66, 0x40, 0x75, 0xfc, 0x66, 0xe9, 2, 0, 0, 0, 0x66, 0x41, 0x66, 0xe9, 0, 0, 0, 0],);
        assert_eq!(moves[3], Moved { from: 8, to: 10, by: 1 });
        // xorps, which code of 16 bits does not have.
        assert_eq!(half(&[0x0f, 0x57, 0xc0]), None);
    }
}
