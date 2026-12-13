//! What `ryvex ir tune` measures of a run: the time it took (the clock on
//! the wall), or a counter of Linux's `perf_event_open`: the processor
//! time of the program (`task-clock`, a counter of the kernel, which a
//! machine without hardware counters has too), the cycles of the processor
//! or the instructions retired. The time on the wall counts the waits of a
//! loaded machine; the processor time does not, and the counters of the
//! processor count only the program (and in user space only).
//!
//! The counter is opened on the thread that runs the program, `inherit`
//! set: the process the thread starts is counted, and its counts are added
//! to the counter when it ends. What the thread does between the opening
//! and the reading (starting and waiting for the process) is counted too:
//! a constant, small beside a program that runs for milliseconds, the same
//! for two programs compared.
//!
//! The counters are available when the kernel lets a process count itself
//! (`/proc/sys/kernel/perf_event_paranoid` at 2 or less) and the machine
//! has them: a virtual machine often has no hardware counters, and the
//! kernel then refuses `cycles` and `instructions` (no such device);
//! [`choose`] then falls back to the processor time, else to the time on
//! the wall, and says why. Under an emulator, the counters would count the
//! emulator: [`choose`] keeps the time on the wall there.

use std::path::Path;
use std::process::{Command, Stdio};

/// What is measured of a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Measure {
    /// The time on the wall, in milliseconds.
    Time,
    /// The processor time of the program (`task-clock`), in milliseconds.
    Cpu,
    /// The cycles of the processor, in millions.
    Cycles,
    /// The instructions retired, in millions.
    Instructions,
}

impl Measure {
    pub fn parse(name: &str) -> Option<Measure> {
        Some(match name {
            "time" => Measure::Time,
            "cpu" => Measure::Cpu,
            "cycles" => Measure::Cycles,
            "instructions" => Measure::Instructions,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Measure::Time => "time",
            Measure::Cpu => "cpu",
            Measure::Cycles => "cycles",
            Measure::Instructions => "instructions",
        }
    }

    /// The unit of a measure as the tables show it.
    pub fn unit(self) -> &'static str {
        match self {
            Measure::Time | Measure::Cpu => "ms",
            Measure::Cycles => "Mcycles",
            Measure::Instructions => "Minsns",
        }
    }

    /// What it is, in a few words.
    pub fn describe(self) -> &'static str {
        match self {
            Measure::Time => "the time on the wall",
            Measure::Cpu => "the processor time of the program, by perf_event_open (task-clock)",
            Measure::Cycles => "the cycles of the processor in user space, by perf_event_open",
            Measure::Instructions => "the instructions retired in user space, by perf_event_open",
        }
    }

    /// The event of `perf_event_open`: its type and its config.
    fn event(self) -> Option<(u32, u64)> {
        const HARDWARE: u32 = 0;
        const SOFTWARE: u32 = 1;
        match self {
            Measure::Time => None,
            Measure::Cpu => Some((SOFTWARE, 1)),          // PERF_COUNT_SW_TASK_CLOCK
            Measure::Cycles => Some((HARDWARE, 0)),       // PERF_COUNT_HW_CPU_CYCLES
            Measure::Instructions => Some((HARDWARE, 1)), // PERF_COUNT_HW_INSTRUCTIONS
        }
    }

    /// A count of the counter in the unit of the measure.
    fn scale(self, count: u64) -> f64 {
        match self {
            Measure::Time => count as f64,
            Measure::Cpu => count as f64 / 1e6,
            Measure::Cycles | Measure::Instructions => count as f64 / 1e6,
        }
    }
}

/// The measure used for one asked, and why it is another when it is:
/// under an emulator, the time on the wall; a counter that cannot be
/// opened here gives way to the processor time, then to the time on the
/// wall.
pub fn choose(asked: Measure, emulated: bool) -> (Measure, Option<String>) {
    if asked == Measure::Time {
        return (asked, None);
    }
    if emulated {
        let why = format!("{}: under an emulator the counters would count the emulator", asked.name());
        return (Measure::Time, Some(why));
    }
    let mut why = vec![];
    match probe(asked) {
        Ok(()) => return (asked, None),
        Err(e) => why.push(format!("{}: {e}", asked.name())),
    }
    if asked != Measure::Cpu {
        match probe(Measure::Cpu) {
            Ok(()) => return (Measure::Cpu, Some(why.join("; "))),
            Err(e) => why.push(format!("cpu: {e}")),
        }
    }
    (Measure::Time, Some(why.join("; ")))
}

/// Whether a counter can be opened and read here: `Err` says why not.
pub fn probe(m: Measure) -> Result<(), String> {
    let counter = sys::open(m)?;
    sys::read(&counter).map(|_| ())
}

/// The value of `/proc/sys/kernel/perf_event_paranoid`, when it can be read.
pub fn paranoid() -> Option<i32> {
    std::fs::read_to_string("/proc/sys/kernel/perf_event_paranoid").ok()?.trim().parse().ok()
}

/// Runs a program `runs` times and counts each run by a counter (not
/// [`Measure::Time`]): the counts in the unit of the measure, what the last
/// run wrote on its standard output (through the file `stdout`), and its
/// status. `command` makes the command of a run.
pub(crate) fn count_runs(
    command: impl Fn() -> Command,
    runs: usize,
    m: Measure,
    stdout: &Path,
) -> Result<crate::ir::Timed, String> {
    let mut timed = crate::ir::Timed { times: vec![], stdout: vec![], code: 0 };
    for _ in 0..runs.max(1) {
        let out = std::fs::File::create(stdout).map_err(|e| format!("cannot write {}: {e}", stdout.display()))?;
        let mut cmd = command();
        cmd.stdin(Stdio::null()).stdout(out).stderr(Stdio::null());
        let counter = sys::open(m)?;
        let status = cmd.spawn().and_then(|mut child| child.wait()).map_err(|e| e.to_string())?;
        let count = sys::read(&counter)?;
        drop(counter);
        timed.times.push(m.scale(count));
        timed.code = status.code().unwrap_or(-1) as i64;
        timed.stdout = std::fs::read(stdout).map_err(|e| format!("cannot read {}: {e}", stdout.display()))?;
    }
    Ok(timed)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64")
))]
mod sys {
    use super::Measure;
    use std::io::Read;
    use std::os::fd::{FromRawFd, OwnedFd};

    #[cfg(target_arch = "x86_64")]
    const PERF_EVENT_OPEN: std::ffi::c_long = 298;
    #[cfg(not(target_arch = "x86_64"))]
    const PERF_EVENT_OPEN: std::ffi::c_long = 241;

    unsafe extern "C" {
        fn syscall(number: std::ffi::c_long, ...) -> std::ffi::c_long;
    }

    /// The first 64 bytes of `struct perf_event_attr` (PERF_ATTR_SIZE_VER0).
    #[repr(C)]
    struct Attr {
        kind: u32,
        size: u32,
        config: u64,
        sample_period: u64,
        sample_type: u64,
        read_format: u64,
        flags: u64,
        wakeup_events: u32,
        bp_type: u32,
        config1: u64,
    }

    const INHERIT: u64 = 1 << 1;
    const EXCLUDE_KERNEL: u64 = 1 << 5;
    const EXCLUDE_HV: u64 = 1 << 6;
    const FD_CLOEXEC: std::ffi::c_long = 8;

    /// A counter of this thread and of the processes and threads it starts
    /// from now on, counting.
    pub fn open(m: Measure) -> Result<OwnedFd, String> {
        let (kind, config) = m.event().ok_or("the time on the wall is not a counter")?;
        let attr = Attr {
            kind,
            size: std::mem::size_of::<Attr>() as u32,
            config,
            sample_period: 0,
            sample_type: 0,
            read_format: 0,
            flags: INHERIT | EXCLUDE_KERNEL | EXCLUDE_HV,
            wakeup_events: 0,
            bp_type: 0,
            config1: 0,
        };
        // SAFETY: the kernel reads `size` bytes of `attr`, which lives
        // across the call; the other arguments are numbers (this thread,
        // any processor, no group).
        let fd = unsafe {
            syscall(
                PERF_EVENT_OPEN,
                &attr as *const Attr,
                0 as std::ffi::c_long,
                -1 as std::ffi::c_long,
                -1 as std::ffi::c_long,
                FD_CLOEXEC,
            )
        };
        if fd < 0 {
            let e = std::io::Error::last_os_error();
            let paranoid = super::paranoid().map_or(String::new(), |p| format!(", perf_event_paranoid {p}"));
            return Err(format!("perf_event_open: {e}{paranoid}"));
        }
        // SAFETY: the kernel gave this descriptor, which nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
    }

    /// The count of a counter.
    pub fn read(counter: &OwnedFd) -> Result<u64, String> {
        let mut bytes = [0u8; 8];
        let mut file = std::fs::File::from(counter.try_clone().map_err(|e| e.to_string())?);
        file.read_exact(&mut bytes).map_err(|e| format!("reading the counter: {e}"))?;
        Ok(u64::from_ne_bytes(bytes))
    }
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64")
)))]
mod sys {
    use super::Measure;

    pub struct Counter;

    pub fn open(_: Measure) -> Result<Counter, String> {
        Err("perf_event_open is read on Linux for x86-64, AArch64, RISC-V 64 and LoongArch64 only".into())
    }

    pub fn read(_: &Counter) -> Result<u64, String> {
        Err("no counter".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for m in [Measure::Time, Measure::Cpu, Measure::Cycles, Measure::Instructions] {
            assert_eq!(Measure::parse(m.name()), Some(m));
        }
        assert_eq!(Measure::parse("wall"), None);
    }

    /// A counter that opens is used; one that does not gives way to the
    /// processor time, then to the time on the wall, and says why. Under
    /// an emulator, the time on the wall.
    #[test]
    fn counters_when_available_and_the_fallback_otherwise() {
        for asked in [Measure::Cycles, Measure::Instructions, Measure::Cpu] {
            let (used, why) = choose(asked, false);
            match probe(asked) {
                Ok(()) => assert_eq!((used, why), (asked, None)),
                Err(e) => {
                    let why = why.expect("a fallback says why");
                    assert!(why.contains(asked.name()) && why.contains(&e), "{why}");
                    let expected =
                        if asked != Measure::Cpu && probe(Measure::Cpu).is_ok() { Measure::Cpu } else { Measure::Time };
                    assert_eq!(used, expected, "{why}");
                }
            }
            let (used, why) = choose(asked, true);
            assert_eq!(used, Measure::Time);
            assert!(why.unwrap().contains("emulator"));
        }
        assert_eq!(choose(Measure::Time, false), (Measure::Time, None));
    }

    /// A counter that opens counts a program: more for a longer one.
    #[test]
    fn a_counter_counts_the_program() {
        let dir = std::env::temp_dir().join(format!("ryvex-counters-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("stdout");
        for m in [Measure::Cpu, Measure::Instructions, Measure::Cycles] {
            if probe(m).is_err() {
                eprintln!("{}: not available here", m.name());
                continue;
            }
            let short = count_runs(|| Command::new("true"), 3, m, &out).unwrap();
            let long = count_runs(
                || {
                    let mut c = Command::new("sh");
                    c.args(["-c", "i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done; echo done"]);
                    c
                },
                3,
                m,
                &out,
            )
            .unwrap();
            assert_eq!((long.stdout.as_slice(), long.code), (&b"done\n"[..], 0));
            let median = |t: &crate::ir::Timed| crate::ir::median(t.times.clone());
            assert!(
                median(&short) > 0.0 && median(&long) > 2.0 * median(&short),
                "{}: {:?} {:?}",
                m.name(),
                short.times,
                long.times
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
