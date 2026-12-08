//! Assorted standard library services: processes, environment, time,
//! large sorts, `Cow`, `Rc<str>`, error trait objects, `char` tables.
use std::borrow::Cow;
use std::error::Error;
use std::fmt;
use std::process::Command;
use std::rc::Rc;
use std::time::{Duration, Instant};

#[derive(Debug)]
struct AppError {
    code: u8,
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "application error {}", self.code)
    }
}

impl Error for AppError {}

fn may_fail(n: u8) -> Result<u8, Box<dyn Error>> {
    if n > 3 {
        return Err(Box::new(AppError { code: n }));
    }
    let parsed: u8 = format!("{}", n * 10).parse()?;
    Ok(parsed)
}

fn normalize(s: &str) -> Cow<'_, str> {
    if s.contains(' ') { Cow::Owned(s.replace(' ', "_")) } else { Cow::Borrowed(s) }
}

fn lcg(seed: &mut u64) -> u64 {
    *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    *seed >> 33
}

fn main() {
    let out = Command::new("echo").arg("from").arg("child").output().unwrap();
    print!("child said: {}", String::from_utf8_lossy(&out.stdout));
    println!("status ok: {}", out.status.success());
    let status = Command::new("sh").args(["-c", "exit 3"]).status().unwrap();
    println!("exit code {:?}", status.code());
    unsafe { std::env::set_var("RYVEX_TEST_VAR", "value 1") };
    println!("{:?} {:?}", std::env::var("RYVEX_TEST_VAR"), std::env::var("RYVEX_SURELY_UNSET").is_err());
    let start = Instant::now();
    std::thread::sleep(Duration::from_millis(5));
    println!("slept enough: {}", start.elapsed() >= Duration::from_millis(5));
    println!("{:?}", Duration::from_micros(1_500_250));
    let mut seed = 42;
    let mut big: Vec<u64> = (0..20000).map(|_| lcg(&mut seed) % 100000).collect();
    let mut copy = big.clone();
    big.sort();
    copy.sort_unstable_by(|a, b| b.cmp(a));
    copy.reverse();
    println!("sorted equal: {} min={} max={} median={}", big == copy, big[0], big[big.len() - 1], big[big.len() / 2]);
    let mut strs: Vec<String> = (0..500).map(|i| format!("item{}", lcg(&mut seed) % 1000 + i)).collect();
    strs.sort();
    println!("{} {} {}", strs[0], strs[250], strs[499]);
    for n in [2, 5] {
        match may_fail(n) {
            Ok(v) => println!("ok {v}"),
            Err(e) => println!("error: {e} / {e:?}"),
        }
    }
    println!("{} {}", normalize("a b c"), normalize("abc"));
    let r: Rc<str> = Rc::from("shared text");
    let r2 = Rc::clone(&r);
    println!("{} {}", r2.to_uppercase(), Rc::strong_count(&r));
    let s: String = ('a'..='z').filter(|c| "aeiou".contains(*c)).collect();
    println!("{s} {}", ('α'..='ε').collect::<String>());
    println!("{:?} {:?} {:e}", 1.0f32 / 3.0, -0.0f64, 6.02214076e23f64);
    println!("{:8.3}|{:<8.2}|{:+.1}|{:08.2}", 3.14159, 2.5f32, 7.0, -1.5);
    let opt_sum: Option<i32> = ["1", "2", "3"].iter().map(|s| s.parse::<i32>().ok()).sum();
    println!("{:?}", opt_sum);
}
