//! `Option` and `Result` combinators and `?`.
use std::num::ParseIntError;

fn parse_sum(a: &str, b: &str) -> Result<i64, ParseIntError> {
    let x: i64 = a.parse()?;
    let y: i64 = b.parse()?;
    Ok(x + y)
}

fn checked_chain(x: u32) -> Option<u32> {
    x.checked_mul(1000)?.checked_add(7)?.checked_sub(3)
}

#[derive(Debug)]
enum MyErr {
    Neg(i32),
    Big,
}

fn validate(x: i32) -> Result<i32, MyErr> {
    if x < 0 {
        Err(MyErr::Neg(x))
    } else if x > 100 {
        Err(MyErr::Big)
    } else {
        Ok(x * 2)
    }
}

fn main() {
    println!("{:?}", parse_sum("12", "30"));
    println!("{:?}", parse_sum("12", "x").is_err());
    println!("{:?} {:?}", checked_chain(5), checked_chain(u32::MAX / 10));
    let v: Option<i32> = Some(4);
    println!("{:?}", v.map(|x| x * x).filter(|x| *x > 10).unwrap_or(0));
    println!("{:?}", None::<i32>.or(Some(9)).and_then(|x| if x > 5 { Some(x + 1) } else { None }));
    for x in [-5, 50, 500] {
        match validate(x) {
            Ok(v) => println!("ok {v}"),
            Err(e) => println!("err {e:?}"),
        }
    }
    let all: Result<Vec<i32>, MyErr> = [1, 2, 3].into_iter().map(validate).collect();
    println!("{:?}", all);
    let bad: Result<Vec<i32>, MyErr> = [1, -2, 3].into_iter().map(validate).collect();
    println!("{:?}", bad);
    let r: Result<u8, String> = Err("nope".into());
    println!("{}", r.clone().unwrap_or_default());
    println!("{:?}", r.map_err(|e| e.len()).ok());
    let names = ["a", "bb", "ccc"];
    println!("{:?}", names.iter().position(|n| n.len() == 2));
    println!("{:?}", names.iter().find(|n| n.starts_with('z')));
    let o: Option<&str> = names.get(1).copied();
    if let Some(n) = o {
        println!("got {n}");
    }
    std::process::exit(validate(21).unwrap_or(0));
}
