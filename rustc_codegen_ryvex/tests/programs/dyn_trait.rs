//! Trait objects behind `Box<dyn Trait>`.
trait Shape {
    fn area(&self) -> f64;
    fn name(&self) -> String {
        String::from("shape")
    }
}

struct Circle(f64);
struct Rect {
    w: f64,
    h: f64,
}
struct Named {
    label: &'static str,
    sides: u32,
}

impl Shape for Circle {
    fn area(&self) -> f64 {
        3.0 * self.0 * self.0
    }
    fn name(&self) -> String {
        format!("circle r={}", self.0)
    }
}

impl Shape for Rect {
    fn area(&self) -> f64 {
        self.w * self.h
    }
}

impl Shape for Named {
    fn area(&self) -> f64 {
        self.sides as f64
    }
    fn name(&self) -> String {
        self.label.to_string()
    }
}

impl Drop for Named {
    fn drop(&mut self) {
        println!("dropping {}", self.label);
    }
}

fn total(shapes: &[Box<dyn Shape>]) -> f64 {
    shapes.iter().map(|s| s.area()).sum()
}

fn main() {
    let shapes: Vec<Box<dyn Shape>> = vec![
        Box::new(Circle(2.0)),
        Box::new(Rect { w: 3.0, h: 4.5 }),
        Box::new(Named { label: "hexagon", sides: 6 }),
    ];
    for s in &shapes {
        println!("{} -> {}", s.name(), s.area());
    }
    println!("total {}", total(&shapes));
    let f: Box<dyn Fn(i32) -> i32> = Box::new(|x| x * 10 + 1);
    println!("closure {}", f(4));
    let fs: Vec<Box<dyn Fn(i32) -> i32>> = vec![Box::new(|x| x + 1), Box::new(move |x| x * 2)];
    println!("{:?}", fs.iter().map(|f| f(7)).collect::<Vec<_>>());
    let d: &dyn std::fmt::Debug = &(1, "two", 3.0);
    println!("{:?}", d);
    drop(shapes);
    println!("done");
}
