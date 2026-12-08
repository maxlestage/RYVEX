//! `Rc`, `RefCell`, `Cell`, `Box` and drop order.
use std::cell::{Cell, RefCell};
use std::rc::Rc;

struct Noisy(&'static str);

impl Drop for Noisy {
    fn drop(&mut self) {
        println!("drop {}", self.0);
    }
}

#[derive(Debug)]
struct Node {
    val: i32,
    children: Vec<Rc<RefCell<Node>>>,
}

fn sum(n: &Rc<RefCell<Node>>) -> i32 {
    let n = n.borrow();
    n.val + n.children.iter().map(sum).sum::<i32>()
}

fn main() {
    let shared = Rc::new(RefCell::new(vec![1, 2, 3]));
    let other = Rc::clone(&shared);
    other.borrow_mut().push(4);
    println!("{:?} count={}", shared.borrow(), Rc::strong_count(&shared));
    let leaf = Rc::new(RefCell::new(Node { val: 3, children: vec![] }));
    let root = Rc::new(RefCell::new(Node { val: 10, children: vec![leaf.clone()] }));
    leaf.borrow_mut().val = 5;
    println!("sum={}", sum(&root));
    let c = Cell::new(7);
    c.set(c.get() * 6);
    println!("cell {}", c.get());
    {
        let _a = Noisy("a");
        let b = Box::new(Noisy("b"));
        let _c = Noisy("c");
        drop(b);
        println!("end of scope");
    }
    let v = vec![Noisy("v1"), Noisy("v2")];
    let moved = v;
    println!("{}", moved.len());
    let r = Rc::new(Noisy("rc"));
    let r2 = r.clone();
    drop(r);
    println!("still alive");
    drop(r2);
    let opt: Option<Box<i32>> = Some(Box::new(9));
    if let Some(b) = opt {
        println!("boxed {}", *b + 1);
    }
    let weak = {
        let strong = Rc::new(5);
        let w = Rc::downgrade(&strong);
        println!("upgrade {:?}", w.upgrade());
        w
    };
    println!("upgrade after {:?}", weak.upgrade());
}
