//! Coroutines: `async` functions driven by a minimal executor, and
//! iterator state machines.
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();
    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

async fn add_slowly(a: u32, b: u32) -> u32 {
    YieldOnce(false).await;
    a + b
}

async fn work(name: &str) -> String {
    let mut total = 0;
    for i in 0..5 {
        total = add_slowly(total, i).await;
    }
    let boxed: std::pin::Pin<Box<dyn Future<Output = u32>>> = Box::pin(add_slowly(total, 100));
    format!("{name}: {}", boxed.await)
}

fn block_on<F: Future>(f: F) -> (F::Output, u32) {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    let mut polls = 0;
    loop {
        polls += 1;
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return (v, polls);
        }
    }
}

fn main() {
    let (s, polls) = block_on(work("job"));
    println!("{s} after {polls} polls");
    let (v, _) = block_on(async {
        let a = add_slowly(1, 2);
        let b = add_slowly(3, 4);
        a.await * b.await
    });
    println!("{v}");
}
