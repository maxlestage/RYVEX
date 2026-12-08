//! Five bodies under gravity, 5 million steps (floating point).
#[derive(Clone, Copy)]
struct Body {
    p: [f64; 3],
    v: [f64; 3],
    m: f64,
}

fn energy(b: &[Body]) -> f64 {
    let mut e = 0.0;
    for i in 0..b.len() {
        e += 0.5 * b[i].m * (b[i].v[0] * b[i].v[0] + b[i].v[1] * b[i].v[1] + b[i].v[2] * b[i].v[2]);
        for j in i + 1..b.len() {
            let d: Vec<f64> = (0..3).map(|k| b[i].p[k] - b[j].p[k]).collect();
            e -= b[i].m * b[j].m / (d[0] * d[0] + d[1] * d[1] + d[2] * d[2]).sqrt();
        }
    }
    e
}

fn main() {
    let pi = std::f64::consts::PI;
    let sm = 4.0 * pi * pi;
    let dy = 365.24;
    let mut b = [
        Body { p: [0.0; 3], v: [0.0; 3], m: sm },
        Body { p: [4.84, -1.16, -0.10], v: [1.66e-3 * dy, 7.70e-3 * dy, -6.90e-5 * dy], m: 9.55e-4 * sm },
        Body { p: [8.34, 4.12, -0.40], v: [-2.77e-3 * dy, 5.00e-3 * dy, 2.30e-5 * dy], m: 2.86e-4 * sm },
        Body { p: [12.89, -15.11, -0.22], v: [2.96e-3 * dy, 2.37e-3 * dy, -2.96e-5 * dy], m: 4.36e-5 * sm },
        Body { p: [15.38, -25.92, 0.18], v: [2.68e-3 * dy, 1.63e-3 * dy, -9.51e-5 * dy], m: 5.15e-5 * sm },
    ];
    println!("{:.9}", energy(&b));
    let dt = 0.01;
    for _ in 0..5_000_000 {
        for i in 0..5 {
            for j in i + 1..5 {
                let dx = b[i].p[0] - b[j].p[0];
                let dy = b[i].p[1] - b[j].p[1];
                let dz = b[i].p[2] - b[j].p[2];
                let d2 = dx * dx + dy * dy + dz * dz;
                let mag = dt / (d2 * d2.sqrt());
                let (mi, mj) = (b[i].m, b[j].m);
                b[i].v[0] -= dx * mj * mag;
                b[i].v[1] -= dy * mj * mag;
                b[i].v[2] -= dz * mj * mag;
                b[j].v[0] += dx * mi * mag;
                b[j].v[1] += dy * mi * mag;
                b[j].v[2] += dz * mi * mag;
            }
        }
        for x in b.iter_mut() {
            for k in 0..3 {
                x.p[k] += dt * x.v[k];
            }
        }
    }
    println!("{:.9}", energy(&b));
}
