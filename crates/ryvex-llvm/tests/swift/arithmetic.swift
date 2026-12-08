// Integers of every width, wrapping and checked operations, floats.
@inline(never) func opaque<T>(_ x: T) -> T { x }

let a = opaque(1_000_003)
let b = opaque(-97)
print(a + b, a - b, a * b, a / b, a % b)
print(a &+ Int.max, a &* a &* a &* a, Int.min &- 1)
print(a << 3, a >> 2, b >> 2, a & 0xff, a | 0x10, a ^ b, ~a)
print(UInt8(truncatingIfNeeded: a), Int16(truncatingIfNeeded: a), UInt32(a) &* 5_000, Int8(b))
print(a.multipliedReportingOverflow(by: Int.max), Int.max.addingReportingOverflow(1))
print(UInt64.max / 3, UInt64.max % 1_000, a.leadingZeroBitCount, a.nonzeroBitCount, a.trailingZeroBitCount)
print(abs(b), min(a, b), max(a, b), a.quotientAndRemainder(dividingBy: 7), b.magnitude, a.signum())

let x = opaque(2.5)
let y = opaque(-0.75)
print(x + y, x - y, x * y, x / y, x.squareRoot(), (x * x + y * y).squareRoot())
print(Int(x), Int(y), Double(a) / 3, Float(x) * 1.5, x.rounded(), y.rounded(.up), y.magnitude)
print(x > y, x == y, Double.nan == Double.nan, Double.infinity > x, (0.1 + 0.2) == 0.3)
print(Double(a).truncatingRemainder(dividingBy: 7.5), x.isNaN, (y / 0).isInfinite, Double.pi)

var gcd = (a: 1_071, b: 462)
while gcd.b != 0 { gcd = (gcd.b, gcd.a % gcd.b) }
print("gcd", gcd.a)

var collatz = opaque(27)
var steps = 0
while collatz != 1 {
    collatz = collatz % 2 == 0 ? collatz / 2 : 3 * collatz + 1
    steps += 1
}
print("collatz", steps)

var fib: (UInt64, UInt64) = (0, 1)
for _ in 0..<90 { fib = (fib.1, fib.0 + fib.1) }
print("fib", fib.0)
print(Int128(a) * Int128(a) * Int128(a) * Int128(a), UInt128.max / 7)
