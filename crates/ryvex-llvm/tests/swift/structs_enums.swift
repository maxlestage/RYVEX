// Structures, enumerations with payloads, pattern matching.
struct Point: Equatable, Hashable {
    var x: Double
    var y: Double
    static let zero = Point(x: 0, y: 0)
    func distance(to p: Point) -> Double { ((x - p.x) * (x - p.x) + (y - p.y) * (y - p.y)).squareRoot() }
    mutating func move(dx: Double, dy: Double) {
        x += dx
        y += dy
    }
    static func + (a: Point, b: Point) -> Point { Point(x: a.x + b.x, y: a.y + b.y) }
}

struct Big {
    var a = 1, b = 2, c = 3, d = 4, e = 5
    var name = "big"
    var points: [Point] = []
    var total: Int { a + b + c + d + e + points.count }
}

enum Shape {
    case circle(radius: Double)
    case rect(width: Double, height: Double)
    case polygon([Point])
    case empty

    var area: Double {
        switch self {
        case .circle(let r): return 3.25 * r * r
        case .rect(let w, let h): return w * h
        case .polygon(let ps):
            var sum = 0.0
            for i in ps.indices {
                let (p, q) = (ps[i], ps[(i + 1) % ps.count])
                sum += p.x * q.y - q.x * p.y
            }
            return abs(sum) / 2
        case .empty: return 0
        }
    }
}

indirect enum Expr {
    case num(Int)
    case add(Expr, Expr)
    case mul(Expr, Expr)
    case neg(Expr)
    case named(String)
}

func eval(_ e: Expr, _ env: [String: Int]) -> Int {
    switch e {
    case .num(let n): return n
    case .add(let a, let b): return eval(a, env) + eval(b, env)
    case .mul(let a, let b): return eval(a, env) * eval(b, env)
    case .neg(let a): return -eval(a, env)
    case .named(let s): return env[s] ?? 0
    }
}

func show(_ e: Expr) -> String {
    switch e {
    case .num(let n): return "\(n)"
    case .add(let a, let b): return "(\(show(a)) + \(show(b)))"
    case .mul(let a, let b): return "\(show(a)) * \(show(b))"
    case .neg(let a): return "-\(show(a))"
    case .named(let s): return s
    }
}

enum Suit: Int, CaseIterable, Comparable {
    case clubs = 1, diamonds, hearts, spades
    static func < (a: Suit, b: Suit) -> Bool { a.rawValue < b.rawValue }
}

var p = Point(x: 1, y: 2)
p.move(dx: 2, dy: 2)
let q = p + Point(x: 1, y: 1)
print(p, q, p == q, p.distance(to: .zero), Set([p, q, p]).count)
var big = Big()
big.points = [p, q]
var copy = big
copy.name = "copy"
copy.points.append(.zero)
print(big.total, copy.total, big.name, copy.name, MemoryLayout<Big>.size, MemoryLayout<Point>.stride)
let shapes: [Shape] = [.circle(radius: 2), .rect(width: 3, height: 4), .polygon([.zero, Point(x: 4, y: 0), Point(x: 0, y: 3)]), .empty]
for s in shapes { print(s.area, terminator: " ") }
print()
print(shapes[1], shapes[3])
let e = Expr.add(.num(2), .mul(.named("x"), .neg(.add(.num(4), .named("y")))))
print(show(e), "=", eval(e, ["x": 3, "y": -9]))
print(Suit.allCases.map { $0.rawValue }, Suit(rawValue: 3) ?? .clubs, Suit(rawValue: 9) as Any, Suit.hearts < .spades, Suit.allCases.max() ?? .clubs)
let pair: (Int, String)? = (4, "four")
if case let (n, name)? = pair, n > 3 { print("matched", n, name) }
for case .rect(let w, _) in shapes { print("a rect of width", w) }
switch (p.x, p.y) {
case (0, 0): print("origin")
case (let x, 4) where x > 2: print("on y = 4 at", x)
default: print("elsewhere")
}
