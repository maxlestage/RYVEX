// Closures: captures, escaping, functions as values.
func makeCounter(step: Int) -> () -> Int {
    var n = 0
    return {
        n += step
        return n
    }
}

func makeAccumulators() -> (add: (Int) -> Void, total: () -> Int) {
    var sum = 0
    return ({ sum += $0 }, { sum })
}

@inline(never) func apply<T>(_ x: T, times: Int, _ f: (T) -> T) -> T {
    var v = x
    for _ in 0..<times { v = f(v) }
    return v
}

func compose<A, B, C>(_ f: @escaping (A) -> B, _ g: @escaping (B) -> C) -> (A) -> C { { g(f($0)) } }

final class Button {
    var handlers: [(String) -> Void] = []
    func onPress(_ h: @escaping (String) -> Void) { handlers.append(h) }
    func press(_ what: String) { handlers.forEach { $0(what) } }
}

let c = makeCounter(step: 3)
let d = makeCounter(step: 10)
print(c(), c(), d(), c(), d())
let acc = makeAccumulators()
(1...10).forEach(acc.add)
print(acc.total())
print(apply(1, times: 10) { $0 * 2 }, apply("a", times: 3) { $0 + $0 }, apply([1], times: 2) { $0 + $0.map { $0 + 1 } })
let inc = { (x: Int) in x + 1 }
let show = { (x: Int) in "<\(x)>" }
print(compose(inc, show)(41), compose(compose(inc, inc), show)(0), [1, 2, 3].map(compose(inc, show)))
var log: [String] = []
let button = Button()
button.onPress { log.append("first \($0)") }
button.onPress { [prefix = "second"] in log.append("\(prefix) \($0)") }
button.press("a")
button.press("b")
print(log)
var fns: [() -> Int] = []
for i in 1...3 { fns.append { i * i } }
print(fns.map { $0() }, [3, 1, 2].sorted { $0 > $1 }, [1, 2, 3, 4].reduce(into: [Int: Bool]()) { $0[$1] = $1 % 2 == 0 }.count)
func fib(_ n: Int) -> Int { n < 2 ? n : fib(n - 1) + fib(n - 2) }
let table = (0..<15).map(fib)
print(table, table.lazy.filter { $0 % 2 == 0 }.count)
func withDefer() -> [String] {
    var order: [String] = []
    do {
        defer { order.append("deferred") }
        order.append("body")
    }
    order.append("after")
    return order
}
print(withDefer())
