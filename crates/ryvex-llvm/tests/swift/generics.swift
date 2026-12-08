// Generic functions and types, constraints, associated types.
func largest<T: Comparable>(_ xs: [T]) -> T? {
    guard var best = xs.first else { return nil }
    for x in xs where x > best { best = x }
    return best
}

// Never specialized: its values have a size known only when the program runs.
@_semantics("optimize.sil.specialize.generic.never")
func median<T: Comparable>(_ xs: [T]) -> T? {
    var sorted = xs
    sorted.sort()
    var middle: T? = nil
    for (i, x) in sorted.enumerated() where i == sorted.count / 2 { middle = x }
    return middle
}

@inline(never) func swapped<A, B>(_ p: (A, B)) -> (B, A) { (p.1, p.0) }

struct Stack<T> {
    private var items: [T] = []
    var count: Int { items.count }
    mutating func push(_ x: T) { items.append(x) }
    mutating func pop() -> T? { items.popLast() }
    func map<U>(_ f: (T) -> U) -> Stack<U> {
        var s = Stack<U>()
        for x in items { s.push(f(x)) }
        return s
    }
}

extension Stack: CustomStringConvertible where T: CustomStringConvertible {
    var description: String { "Stack(" + items.map { $0.description }.joined(separator: ", ") + ")" }
}

protocol Container {
    associatedtype Item
    var size: Int { get }
    subscript(i: Int) -> Item { get }
}

struct Ring<T>: Container {
    var storage: [T]
    var size: Int { storage.count }
    subscript(i: Int) -> T { storage[((i % size) + size) % size] }
}

struct Countdown: Sequence, IteratorProtocol {
    var n: Int
    mutating func next() -> Int? {
        guard n > 0 else { return nil }
        n -= 1
        return n + 1
    }
}

@inline(never) func sum<C: Container>(_ c: C, rounds: Int) -> C.Item where C.Item: AdditiveArithmetic {
    var total = C.Item.zero
    for i in 0..<(c.size * rounds) { total += c[i] }
    return total
}

@inline(never) func describe<T>(_ x: T) -> String { "\(type(of: x)): \(x)" }

func memoize<K: Hashable, V>(_ f: @escaping (K) -> V) -> (K) -> V {
    var cache: [K: V] = [:]
    return { k in
        if let v = cache[k] { return v }
        let v = f(k)
        cache[k] = v
        return v
    }
}

struct Pair<A: Hashable, B: Hashable>: Hashable {
    let a: A
    let b: B
}

print(largest([3, 8, 2]) ?? -1, largest(["pear", "apple"]) ?? "", largest([2.5, -1]) ?? 0, largest([Int]()) as Any)
print(swapped((1, "one")), swapped((2.5, [1, 2])))
print(median([5, 1, 4]) ?? -1, median(["b", "c", "a", "d"]) ?? "", median([Double]()) as Any, median([[1].count]) ?? 0)
var st = Stack<Int>()
for i in 1...4 { st.push(i * i) }
print(st, st.map { "n\($0)" }, st.pop() ?? -1, st.count)
print(sum(Ring(storage: [1, 2, 3]), rounds: 3), sum(Ring(storage: [0.5, 0.25]), rounds: 2), Ring(storage: ["a", "b"])[-1])
print(Array(Countdown(n: 4)), Countdown(n: 3).reduce(0, +), Countdown(n: 5).filter { $0 % 2 == 1 })
print(describe(1), describe("s"), describe([1.5]), describe(Optional(3)), describe((1, "x")))
var calls = 0
let slow = memoize { (n: Int) -> Int in
    calls += 1
    return n * n
}
print(slow(4), slow(4), slow(5), calls)
let pairs: Set = [Pair(a: 1, b: "x"), Pair(a: 1, b: "x"), Pair(a: 2, b: "y")]
print(pairs.count, pairs.contains(Pair(a: 2, b: "y")), MemoryLayout<Pair<Int8, Int8>>.size)
print([1, 2, 3].lazy.map { $0 * 2 }.filter { $0 > 2 }.reduce(0, +), zip(1...3, "abc").map { "\($0)\($1)" }.joined())
