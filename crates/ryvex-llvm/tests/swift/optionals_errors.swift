// Optionals and errors: throwing functions, catching, rethrowing, Result.
struct Person {
    var name: String
    var friend: [Person] = []
    var age: Int?
}

enum MathError: Error, Equatable {
    case divideByZero
    case negative(Int)
    case tooLarge(limit: Int, got: Int)
}

struct ParseError: Error, CustomStringConvertible {
    let text: String
    let position: Int
    var description: String { "cannot parse \"\(text)\" at \(position)" }
}

func divide(_ a: Int, _ b: Int) throws -> Int {
    if b == 0 { throw MathError.divideByZero }
    if a < 0 { throw MathError.negative(a) }
    if a > 1_000 { throw MathError.tooLarge(limit: 1_000, got: a) }
    return a / b
}

func parse(_ s: String) throws -> [Int] {
    var out: [Int] = []
    for (i, part) in s.split(separator: ",").enumerated() {
        guard let n = Int(part) else { throw ParseError(text: String(part), position: i) }
        out.append(n)
    }
    return out
}

@inline(never) func sumOfQuotients(_ s: String, by d: Int) throws -> Int {
    var total = 0
    for n in try parse(s) { total += try divide(n, d) }
    return total
}

func twice<T>(_ f: () throws -> T) rethrows -> (T, T) { (try f(), try f()) }

final class Resource {
    let name: String
    init(name: String) throws {
        if name.isEmpty { throw ParseError(text: name, position: -1) }
        self.name = name
        print("open", name)
    }
    deinit { print("close", name) }
}

let ann = Person(name: "Ann", friend: [Person(name: "Bob", age: 31)], age: nil)
print(ann.age ?? -1, ann.friend.first?.age ?? -1, ann.friend.first?.friend.first?.name ?? "nobody")
print(ann.age.map { $0 + 1 } as Any, ann.friend.first.flatMap { $0.age }.map { $0 * 2 } as Any, Int("42")! + 1)
let opt: Int? = Int("42")
if let v = opt, let w = Int("x") ?? Optional(1), v > w { print("both", v + w) }
guard let unwrapped = opt else { fatalError("not here") }
print(unwrapped, opt == 42, opt != nil, [Int?](arrayLiteral: 1, nil, 3).compactMap { $0 }, Optional<String>.none ?? "default")
var nested: Int?? = .some(nil)
print(nested == nil, nested as Any, (nested ?? 5) as Any)
nested = 7
print(nested!!)

for (a, b) in [(7, 2), (1, 0), (-3, 1), (5_000, 5)] {
    do {
        print(try divide(a, b))
    } catch MathError.divideByZero {
        print("divide by zero")
    } catch let MathError.tooLarge(limit, got) {
        print("too large:", got, ">", limit)
    } catch {
        print("error: \(error)", error is MathError, (error as? MathError) == .negative(-3))
    }
}
for s in ["10,20,30", "10,x,30", "10,-5", ""] {
    do {
        print(try sumOfQuotients(s, by: 5))
    } catch let e as ParseError {
        print(e)
    } catch {
        print("other error:", error)
    }
}
print((try? divide(9, 3)) as Any, (try? divide(9, 0)) as Any, try! divide(8, 2))
print((try? twice { try divide(6, 3) }) as Any, (try? twice { try divide(6, 0) }) as Any, twice { "plain" })
let results: [Result<Int, MathError>] = [.success(3), .failure(.divideByZero), Result { try divide(4, 2) }.mapError { $0 as! MathError }]
for r in results {
    switch r {
    case .success(let v): print("ok", v, terminator: "; ")
    case .failure(let e): print("failed", e, terminator: "; ")
    }
}
print()
do {
    let r = try Resource(name: "file")
    _ = try Resource(name: "")
    print("not reached", r.name)
} catch {
    print("caught:", error)
}
