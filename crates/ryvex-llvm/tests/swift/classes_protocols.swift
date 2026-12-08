// Classes with inheritance (vtables), protocols (witness tables),
// existentials and dynamic casts.
protocol Shape {
    var name: String { get }
    func area() -> Double
}

extension Shape {
    func describe() -> String { "\(name) of area \(area())" }
}

protocol Scalable {
    mutating func scale(by k: Double)
}

struct Rect: Shape, Scalable {
    var w: Double
    var h: Double
    var name: String { "rect" }
    func area() -> Double { w * h }
    mutating func scale(by k: Double) {
        w *= k
        h *= k
    }
}

final class Circle: Shape, CustomStringConvertible {
    let r: Double
    init(r: Double) { self.r = r }
    var name: String { "circle" }
    func area() -> Double { 3.25 * r * r }
    var description: String { "Circle(r: \(r))" }
    func describe() -> String { "a round \(name)" }
}

class Animal {
    let name: String
    private(set) var energy = 10
    static var made = 0
    init(name: String) {
        self.name = name
        Animal.made += 1
    }
    func sound() -> String { "..." }
    func describe() -> String { "\(name) says \(sound())" }
    func run() { energy -= 3 }
    deinit { print("bye", name) }
}

class Dog: Animal {
    var tricks: [String] = []
    override func sound() -> String { "Woof" }
    override func run() {
        super.run()
        tricks.append("run")
    }
}

final class Puppy: Dog {
    override func sound() -> String { super.sound().lowercased() + "!" }
    override func describe() -> String { "little " + super.describe() }
}

class Cat: Animal {
    override func sound() -> String { "Meow" }
}

class Node<T> {
    var value: T
    var next: Node<T>?
    weak var previous: Node<T>?
    init(_ value: T) { self.value = value }
}

@inline(never) func total(_ shapes: [any Shape]) -> Double { shapes.reduce(0) { $0 + $1.area() } }
@inline(never) func largest<S: Shape>(_ shapes: [S]) -> S? { shapes.max { $0.area() < $1.area() } }

var rect = Rect(w: 2, h: 3)
rect.scale(by: 2)
let shapes: [any Shape] = [rect, Circle(r: 1), Rect(w: 1, h: 1)]
for s in shapes { print(s.describe()) }
print(total(shapes), largest([Rect(w: 1, h: 2), Rect(w: 3, h: 1)])?.area() ?? 0)
print(Circle(r: 2.5), rect, Circle(r: 2).describe())

do {
    let animals: [Animal] = [Dog(name: "Rex"), Cat(name: "Tom"), Puppy(name: "Bit"), Animal(name: "It")]
    for a in animals {
        a.run()
        print(a.describe(), a.energy, a is Dog, type(of: a))
        if let d = a as? Dog { print("  tricks:", d.tricks) }
    }
    print(Animal.made, animals.compactMap { $0 as? Cat }.count)
}

let values: [Any] = [1, "two", 3.0, rect, Circle(r: 1), [1, 2], Optional<Int>.none as Any]
for v in values {
    switch v {
    case let i as Int: print("int", i)
    case let s as String: print("string", s)
    case let s as any Shape: print("shape", s.name)
    case let d as CustomStringConvertible: print("described", d.description)
    default: print("other", v)
    }
}
if let scalable = values[3] as? any Scalable { print("scalable", type(of: scalable)) }

let first = Node(1)
let second = Node(2)
first.next = second
second.previous = first
var node: Node<Int>? = first
while let n = node {
    print(n.value, n.previous?.value ?? 0, terminator: " ")
    node = n.next
}
print(first === second.previous, ObjectIdentifier(first) == ObjectIdentifier(second))
