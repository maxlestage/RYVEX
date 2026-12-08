// Arrays, dictionaries and sets.
var arr = [5, 3, 9, 1, 7]
arr.sort()
arr.append(contentsOf: [4, 4])
arr.insert(100, at: 2)
arr.remove(at: 0)
print(arr, arr.count, arr.first ?? -1, arr.last ?? -1, arr.contains(9), arr.firstIndex(of: 4) ?? -1)
print(arr.reduce(0, +), arr.map { $0 * $0 }.filter { $0 % 2 == 1 }, arr.sorted(by: >), arr.reversed().prefix(3).map { $0 })
print(arr.min() ?? 0, arr.max() ?? 0, arr[1...3], Array(arr.dropLast(2)), arr.allSatisfy { $0 > 0 })
var grid = [[Int]](repeating: [Int](repeating: 0, count: 4), count: 3)
for r in 0..<3 { for c in 0..<4 { grid[r][c] = r * c } }
print(grid, grid.flatMap { $0 }.reduce(0, +), grid.map { $0.reduce(0, +) })
print(zip(arr, ["a", "b", "c"]).map { "\($0)\($1)" }, Array(arr.enumerated().filter { $0.offset % 2 == 0 }.map { $0.element }))
print(stride(from: 10, through: 0, by: -3).map { $0 }, (1...4).map { Double($0) / 2 }, Array(repeating: "x", count: 3))

var counts: [String: Int] = [:]
for w in "a b a c b a d".split(separator: " ") { counts[String(w), default: 0] += 1 }
for k in counts.keys.sorted() { print(k, counts[k]!, terminator: "; ") }
print()
counts["z"] = 26
counts["a"] = nil
print(counts.count, counts["b"] ?? 0, counts["nope"] as Any, counts.values.sorted(), counts.updateValue(7, forKey: "c") ?? -1)
let squares = Dictionary(uniqueKeysWithValues: (1...5).map { ($0, $0 * $0) })
print(squares.sorted { $0.key < $1.key }.map { "\($0.key):\($0.value)" }.joined(separator: ","))
let grouped = Dictionary(grouping: 1...10) { $0 % 3 }
print(grouped.keys.sorted().map { (grouped[$0] ?? []).count }, squares.filter { $0.value > 8 }.count, squares.mapValues { $0 + 1 }[3] ?? 0)

var set: Set<Int> = [3, 1, 4, 1, 5, 9, 2, 6]
set.insert(10)
set.remove(4)
let other: Set<Int> = [1, 2, 3, 40]
print(set.sorted(), set.contains(9), set.union(other).count, set.intersection(other).sorted(), set.subtracting(other).sorted())
var big: [Int: Int] = [:]
for i in 0..<20_000 { big[i &* 7919 % 10_007, default: 0] += i }
print(big.count, big[0] ?? -1, big.values.reduce(0, &+))
var sorted = (0..<5_000).map { ($0 &* 7919) % 5_003 }
sorted.sort()
print(sorted[0], sorted[2_500], sorted[4_999], sorted == sorted.sorted())
