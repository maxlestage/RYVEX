let square = Shape(name: "square", sides: 4)
print(square.described(), String(reflecting: square))
for n in [3, -1] {
  do {
    print(try checked(n))
  } catch Refused.negative(let value) {
    print("refused \(value)")
  } catch {
    print("another error")
  }
}
print([3, 1, 2].sorted().map { "\($0 * $0)" }.joined(separator: " "))
