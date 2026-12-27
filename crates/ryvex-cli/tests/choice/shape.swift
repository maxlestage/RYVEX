enum Refused: Error { case negative(Int) }

struct Shape {
  let name: String
  let sides: Int
  func described() -> String { "\(name) has \(sides) sides" }
}

func checked(_ n: Int) throws -> Int {
  if n < 0 { throw Refused.negative(n) }
  return n * 2
}
