struct Point { var x: Int; var y: Double }
@inline(never) func scaled(_ n: Int, by k: Double) -> Double {
    let half = n / 2
    let ok = n > 3
    var total = Double(half) * k
    if ok { total += 1 }
    return total
}
let p = Point(x: 9, y: 2.5)
print(scaled(p.x, by: p.y))
