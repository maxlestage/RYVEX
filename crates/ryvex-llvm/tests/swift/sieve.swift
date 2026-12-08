// A sieve of Eratosthenes: loops over an array.
@inline(never) func sieve(_ limit: Int) -> (count: Int, last: Int, sum: Int) {
    var composite = [Bool](repeating: false, count: limit + 1)
    var (count, last, sum) = (0, 0, 0)
    for n in 2...limit where !composite[n] {
        count += 1
        last = n
        sum &+= n
        var m = n * n
        while m <= limit {
            composite[m] = true
            m += n
        }
    }
    return (count, last, sum)
}

let limit = CommandLine.arguments.count > 1 ? Int(CommandLine.arguments[1]) ?? 0 : 2_000_000
var checksum = 0
for round in 0..<(CommandLine.arguments.count > 2 ? Int(CommandLine.arguments[2]) ?? 1 : 1) {
    let r = sieve(limit - round)
    checksum &+= r.count &+ r.last &+ r.sum
    if round == 0 { print(r.count, r.last, r.sum) }
}
print(checksum)
