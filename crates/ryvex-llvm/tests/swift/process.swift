// The arguments of the process, its standard input, its exit code.
#if canImport(Glibc)
    import Glibc
#endif

let args = CommandLine.arguments.dropFirst()
print("arguments:", Array(args))
var lines = 0
var total = 0
var longest = ""
while let line = readLine() {
    lines += 1
    total += line.split(separator: " ").compactMap { Int($0) }.reduce(0, +)
    if line.count > longest.count { longest = line }
}
print("lines:", lines, "total:", total, "longest:", longest)
var standardError = FileHandleOutput()
struct FileHandleOutput: TextOutputStream {
    mutating func write(_ string: String) { fputs(string, stderr) }
}
print("to the standard error", to: &standardError)
switch args.first {
case "fail": exit(3)
case "trap":
    let empty: [Int] = []
    print(empty[args.count])
default: break
}
