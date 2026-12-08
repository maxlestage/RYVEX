// Strings: Unicode, views, searching, building, conversions.
let s = "héllo wörld, 你好 🌍"
print(s.count, s.utf8.count, s.unicodeScalars.count, s.utf16.count)
print(s.uppercased(), s.lowercased(), s.hasPrefix("hé"), s.hasSuffix("🌍"), s.contains("wör"))
print(s.split(separator: " ").map { String($0.reversed()) })
print(String(s.prefix(5)), String(s.suffix(4)), String(s.dropFirst(6).prefix(5)))
if let i = s.firstIndex(of: ",") {
    print(s[..<i], "|", s[s.index(after: i)...])
}
var built = ""
for i in 1...5 {
    built += String(i)
    built.append(i % 2 == 0 ? "," : ";")
}
print(built, built.isEmpty, built.replacingOccurrences(of: ";", with: "+"))
print(String(255, radix: 16), String(255, radix: 2), Int("ff", radix: 16) ?? -1, Int("12x") as Any, Double("2.5e3") ?? 0)
print("interpolated \(1 + 2) \(3.5) \(true) \("nested \(["a", "b"])")")
print("apple" < "banana", "Zebra" < "apple", "a" == "a", ["pear", "Apple", "fig"].sorted())
let words = "the quick brown fox jumps over the lazy dog".split(separator: " ")
print(words.map { $0.count }, words.joined(separator: "-"), words.max { $0.count < $1.count } ?? "")
let chars = Array("mississippi")
print(Set(chars).sorted(), chars.filter { $0 == "s" }.count, String(chars.reversed()))
print(Character("a").asciiValue ?? 0, Character("é").isLetter, Character("7").wholeNumberValue ?? -1, "\u{1F600}".unicodeScalars.first!.value)
print(String(repeating: "ab", count: 3), "trim me".padding, "x".utf8.first!)

extension String {
    var padding: String { "[" + self + "]" }
    func replacingOccurrences(of a: Character, with b: Character) -> String {
        String(map { $0 == a ? b : $0 })
    }
}
