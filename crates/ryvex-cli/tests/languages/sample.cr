abstract class Shape; abstract def area : Float64; end
class Circle < Shape; def initialize(@r : Float64); end; def area : Float64; Math::PI * @r * @r; end; end
class Sq < Shape; def initialize(@s : Float64); end; def area : Float64; @s * @s; end; end
def fib(n : Int32) : Int32; n < 2 ? n : fib(n - 1) + fib(n - 2); end
[Circle.new(1.5), Sq.new(2.0)].each { |s| puts s.area.round(4) }
puts fib(27)
h = Hash(String, Int32).new(0)
"the quick the lazy the end".split.each { |w| h[w] += 1 }
puts h
begin
  raise ArgumentError.new("bad")
rescue e : ArgumentError
  puts "caught #{e.message}"
ensure
  puts "ensured"
end
ch = Channel(Int32).new
5.times { |i| spawn { ch.send i * i } }
puts (0...5).map { ch.receive }.sum
puts (1..20).map { |i| (i * 7919) % 101 }.sort { |a, b| b <=> a }.join(",")
puts [1, 2.5, "x", nil].map(&.class).join(" ")
puts "%.3f %05d %s" % {3.14159, 42, :sym}
puts 2_i64 ** 40, UInt8::MAX &+ 1, "é".bytes
