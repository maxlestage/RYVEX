import std/[tables, sequtils, strutils, algorithm, math, os, json]
type Shape = ref object of RootObj
type Circle = ref object of Shape
  r: float
type Sq = ref object of Shape
  s: float
method area(s: Shape): float {.base.} = 0
method area(s: Circle): float = PI * s.r * s.r
method area(s: Sq): float = s.s * s.s
proc fib(n: int): int = (if n < 2: n else: fib(n-1) + fib(n-2))
var t = initCountTable[string]()
for w in "the quick brown fox jumps over the lazy dog the end".split: t.inc w
echo sorted(toSeq(t.pairs))
let shapes = @[Shape(Circle(r: 1.5)), Sq(s: 2.0)]
echo shapes.mapIt(it.area.formatFloat(ffDecimal, 4))
echo fib(27)
try: discard parseInt("zz") except ValueError as e: echo "caught ", e.name
echo %*{"a": [1, 2.5, "x"], "b": nil}
var xs = toSeq(1..20).mapIt((it * 7919) mod 101); xs.sort(SortOrder.Descending); echo xs
iterator co(n: int): int {.closure.} = (for i in 1..n: yield i*i)
for x in co(5): stdout.write $x, " "
echo ""
