// Functions as values: lambdas that capture, inline and extension
// functions, and those of the standard library that take one.
class Counter(private var n: Int = 0) {
    fun next(): Int = ++n
}

inline fun <T> twice(x: T, f: (T) -> T): T = f(f(x))

fun compose(f: (Int) -> Int, g: (Int) -> Int): (Int) -> Int = { g(f(it)) }

fun String.shout(): String = this.uppercase() + "!"

fun fib(n: Int): Long = if (n < 2) n.toLong() else fib(n - 1) + fib(n - 2)

tailrec fun gcd(a: Int, b: Int): Int = if (b == 0) a else gcd(b, a % b)

fun main() {
    val c = Counter()
    val nexts = List(5) { c.next() }
    println(nexts)
    var total = 0
    val add = { x: Int -> total += x }
    for (i in 1..10) add(i)
    println("total $total ${twice(3) { it * it }} ${compose({ it + 1 }, { it * 2 })(5)}")
    val fs = (1..3).map { k -> { x: Int -> x * k } }
    println(fs.map { it(10) })
    println("${"abc".shout()} ${fib(20)} ${gcd(84, 36)}")
    val words = listOf("pear", "apple", "fig", "banana", "kiwi")
    println(words.filter { it.length > 3 }.map { it.reversed() }.sortedBy { it.length })
    println(words.sortedWith(compareBy<String> { it.length }.thenByDescending { it }))
    println(words.fold(0) { acc, w -> acc + w.length })
    println(words.groupBy { it.length }.toSortedMap())
    println(words.associateWith { it.first() }.entries.joinToString { "${it.key}:${it.value}" })
    println((1..20).filter { it % 3 == 0 }.sum())
    println(words.maxByOrNull { it.length } + " " + words.any { it.startsWith("k") } + " " + words.all { it.length > 3 } + " " + words.count { 'a' in it })
    val run = Runnable { println("ran") }
    run.run()
    val seq = generateSequence(1) { it * 2 }.takeWhile { it < 100 }.toList()
    println(seq)
}
