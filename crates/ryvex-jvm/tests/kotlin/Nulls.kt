// Types that admit null and the checks the compiler adds; exceptions
// thrown, caught and left to end the program.
class Box(val value: String?)

class NotReady(message: String, val code: Int) : Exception(message)

fun length(s: String?): Int = s?.length ?: -1

fun parse(s: String): Int = try { s.toInt() } catch (e: NumberFormatException) { -1 } finally { print("[parsed $s] ") }

fun risky(n: Int): Int {
    if (n > 2) throw NotReady("too big: $n", n)
    require(n >= 0) { "negative: $n" }
    check(n != 1) { "one" }
    return n
}

lateinit var late: String

fun main() {
    println("${length("abc")} ${length(null)} ${Box(null).value?.length} ${Box("q").value!!.length}")
    try { println(Box(null).value!!.length) } catch (e: NullPointerException) { println("npe") }
    println("${parse("42")} ${parse("x")}")
    for (n in listOf(0, 1, 3, -1)) {
        try { println(risky(n)) }
        catch (e: NotReady) { println("not ready ${e.code}: ${e.message}") }
        catch (e: IllegalArgumentException) { println("argument: ${e.message}") }
        catch (e: IllegalStateException) { println("state: ${e.message}") }
    }
    try { println(late) } catch (e: UninitializedPropertyAccessException) { println(e.message) }
    late = "now"
    println(late)
    val any: Any = "text"
    try { println((any as Int) + 1) } catch (e: ClassCastException) { println("cast") }
    println((any as? Int) ?: "no int")
    val list = listOf(1, 2)
    try { println(list[5]) } catch (e: IndexOutOfBoundsException) { println("index") }
    try { println(emptyList<Int>().first()) } catch (e: NoSuchElementException) { println(e.message) }
    val r = runCatching { risky(7) }
    println("${r.isFailure} ${r.exceptionOrNull()?.message} ${runCatching { risky(2) }.getOrDefault(-5)}")
    val name: String? = if (list.size > 1) "n" else null
    name?.let { println("let $it") }
    println(name.orEmpty() + (null as String?).orEmpty().length + listOfNotNull(1, null, 3))
    error("the end")
}
