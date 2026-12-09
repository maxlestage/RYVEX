// The collections of the standard library of Kotlin, which are those of
// java.util under other names, and its own functions on them and on text.
fun main() {
    val list = mutableListOf(5, 3, 8, 1)
    list.add(7)
    list.removeAt(0)
    list.sort()
    println("$list ${list.size} ${list.first()} ${list.last()} ${list.indexOf(7)} ${3 in list}")
    val map = mutableMapOf("a" to 1, "b" to 2)
    map["c"] = 3
    map["a"] = map.getValue("a") + 10
    for ((k, v) in map) print("$k=$v ")
    println(map.keys.toString() + map.values + map.containsKey("z") + map["z"])
    val set = hashSetOf(3, 1, 3, 2)
    val sorted = sortedSetOf("q", "b", "m")
    println("${set.size} ${set.contains(2)} $sorted ${setOf(1, 2) + setOf(2, 3)}")
    val arr = IntArray(6) { it * it }
    val strs = arrayOf("x", "y")
    println(arr.joinToString() + " " + arr.sum() + " " + strs.joinToString("+") + " " + arr.sortedDescending().take(2))
    val deque = ArrayDeque<Int>()
    for (i in 0 until 6) if (i % 2 == 0) deque.addFirst(i) else deque.addLast(i)
    println("$deque ${deque.removeFirst()} ${deque.removeLast()}")
    val pairs = listOf(1 to "one", 2 to "two").toMap()
    println(pairs)
    val nested = listOf(listOf(1, 2), listOf(3), emptyList())
    println(nested.flatten().zip(listOf("a", "b", "c")).reversed())
    println(list.chunked(2).toString() + list.windowed(2).size + list.partition { it > 4 } + list.distinct().drop(1))
    val sb = StringBuilder()
    for ((i, v) in list.withIndex()) sb.append(i).append(':').append(v).append(' ')
    println(sb.toString().trim())
    println("a-b-c".split("-") + "x".repeat(3) + " pad".padStart(6, '*') + "Hello".lowercase() + "hello".replace("l", "L") + "abc".substring(1))
}
