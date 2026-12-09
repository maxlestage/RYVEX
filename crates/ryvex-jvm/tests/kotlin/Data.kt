// Data classes, sealed classes, objects and enums, and `when` over each.
data class Point(val x: Int, val y: Int) {
    operator fun plus(o: Point) = Point(x + o.x, y + o.y)
}

data class Person(val name: String, val age: Int, val tags: List<String> = emptyList())

sealed class Shape
class Circle(val r: Double) : Shape()
class Rect(val w: Double, val h: Double) : Shape()
object Unit0 : Shape()

enum class Color(val code: Int) { RED(1), GREEN(2), BLUE(4) }

fun area(s: Shape): Double = when (s) {
    is Circle -> 3.0 * s.r * s.r
    is Rect -> s.w * s.h
    Unit0 -> 1.0
}

fun describe(x: Any?): String = when (x) {
    null -> "nothing"
    is Int -> if (x in 1..9) "digit $x" else "int $x"
    is String -> "text of ${x.length}"
    is Point -> "point ${x.x}/${x.y}"
    else -> "other"
}

fun main() {
    val p = Point(1, 2)
    val q = p.copy(y = 5)
    println("$p $q ${p + q} ${p == Point(1, 2)} ${p.hashCode() == Point(1, 2).hashCode()} ${p === q}")
    val (a, b) = q
    println("a=$a b=$b")
    val ann = Person("Ann", 30, listOf("x", "y"))
    println(ann)
    println(ann.copy(name = "Bob"))
    println("${area(Circle(2.0))} ${area(Rect(2.0, 3.5))} ${area(Unit0)}")
    println(listOf(null, 5, 12, "abc", p, 2.5).map { describe(it) })
    for (c in Color.values()) print("${c.name}=${c.code}/${c.ordinal} ")
    println(Color.valueOf("GREEN"))
    val w = when (Color.BLUE) { Color.RED -> "r"; Color.GREEN -> "g"; Color.BLUE -> "b" }
    println(w)
}
