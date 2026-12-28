public interface Shape : Object { public abstract double area(); }
public class Circle : Object, Shape { public double r { get; set; } public Circle(double r) { this.r = r; } public double area() { return Math.PI * r * r; } }
public class Square : Object, Shape { double s; public Square(double s) { this.s = s; } public double area() { return s * s; } ~Square() { print("sq gone\n"); } }
public errordomain Bad { ZERO }
int quot(int a, int b) throws Bad { if (b == 0) throw new Bad.ZERO("by zero"); return a / b; }
delegate int Op(int x);
Op adder(int k) { return x => x + k; }
class Main : Object {
  public signal void hit(int n);
  public static int main(string[] args) {
    Shape[] l = { new Circle(1.5), new Square(2.0) };
    foreach (var s in l) print("%.4f\n", s.area());
    var t = new HashTable<string,int>(str_hash, str_equal);
    foreach (var w in "a b a c b a".split(" ")) t[w] = t.contains(w) ? t[w] + 1 : 1;
    var k = t.get_keys(); k.sort(strcmp);
    foreach (var x in k) print("%s=%d ", x, t[x]);
    print("\n");
    try { print("%d\n", quot(7, 2)); quot(1, 0); } catch (Bad e) { print("caught %s\n", e.message); } finally { print("fin\n"); }
    print("%d\n", adder(5)(37));
    var m = new Main(); m.hit.connect(n => print("hit %d\n", n)); m.hit(3);
    l = null; string s2 = "é%s".printf("t"); print("%s %d\n", s2.up(), s2.char_count());
    return 0;
  }
}
