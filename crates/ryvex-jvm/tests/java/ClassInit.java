public class ClassInit {
    static int order;

    static int log(String what) {
        System.out.println(++order + " " + what);
        return order;
    }

    static class A {
        static int a = log("A.a");
        static final int CONSTANT = 5;
        static final String TEXT = "text";
        static final Integer BOXED = log("A.BOXED");

        static {
            log("A static block");
        }

        static void touch() {
            log("A.touch");
        }
    }

    static class B extends A {
        static int b = log("B.b");

        static void touch() {
            log("B.touch");
        }
    }

    static class C extends B {
        static int c = log("C.c");
        int field = log("C.field");

        C() {
            log("C()");
        }
    }

    interface WithDefault {
        int w = log("WithDefault.w");

        default void run() {
        }
    }

    interface Plain {
        int p = log("Plain.p");

        void go();
    }

    static class D implements WithDefault, Plain {
        static int d = log("D.d");

        public void go() {
        }
    }

    static class Lazy {
        static int value = log("Lazy.value");
        static int other;
    }

    static class Cycle1 {
        static int x = log("Cycle1.x sees Cycle2.y = " + Cycle2.y);
    }

    static class Cycle2 {
        static int y = log("Cycle2.y sees Cycle1.x = " + Cycle1.x);
    }

    static class Holder {
        static final Holder INSTANCE = new Holder();
        static int count = 7;
        int seen;

        Holder() {
            seen = count;
            log("Holder() sees count " + count);
        }
    }

    static class Base {
        static int base = log("Base.base");

        Base() {
            log("Base() sees " + base);
        }
    }

    static class Derived extends Base {
        static int derived = log("Derived.derived sees " + base);
    }

    static class Leaf extends Derived {
        static int leaf = log("Leaf.leaf sees " + derived);

        static void touch() {
            log("Leaf.touch");
        }
    }

    static class Other extends Derived {
    }

    public static void main(String[] args) {
        log("main starts");
        Leaf.touch();
        log("the superclasses came first");
        new Other();
        System.out.println(A.CONSTANT + A.TEXT);
        log("constants do not initialize");
        System.out.println(B.a);
        log("B.a initialized only A");
        B.touch();
        new C();
        new C();
        log("arrays do not initialize");
        Lazy[] lazy = new Lazy[2];
        System.out.println(lazy.length);
        Lazy.other = 3;
        System.out.println(Lazy.value + Lazy.other);
        new D();
        System.out.println(Plain.p);
        System.out.println(Cycle1.x + " " + Cycle2.y);
        System.out.println(Holder.INSTANCE.seen + " " + Holder.count);
        log("main ends");
    }
}
