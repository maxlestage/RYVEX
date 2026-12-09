public class Exceptions {
    static class AppException extends Exception {
        final int code;

        AppException(String message, int code) {
            super(message);
            this.code = code;
        }
    }

    static class Fatal extends RuntimeException {
        Fatal(String message, Throwable cause) {
            super(message, cause);
        }

        public String getMessage() {
            return "fatal: " + super.getMessage();
        }
    }

    static class Quiet extends RuntimeException {
        public String toString() {
            return "Quiet!";
        }
    }

    static class Resource implements AutoCloseable {
        final String name;
        final boolean failOnClose;

        Resource(String name, boolean failOnClose) {
            this.name = name;
            this.failOnClose = failOnClose;
            System.out.println("open " + name);
        }

        public void close() throws AppException {
            System.out.println("close " + name);
            if (failOnClose) {
                throw new AppException("close of " + name, 9);
            }
        }
    }

    static int depth(int n) throws AppException {
        if (n == 0) {
            throw new AppException("bottom", 42);
        }
        try {
            return depth(n - 1) + 1;
        } finally {
            trace += n;
        }
    }

    static String trace = "";

    static int finallyOrder(int mode) {
        try {
            trace += "t";
            if (mode == 1) {
                throw new IllegalStateException("one");
            }
            if (mode == 2) {
                return 20;
            }
            trace += "e";
        } catch (IllegalStateException e) {
            trace += "c";
            if (mode == 1) {
                return 10;
            }
        } finally {
            trace += "f";
            if (mode == 3) {
                return 30;
            }
        }
        trace += "x";
        return 0;
    }

    @SuppressWarnings("finally")
    static int finallyWins() {
        try {
            throw new RuntimeException("lost");
        } finally {
            return 7;
        }
    }

    static int nested(int a, int b) {
        int result = 0;
        try {
            try {
                result = a / b;
                int[] x = new int[a];
                x[b] = 1;
                result += 100;
            } catch (ArithmeticException e) {
                result = -1;
                Object o = "s";
                Integer bad = (Integer) o;
                result = bad;
            } finally {
                result *= 2;
            }
        } catch (ClassCastException | ArrayIndexOutOfBoundsException e) {
            result += 1000;
        } catch (RuntimeException e) {
            result += 5000;
        }
        return result;
    }

    static void rethrow(int kind) throws Exception {
        try {
            switch (kind) {
                case 0: throw new AppException("app", 1);
                case 1: throw new IllegalArgumentException("arg");
                case 2: throw new Error("error");
                case 3: Object o = null; o.hashCode(); break;
                case 4: throw new Quiet();
                default: throw new Exception("plain");
            }
        } catch (AppException e) {
            throw new Fatal("wrapped " + e.code, e);
        } catch (RuntimeException e) {
            throw e;
        } catch (Throwable t) {
            throw new Exception("other", t);
        }
    }

    static int loops() {
        int count = 0;
        for (int i = 0; i < 10; i++) {
            try {
                if (i % 3 == 0) continue;
                if (i == 8) break;
                if (i % 2 == 0) throw new RuntimeException("even " + i);
                count += 1;
            } catch (RuntimeException e) {
                count += 10;
            } finally {
                count += 100;
            }
        }
        return count;
    }

    static int stackOnThrow(int[] a, int i) {
        // The values on the stack when the exception is thrown are dropped.
        try {
            return a[0] + a[i] * (10 / i);
        } catch (RuntimeException e) {
            return a == null ? -99 : -a.length;
        }
    }

    public static void main(String[] args) {
        try {
            depth(5);
        } catch (AppException e) {
            System.out.println(e.getMessage() + " " + e.code + " " + trace + " " + e);
        }
        for (int mode = 0; mode < 4; mode++) {
            trace = "";
            int r = finallyOrder(mode);
            System.out.println(mode + ": " + r + " " + trace);
        }
        System.out.println(finallyWins());
        System.out.println(nested(6, 2) + " " + nested(6, 0) + " " + nested(2, 5) + " " + nested(-1, 1) + " "
                + nested(2, 1));
        for (int kind = 0; kind < 6; kind++) {
            try {
                rethrow(kind);
            } catch (Fatal e) {
                System.out.println(kind + " Fatal: " + e.getMessage() + " / " + e.getCause().getMessage() + " / " + e
                        + " / " + (e.getCause() instanceof AppException));
            } catch (RuntimeException e) {
                System.out.println(kind + " Runtime: " + e + " / " + e.getMessage() + " / " + e.getCause());
            } catch (Exception e) {
                System.out.println(kind + " Exception: " + e + " / " + e.getCause());
            }
        }
        System.out.println(loops());
        System.out.println(stackOnThrow(new int[] {1, 2, 3}, 0) + " " + stackOnThrow(new int[] {1, 2, 3}, 5) + " "
                + stackOnThrow(new int[] {1, 2, 3}, 2) + " " + stackOnThrow(null, 1));

        try (Resource a = new Resource("a", false); Resource b = new Resource("b", false)) {
            System.out.println("body " + a.name + b.name);
        } catch (AppException e) {
            System.out.println("unexpected");
        }
        try (Resource a = new Resource("a", true); Resource b = new Resource("b", true)) {
            System.out.println("body");
            throw new IllegalStateException("in body");
        } catch (Exception e) {
            System.out.println("caught " + e + " suppressed " + e.getSuppressed().length);
        }
        try (Resource a = new Resource("c", true)) {
            System.out.println("body c");
        } catch (AppException e) {
            System.out.println("caught " + e.getMessage() + " " + e.code);
        }

        Throwable t = new Throwable();
        Exception chained = new Exception("outer", new RuntimeException("inner", new Error("root")));
        System.out.println(t + " " + t.getMessage() + " " + chained.getCause().getCause().getMessage() + " "
                + new RuntimeException(new Error("x")).getMessage() + " " + new Exception((String) null).getMessage()
                + " " + new IllegalStateException().getLocalizedMessage() + " " + new Quiet() + " "
                + new Fatal("m", null).getMessage());
        Exception withCause = new Exception("late");
        withCause.initCause(new Error("cause"));
        System.out.println(withCause.getCause());
        try {
            throw new Error("an error");
        } catch (Throwable e) {
            System.out.println(e + " " + (e instanceof Error) + " " + (e instanceof Exception));
        }
        try {
            throw null;
        } catch (NullPointerException e) {
            System.out.println("throw null: " + e.getMessage());
        }
        try {
            Object o = "text";
            Number n = (Number) o;
        } catch (ClassCastException e) {
            System.out.println(e.getMessage());
        }
        try {
            assertPositive(-1);
        } catch (IllegalArgumentException | IllegalStateException e) {
            System.out.println(e);
        }
        try {
            throw new UnsupportedOperationException("nope");
        } catch (IllegalStateException e) {
            System.out.println("wrong");
        } catch (UnsupportedOperationException e) {
            System.out.println("right " + e.getMessage());
        }
        try {
            recurse(0);
        } catch (IndexOutOfBoundsException e) {
            System.out.println("unwound " + e.getMessage() + " " + depthReached);
        }
        System.err.println("to stderr");
        System.out.println("done");
    }

    static int depthReached;

    static void recurse(int n) {
        depthReached = n;
        if (n == 2000) {
            throw new IndexOutOfBoundsException("deep");
        }
        recurse(n + 1);
    }

    static void assertPositive(int x) {
        if (x < 0) {
            throw new IllegalArgumentException("negative: " + x);
        }
    }
}
