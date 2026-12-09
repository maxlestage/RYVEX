public class Uncaught {
    static class Broken extends RuntimeException {
        Broken(String message, Throwable cause) {
            super(message, cause);
        }
    }

    static void fail(int n) {
        if (n == 0) {
            try {
                Object o = null;
                o.toString();
            } catch (NullPointerException e) {
                throw new IllegalStateException("state", e);
            }
        }
        fail(n - 1);
    }

    public static void main(String[] args) {
        System.out.println("before");
        try {
            fail(3);
        } catch (IllegalStateException e) {
            throw new Broken("it broke", e);
        } finally {
            System.out.println("finally runs");
        }
        System.out.println("not reached");
    }
}
