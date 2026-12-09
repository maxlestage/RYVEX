public class InitFailure {
    static class Broken {
        static int value = compute();

        static int compute() {
            System.out.println("Broken is being initialized");
            int[] none = new int[0];
            return none[3];
        }

        static void use() {
            System.out.println("not reached");
        }
    }

    static class Child extends Broken {
        static int own = 5;
    }

    static class Fatal {
        static final Object LOCK = new Object();

        static {
            if (LOCK != null) {
                throw new StackOverflowError("an error is not wrapped");
            }
        }
    }

    static class Fine {
        static int value = 3;

        static {
            try {
                Broken.use();
            } catch (Throwable t) {
                System.out.println("inside Fine: " + t);
            }
        }
    }

    static void attempt(int which) {
        try {
            switch (which) {
                case 0: Broken.use(); break;
                case 1: System.out.println(Broken.value); break;
                case 2: new Broken(); break;
                case 3: System.out.println(Child.own); break;
                case 4: System.out.println(new Fatal()); break;
                case 5: System.out.println(Fatal.LOCK); break;
                default: System.out.println(Fine.value);
            }
        } catch (ExceptionInInitializerError e) {
            System.out.println(which + " " + e + " | cause: " + e.getCause() + " | message: " + e.getMessage());
        } catch (NoClassDefFoundError e) {
            System.out.println(which + " " + e + " | cause: " + e.getCause());
        } catch (Error e) {
            System.out.println(which + " error " + e);
        }
    }

    public static void main(String[] args) {
        for (int i = 0; i < 7; i++) {
            attempt(i);
        }
        Object o = new Later();
    }

    static class Later {
        static {
            Object text = "text";
            Integer wrong = (Integer) text;
        }
    }
}
