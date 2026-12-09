public class UncaughtSuppressed {
    static class Resource implements AutoCloseable {
        final String name;

        Resource(String name) {
            this.name = name;
        }

        public void close() {
            throw new IllegalStateException("close " + name, new Error("why " + name));
        }
    }

    public static void main(String[] args) {
        try {
            new RuntimeException("printed", new Exception("its cause")).printStackTrace();
            try (Resource a = new Resource("a"); Resource b = new Resource("b")) {
                throw new RuntimeException("body");
            }
        } finally {
            System.err.println("finally");
        }
    }
}
