public class UncaughtCustom {
    static class Odd extends Exception {
        public String toString() {
            return "an odd one";
        }
    }

    public static void main(String[] args) throws Exception {
        System.out.print("no newline");
        int[] a = new int[2];
        if (a.length == 2) {
            throw new Odd();
        }
    }
}
