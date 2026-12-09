public class Exit {
    public static void main(String[] args) {
        System.out.println("leaving");
        try {
            if (args.length == 0) {
                System.exit(3);
            }
        } finally {
            System.out.println("not printed");
        }
    }
}
