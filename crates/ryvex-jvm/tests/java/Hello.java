public class Hello {
    public static void main(String[] args) {
        System.out.println("Hello, world");
        int sum = 0;
        for (int i = 1; i <= 10; i++) {
            sum += i * i;
        }
        System.out.println(sum);
        System.out.println("sum = " + sum + ", half = " + sum / 2.0);
    }
}
