public class ThreadsJoin {
    static int counter;
    static synchronized void inc() { counter++; }
    public static void main(String[] args) throws Exception {
        Thread[] ts = new Thread[4];
        for (int i = 0; i < ts.length; i++) {
            ts[i] = new Thread(() -> { for (int j = 0; j < 10000; j++) inc(); });
            ts[i].start();
        }
        for (Thread t : ts) t.join();
        System.out.println("counter " + counter);
        Thread t = new Thread(() -> System.out.println("hello from " + Thread.currentThread().getName()));
        t.start();
        t.join();
        System.out.println("alive " + t.isAlive() + " " + Thread.currentThread().getName());
    }
}
