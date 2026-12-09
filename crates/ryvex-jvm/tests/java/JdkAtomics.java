import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.stream.*;

/** What the JDK builds on its atomic operations, in the one thread of the program. */
public class JdkAtomics {
    public static void main(String[] args) {
        atomics();
        random();
        concurrent();
        threads();
    }

    static void atomics() {
        AtomicInteger number = new AtomicInteger(5);
        System.out.println(number.incrementAndGet() + " " + number.getAndAdd(10) + " " + number.get() + " " + number.compareAndSet(16, 3) + " " + number
            + " " + number.accumulateAndGet(4, Math::max) + " " + number.getAndUpdate(x -> -x) + " " + number.decrementAndGet());
        AtomicLong al = new AtomicLong(1L << 40);
        System.out.println(al.addAndGet(7) + " " + al.getAndIncrement() + " " + al.updateAndGet(x -> x * 2) + " "
            + al.compareAndSet(1, 2) + " " + al.getAndDecrement() + " " + al);
        AtomicReference<String> ar = new AtomicReference<>("a");
        System.out.println(ar.get() + " " + ar.compareAndSet("a", "b") + " " + ar.getAndSet("c") + " "
            + ar.updateAndGet(s -> s + "d") + " " + ar + " " + ar.compareAndExchange("cd", "e") + " " + ar.getPlain());
        AtomicBoolean ab = new AtomicBoolean();
        System.out.println(ab.get() + " " + ab.compareAndSet(false, true) + " " + ab.getAndSet(false) + " " + ab);
        AtomicIntegerArray aia = new AtomicIntegerArray(5);
        for (int i = 0; i < 5; i++) aia.addAndGet(i, i * 3);
        System.out.println(aia + " " + aia.incrementAndGet(2) + " " + aia.compareAndSet(4, 12, 1) + " " + aia);
        try { aia.get(7); } catch (IndexOutOfBoundsException e) { System.out.println(e.getMessage()); }
        AtomicLongArray ala = new AtomicLongArray(new long[] {1, 2, 3});
        System.out.println(ala.getAndAdd(1, 1L << 33) + " " + ala);
        AtomicReferenceArray<String> ara = new AtomicReferenceArray<>(3);
        ara.set(1, "x");
        System.out.println(ara + " " + ara.getAndSet(1, "y") + " " + ara.compareAndSet(0, null, "z") + " " + ara);
        LongAdder la = new LongAdder();
        for (int i = 0; i < 100; i++) la.add(i);
        la.increment();
        System.out.println(la.sum() + " " + la + " " + la.intValue() + " " + la.sumThenReset() + " " + la.sum());
        LongAccumulator max = new LongAccumulator(Long::max, Long.MIN_VALUE);
        for (long x : new long[] {3, -8, 41, 7}) max.accumulate(x);
        System.out.println(max.get());
        DoubleAdder da = new DoubleAdder();
        da.add(0.5);
        da.add(2.25);
        System.out.println(da.sum());
    }

    /** The numbers of `java.util.Random` for a seed are those of `java`. */
    static void random() {
        Random r = new Random(42);
        for (int i = 0; i < 5; i++) {
            System.out.println(r.nextInt() + " " + r.nextInt(100) + " " + r.nextLong() + " " + r.nextDouble() + " "
                + r.nextBoolean() + " " + r.nextGaussian() + " " + r.nextFloat() + " " + r.nextInt(5, 10));
        }
        byte[] bytes = new byte[7];
        r.nextBytes(bytes);
        System.out.println(Arrays.toString(bytes));
        r.setSeed(1);
        System.out.println(r.nextInt());
        System.out.println(new Random(3).ints(8, 0, 10).boxed().collect(Collectors.toList()));
        System.out.println(new Random(4).doubles(3).sum());
        List<Integer> l = new ArrayList<>();
        for (int i = 0; i < 20; i++) l.add(i);
        Collections.shuffle(l, new Random(7));
        System.out.println(l);
        Collections.shuffle(l);
        Collections.sort(l);
        System.out.println(l);
        SplittableRandom split = new SplittableRandom(99);
        System.out.println(split.nextInt() + " " + split.nextLong(1000) + " " + split.split().nextInt(50));
        double d = Math.random();
        int t = ThreadLocalRandom.current().nextInt(10);
        System.out.println((d >= 0 && d < 1) + " " + (t >= 0 && t < 10));
        Set<Integer> seen = new HashSet<>();
        Random unseeded = new Random();
        for (int i = 0; i < 100; i++) seen.add(unseeded.nextInt(4));
        System.out.println(seen.size() <= 4);
    }

    static void concurrent() {
        ConcurrentHashMap<String, Integer> m = new ConcurrentHashMap<>();
        for (int i = 0; i < 200; i++) m.put("k" + i, i);
        m.merge("k1", 10, Integer::sum);
        m.computeIfAbsent("new", k -> 42);
        m.compute("k2", (k, v) -> v == null ? 0 : v * 100);
        m.remove("k5");
        System.out.println(m.size() + " " + m.get("k1") + " " + m.get("new") + " " + m.get("k2") + " " + m.containsKey("k5") + " "
            + m.getOrDefault("zz", -1));
        long sum = 0;
        for (int v : m.values()) sum += v;
        System.out.println(sum + " " + m.values().stream().mapToLong(Integer::longValue).sum());
        TreeMap<String, Integer> sorted = new TreeMap<>(m);
        System.out.println(sorted.firstKey() + " " + sorted.lastEntry());
        ConcurrentHashMap<Integer, String> small = new ConcurrentHashMap<>();
        small.put(1, "one");
        small.put(2, "two");
        small.putIfAbsent(2, "deux");
        System.out.println(small + " " + small.keySet() + " " + small.mappingCount());
        Set<String> keys = ConcurrentHashMap.newKeySet();
        keys.addAll(List.of("x", "y", "x"));
        System.out.println(keys);
        ConcurrentLinkedQueue<Integer> q = new ConcurrentLinkedQueue<>(List.of(1, 2, 3));
        q.offer(4);
        System.out.println(q.poll() + " " + q);
        ConcurrentLinkedDeque<Integer> dq = new ConcurrentLinkedDeque<>();
        dq.addFirst(1);
        dq.addLast(2);
        dq.push(0);
        System.out.println(dq + " " + dq.pollLast());
        CopyOnWriteArrayList<String> cow = new CopyOnWriteArrayList<>(List.of("a", "b"));
        cow.add("c");
        cow.remove("a");
        cow.addIfAbsent("b");
        System.out.println(cow);
        ConcurrentSkipListMap<Integer, String> skip = new ConcurrentSkipListMap<>();
        for (int i = 9; i >= 0; i--) skip.put(i * 7 % 10, "v" + i);
        System.out.println(skip + " " + skip.headMap(4) + " " + skip.ceilingKey(5));
        LinkedBlockingQueue<Integer> lbq = new LinkedBlockingQueue<>(List.of(5, 6));
        System.out.println(lbq.poll() + " " + lbq.peek() + " " + lbq.size());
    }

    static void threads() {
        AtomicInteger counter = new AtomicInteger();
        ThreadLocal<Integer> tl = ThreadLocal.withInitial(counter::incrementAndGet);
        System.out.println(tl.get() + " " + tl.get());
        tl.set(9);
        System.out.println(tl.get());
        tl.remove();
        System.out.println(tl.get());
        ThreadLocal<String> plain = new ThreadLocal<>();
        System.out.println(plain.get());
        plain.set("s");
        System.out.println(plain.get());
        Thread t = Thread.currentThread();
        System.out.println(t.getName() + " " + t.getPriority() + " " + t.isDaemon() + " " + t.isAlive() + " " + t.isInterrupted() + " "
            + (t == Thread.currentThread()) + " " + t.getThreadGroup().getName());
    }
}
