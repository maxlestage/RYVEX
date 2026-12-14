import java.lang.ref.PhantomReference;
import java.lang.ref.Reference;
import java.lang.ref.ReferenceQueue;
import java.lang.ref.SoftReference;
import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.WeakHashMap;
import java.util.function.BooleanSupplier;

// Weak, soft and phantom references, their queues and WeakHashMap. What
// is printed is what Java guarantees: the objects only these references
// reach are cleared by a collection (System.gc() is run until they are,
// a bounded number of times), those the program still holds are not, and
// soft references are cleared before an OutOfMemoryError.
public class JdkWeak {
    static final class Key {
        final int id;

        Key(int id) {
            this.id = id;
        }

        @Override
        public int hashCode() {
            return id * 31;
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof Key k && k.id == id;
        }

        @Override
        public String toString() {
            return "k" + id;
        }
    }

    static final class Tagged extends WeakReference<Object> {
        final int tag;

        Tagged(Object referent, ReferenceQueue<Object> queue, int tag) {
            super(referent, queue);
            this.tag = tag;
        }
    }

    /** Collects until `done` holds, 200 times at most. */
    // At least 200 collections, then more for up to 20 seconds: a JVM
    // enqueues the cleared references from another thread, which a loaded
    // machine can keep waiting past 200 quick collections.
    static boolean collectUntil(BooleanSupplier done) {
        long end = System.nanoTime() + 20_000_000_000L;
        for (int i = 0; i < 200 || System.nanoTime() < end; i++) {
            if (done.getAsBoolean()) return true;
            System.gc();
        }
        return done.getAsBoolean();
    }

    static List<WeakReference<Object>> weakRefs(int n, List<Object> kept) {
        List<WeakReference<Object>> refs = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            Object o = new int[i + 1];
            if (i % 3 == 0) kept.add(o);
            refs.add(new WeakReference<>(o));
        }
        return refs;
    }

    static int alive(List<? extends Reference<?>> refs) {
        int n = 0;
        for (Reference<?> r : refs) if (r.get() != null) n++;
        return n;
    }

    static void weak() {
        List<Object> kept = new ArrayList<>();
        List<WeakReference<Object>> refs = weakRefs(30, kept);
        boolean cleared = collectUntil(() -> alive(refs) == kept.size());
        boolean right = true;
        for (int i = 0; i < refs.size(); i++) {
            Object o = refs.get(i).get();
            if ((o != null) != (i % 3 == 0)) right = false;
            if (o != null && ((int[]) o).length != i + 1) right = false;
        }
        System.out.println("weak: cleared " + cleared + ", alive " + alive(refs) + ", the right ones " + right);
        System.out.println("refersTo: " + refs.get(0).refersTo(kept.get(0)) + " " + refs.get(1).refersTo(null)
                + " " + refs.get(0).refersTo(null));
        WeakReference<String> constant = new WeakReference<>("a constant");
        System.gc();
        System.out.println("constant: " + constant.get());

        ReferenceQueue<Object> q = new ReferenceQueue<>();
        WeakReference<Object> w = new WeakReference<>(kept.get(1), q);
        System.out.println("enqueued " + w.isEnqueued() + ", enqueue " + w.enqueue() + ", get " + w.get()
                + ", enqueued " + w.isEnqueued());
        System.out.println("poll " + (q.poll() == w) + ", again " + q.poll() + ", enqueue " + w.enqueue());
        WeakReference<Object> c = new WeakReference<>(kept.get(2));
        c.clear();
        System.gc();
        System.out.println("cleared by hand: " + c.get() + " " + c.refersTo(null));
        Reference.reachabilityFence(kept);
    }

    static List<Tagged> tagged(ReferenceQueue<Object> q, int n, List<Object> kept) {
        List<Tagged> refs = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            Object o = "object " + i;
            if (i == 3 || i == 7) kept.add(o);
            refs.add(new Tagged(o, q, i));
        }
        return refs;
    }

    static void queue() {
        ReferenceQueue<Object> q = new ReferenceQueue<>();
        List<Object> kept = new ArrayList<>();
        List<Tagged> refs = tagged(q, 12, kept);
        TreeSet<Integer> seen = new TreeSet<>();
        boolean empty = true;
        // As collectUntil: the JVM's thread that enqueues may lag behind on
        // a loaded machine, so 200 collections, then more for up to 20 s.
        long end = System.nanoTime() + 20_000_000_000L;
        for (int i = 0; (i < 200 || System.nanoTime() < end) && seen.size() < 10; i++) {
            System.gc();
            Reference<?> r;
            while ((r = q.poll()) != null) {
                seen.add(((Tagged) r).tag);
                if (r.get() != null || r.isEnqueued()) empty = false;
            }
        }
        System.out.println("queue: " + seen + ", cleared " + empty + ", then " + q.poll());
        System.out.println("kept: " + refs.get(3).get() + ", " + refs.get(7).get());
        Reference.reachabilityFence(kept);
    }

    static void fill(Map<Key, String> map, List<Key> kept, int n) {
        for (int i = 0; i < n; i++) {
            Key k = new Key(i);
            if (i % 5 == 0) kept.add(k);
            map.put(k, "v" + i);
        }
    }

    static void weakHashMap() {
        WeakHashMap<Key, String> map = new WeakHashMap<>();
        List<Key> kept = new ArrayList<>();
        fill(map, kept, 60);
        // A collection may have run while the map was filled.
        System.out.println("map: " + (map.size() >= kept.size() && map.size() <= 60) + ", "
                + map.containsKey(new Key(20)));
        boolean gone = collectUntil(() -> map.size() == kept.size());
        System.out.println("after gc: " + map.size() + " entries, " + gone);
        System.out.println("keys: " + new TreeSet<>(map.keySet().stream().map(k -> k.id).toList()));
        System.out.println("get: " + map.get(new Key(10)) + " " + map.get(new Key(11)) + " "
                + map.containsKey(new Key(55)) + " " + map.containsKey(new Key(56)));
        map.put(null, "the null key");
        kept.remove(0);
        collectUntil(() -> map.size() == kept.size() + 1);
        System.out.println("then: " + map.size() + " entries, " + map.get(null) + ", " + map.get(new Key(0)));
        int sum = 0;
        for (Map.Entry<Key, String> e : map.entrySet()) if (e.getKey() != null) sum += e.getKey().id;
        System.out.println("sum of the keys: " + sum);
        Reference.reachabilityFence(kept);
    }

    static SoftReference<byte[]> soft(int size) {
        byte[] b = new byte[size];
        b[0] = 1;
        return new SoftReference<>(b);
    }

    static void soft() {
        // Three softly reachable megabytes, then more than the heap of
        // these tests holds besides them: the soft references must go
        // before an OutOfMemoryError, whatever the heap.
        List<SoftReference<byte[]>> softs = new ArrayList<>();
        for (int i = 0; i < 3; i++) softs.add(soft(1 << 20));
        SoftReference<byte[]> held = new SoftReference<>(new byte[16]);
        byte[] strong = held.get();
        List<byte[]> big = new ArrayList<>();
        try {
            for (int i = 0; i < 3; i++) big.add(new byte[1 << 20]);
            System.out.println("soft: allocated " + big.size() + " MiB");
        } catch (OutOfMemoryError e) {
            System.out.println("soft: out of memory");
        }
        boolean consistent = true;
        for (SoftReference<byte[]> s : softs) {
            byte[] b = s.get();
            if (b != null && (b.length != 1 << 20 || b[0] != 1)) consistent = false;
        }
        System.out.println("soft: consistent " + consistent + ", held " + (held.get() == strong));
        big.clear();
    }

    static Object phantomTarget(List<PhantomReference<Object>> refs, ReferenceQueue<Object> q) {
        Object a = new StringBuilder("phantom");
        Object b = new StringBuilder("kept");
        refs.add(new PhantomReference<>(a, q));
        refs.add(new PhantomReference<>(b, q));
        return b;
    }

    static void phantom() {
        ReferenceQueue<Object> q = new ReferenceQueue<>();
        List<PhantomReference<Object>> refs = new ArrayList<>();
        Object kept = phantomTarget(refs, q);
        Reference<?>[] got = new Reference<?>[1];
        collectUntil(() -> (got[0] = q.poll()) != null);
        System.out.println("phantom: get " + refs.get(0).get() + ", enqueued " + (got[0] == refs.get(0))
                + ", refersTo " + refs.get(0).refersTo(null) + " " + refs.get(1).refersTo(kept));
        System.out.println("phantom: then " + q.poll());
        Reference.reachabilityFence(kept);
    }

    public static void main(String[] args) {
        weak();
        queue();
        weakHashMap();
        soft();
        phantom();
    }
}
