import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

// The maps and sets of java.util, whose code is that of the JDK the test
// finds: HashMap with crowded buckets, HashSet, the linked ones, TreeMap
// and TreeSet with their views.
public class JdkMaps {
    record Point(int x, int y) implements Comparable<Point> {
        public int compareTo(Point o) { return x != o.x ? Integer.compare(x, o.x) : Integer.compare(y, o.y); }
    }

    static final class Key {
        final String name;
        Key(String name) { this.name = name; }
        @Override public boolean equals(Object o) { return o instanceof Key k && k.name.equals(name); }
        @Override public int hashCode() { return name.length(); }
        @Override public String toString() { return "<" + name + ">"; }
    }

    static void hashed() {
        Map<String, Integer> map = new HashMap<>();
        for (int i = 0; i < 200; i++) map.put("k" + (i % 50), i);
        map.remove("k7");
        map.merge("k1", 5, Integer::sum);
        map.computeIfAbsent("new", k -> k.length());
        map.computeIfPresent("k2", (k, v) -> v + 1000);
        map.compute("k4", (k, v) -> v == null ? 0 : -v);
        map.putIfAbsent("k5", -1);
        map.replaceAll((k, v) -> k.equals("k9") ? 9 : v);
        int total = 0;
        for (Map.Entry<String, Integer> e : map.entrySet()) total += e.getValue() + e.getKey().length();
        System.out.println(map.size() + " " + total + " " + map.get("k3") + " " + map.getOrDefault("none", -1) + " "
            + map.containsKey("k7") + " " + map.containsValue(199) + " " + map.get("k9") + " " + map.get("k4"));
        map.keySet().removeIf(k -> k.length() == 2);
        map.values().remove(149);
        int[] count = new int[1];
        map.forEach((k, v) -> count[0] += v);
        System.out.println(map.size() + " " + count[0] + " " + new HashMap<>(map).equals(map) + " " + map.hashCode());
        Set<Integer> set = new HashSet<>();
        for (int i = 0; i < 100; i++) set.add(i * i % 31);
        Set<Integer> other = new HashSet<>(Arrays.asList(1, 2, 3, 4, 5, 6));
        other.retainAll(set);
        System.out.println(set.size() + " " + set.contains(5) + " " + set.contains(6) + " " + other + " " + set.add(5) + set.add(6)
            + " " + set.containsAll(other));
        Map<Integer, Integer> grown = new HashMap<>();
        for (int i = 0; i < 20000; i++) grown.put(i * 31, i);
        for (int i = 0; i < 20000; i += 2) grown.remove(i * 31);
        long sum = 0;
        for (int v : grown.values()) sum += v;
        System.out.println(grown.size() + " " + sum + " " + grown.get(31 * 77) + " " + grown.get(31 * 78));
    }

    // Keys with one hash code: the buckets become trees, of keys that can
    // be compared and of keys that cannot.
    static void crowded() {
        List<String> same = new ArrayList<>(List.of(""));
        for (int i = 0; i < 6; i++) {
            List<String> next = new ArrayList<>();
            for (String s : same) { next.add(s + "Aa"); next.add(s + "BB"); }
            same = next;
        }
        Map<String, Integer> crowded = new HashMap<>();
        for (String s : same) crowded.put(s, crowded.size());
        for (int i = 0; i < same.size(); i += 3) crowded.remove(same.get(i));
        int sum = 0;
        StringBuilder order = new StringBuilder();
        for (Map.Entry<String, Integer> e : crowded.entrySet()) {
            sum += e.getValue();
            if (order.length() < 60) order.append(e.getKey().charAt(1));
        }
        System.out.println(crowded.size() + " " + sum + " " + order + " " + crowded.get(same.get(4)) + " " + crowded.get(same.get(3)));
        Map<Key, Integer> keys = new HashMap<>();
        for (int i = 0; i < 40; i++) keys.merge(new Key("n" + i % 13), 1, Integer::sum);
        System.out.println(keys.size() + " " + keys.get(new Key("n5")) + " " + keys.containsKey(new Key("zz")));
        Map<Point, String> points = new HashMap<>();
        for (int i = 0; i < 100; i++) points.put(new Point(i % 7, i % 3), "p" + i);
        System.out.println(points.size() + " " + points.get(new Point(3, 1)) + " " + points.get(new Point(9, 9)) + " " + Objects.hash(1, "a", 2.5));
    }

    static void linked() {
        LinkedHashMap<String, Integer> linked = new LinkedHashMap<>();
        linked.put("z", 1);
        linked.put("a", 2);
        linked.put("m", 3);
        linked.put("z", 4);
        linked.remove("a");
        System.out.println(linked + " " + new TreeSet<>(linked.keySet()) + " " + new ArrayList<>(new LinkedHashSet<>(Arrays.asList(3, 1, 3, 2))));
        LinkedHashMap<Integer, String> recent = new LinkedHashMap<>(16, 0.75f, true) {
            @Override protected boolean removeEldestEntry(Map.Entry<Integer, String> eldest) { return size() > 3; }
        };
        for (int i = 0; i < 6; i++) { recent.put(i, "v" + i); recent.get(3); }
        System.out.println(recent + " " + Map.of("k", 1).get("k") + " " + Set.of(1, 2).size() + " " + Map.entry("a", 2) + " "
            + Collections.emptyMap().isEmpty() + " " + Collections.singletonMap("s", 1) + " " + Optional.ofNullable(linked.get("q")).orElse(-1));
    }

    static void sorted() {
        TreeMap<Integer, String> tree = new TreeMap<>();
        for (int i = 0; i < 50; i++) tree.put((i * 17) % 41, "v" + i);
        tree.remove(5);
        System.out.println(tree.firstKey() + " " + tree.lastKey() + " " + tree.floorKey(20) + " " + tree.headMap(6) + " " + tree.size()
            + " " + tree.higherKey(40) + " " + tree.pollFirstEntry() + " " + tree.tailMap(38, false));
        StringBuilder b = new StringBuilder();
        for (Integer k : tree.keySet()) b.append(k).append(' ');
        NavigableMap<Integer, String> down = tree.descendingMap().subMap(30, true, 25, true);
        System.out.println(b + "" + down + " " + tree.subMap(10, 14).values());
        Map<Integer, List<String>> groups = new TreeMap<>(Collections.reverseOrder());
        for (String w : new String[] {"a", "bb", "cc", "ddd", "e"}) groups.computeIfAbsent(w.length(), k -> new ArrayList<>()).add(w);
        System.out.println(groups);
        TreeMap<Point, String> points = new TreeMap<>();
        for (int i = 0; i < 30; i++) points.put(new Point(i % 5, (i * 7) % 11), "p" + i);
        System.out.println(points.firstKey() + " " + points.lastEntry().getValue() + " " + points.size() + " " + points.ceilingKey(new Point(2, 5)));
        TreeSet<String> words = new TreeSet<>(Comparator.comparing(String::length).thenComparing(Comparator.reverseOrder()));
        Collections.addAll(words, "pear", "Apple", "fig", "apple", "Kiwi");
        Iterator<Integer> it = new TreeSet<>(Arrays.asList(5, 1, 9, 3)).descendingIterator();
        StringBuilder d = new StringBuilder();
        while (it.hasNext()) d.append(it.next());
        System.out.println(words + " " + words.first() + " " + words.headSet("g") + " " + words.ceiling("G") + " " + d);
        try { new TreeMap<Object, Integer>().put(new Key("k"), 1); } catch (ClassCastException e) { System.out.println("cannot be compared"); }
    }

    // Maps that come and go: with a small heap, the collector runs while
    // the code of the JDK holds references in its own frames.
    static void churn() {
        Map<String, List<Integer>> kept = new TreeMap<>();
        long total = 0;
        for (int round = 0; round < 200; round++) {
            Map<String, Integer> counts = new HashMap<>();
            for (int i = 0; i < 60; i++) counts.merge("w" + (i * round) % 17, i, Integer::sum);
            if (round % 40 == 7) kept.put("r" + round, new ArrayList<>(counts.values()));
            total += counts.size() + counts.get("w0");
        }
        System.out.println(total + " " + kept.keySet() + " " + kept.get("r47").size());
    }

    public static void main(String[] args) {
        hashed();
        crowded();
        linked();
        sorted();
        churn();
    }
}
