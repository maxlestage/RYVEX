import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

// A little of every collection, short enough to run with a collection at
// every allocation: the code of the JDK keeps its references in frames
// and in fields the collector must all find.
public class JdkStress {
    public static void main(String[] args) {
        List<String> list = new ArrayList<>();
        for (int i = 0; i < 40; i++) list.add("s" + (i * 7) % 11);
        Collections.sort(list);
        list.removeIf(s -> s.endsWith("3"));
        Map<String, Integer> counts = new HashMap<>();
        for (String s : list) counts.merge(s, 1, Integer::sum);
        TreeMap<Integer, List<String>> byCount = new TreeMap<>();
        for (Map.Entry<String, Integer> e : counts.entrySet()) byCount.computeIfAbsent(e.getValue(), k -> new LinkedList<>()).add(e.getKey());
        System.out.println(list.size() + " " + counts.get("s5") + " " + byCount.lastEntry().getValue().size() + " " + byCount.firstKey());
        // One hash code for all: a bucket that becomes a tree.
        Map<String, int[]> crowded = new HashMap<>();
        String[] names = {"AaAaAa", "AaAaBB", "AaBBAa", "AaBBBB", "BBAaAa", "BBAaBB", "BBBBAa", "BBBBBB", "AaAaAaAa", "AaAaAaBB", "AaAaBBAa", "AaAaBBBB"};
        for (int round = 0; round < 4; round++) for (String n : names) crowded.computeIfAbsent(n + round % 2, k -> new int[1])[0]++;
        int sum = 0;
        for (int[] v : crowded.values()) sum += v[0];
        ArrayDeque<Object[]> deque = new ArrayDeque<>();
        for (int i = 0; i < 50; i++) { deque.addLast(new Object[] {i, "v" + i}); if (i % 4 != 0) deque.pollFirst(); }
        Integer[] boxed = new Integer[70];
        for (int i = 0; i < boxed.length; i++) boxed[i] = (i * 31) % 17 + 1000;
        Arrays.sort(boxed, Collections.reverseOrder());
        Iterator<Object[]> it = deque.descendingIterator();
        System.out.println(crowded.size() + " " + sum + " " + deque.size() + " " + it.next()[1] + " " + boxed[0] + " " + boxed[69] + " "
            + Arrays.asList(boxed).subList(3, 6));
        try { List.of(1).iterator().remove(); } catch (UnsupportedOperationException e) { System.out.println("constant"); }
    }
}
