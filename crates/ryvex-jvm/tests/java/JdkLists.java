import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.ConcurrentModificationException;
import java.util.Deque;
import java.util.Iterator;
import java.util.LinkedList;
import java.util.List;
import java.util.ListIterator;
import java.util.NoSuchElementException;
import java.util.PriorityQueue;

// The lists and queues of java.util, whose code is that of the JDK the
// test finds: ArrayList, LinkedList, ArrayDeque, PriorityQueue, their
// iterators and what Collections does with them.
public class JdkLists {
    record Job(String name, int cost) {}

    static void arrayList() {
        List<Integer> list = new ArrayList<>();
        for (int i = 0; i < 30; i++) list.add((i * 37) % 23);
        Collections.sort(list);
        System.out.println(list);
        list.sort(Comparator.reverseOrder());
        System.out.println(list.subList(2, 8) + " " + list.indexOf(7) + " " + list.lastIndexOf(7));
        list.removeIf(x -> x % 2 == 0);
        Iterator<Integer> it = list.iterator();
        while (it.hasNext()) if (it.next() > 15) it.remove();
        Object[] array = list.toArray();
        Integer[] typed = list.toArray(new Integer[0]);
        System.out.println(array.length + " " + typed[0] + " " + list.isEmpty() + " " + list.hashCode() + " "
            + list.equals(new ArrayList<>(list)));
        list.addAll(Arrays.asList(100, 200, 300));
        list.add(1, 55);
        list.set(0, list.get(0) + 1);
        StringBuilder b = new StringBuilder();
        list.forEach(x -> b.append(x).append(','));
        System.out.println(b + " " + Collections.max(list) + " " + Collections.min(list));
        Collections.reverse(list);
        Collections.swap(list, 0, list.size() - 1);
        System.out.println(list + " " + list.contains(200) + " " + Collections.frequency(list, 55));
        ListIterator<Integer> both = list.listIterator(list.size());
        int back = 0;
        while (both.hasPrevious()) { int x = both.previous(); if (x > 99) both.set(x / 100); else back += x; }
        list.replaceAll(x -> x * 2);
        System.out.println(list + " " + back);
        List<Integer> big = new ArrayList<>();
        for (int i = 0; i < 5000; i++) big.add(i ^ 0x155);
        big.subList(100, 4900).clear();
        long sum = 0;
        for (int x : big) sum += x;
        System.out.println(big.size() + " " + sum + " " + big.get(150));
    }

    static void failures() {
        List<Integer> list = new ArrayList<>(List.of(1, 55, 3, 4));
        try { list.get(99); } catch (IndexOutOfBoundsException e) { System.out.println(e.getMessage()); }
        try { for (Integer x : list) if (x == 55) list.remove(x); }
        catch (ConcurrentModificationException e) { System.out.println("changed while read: " + e.getMessage()); }
        try { new ArrayList<String>().iterator().next(); } catch (NoSuchElementException e) { System.out.println("no element"); }
        try { new ArrayDeque<String>().removeFirst(); } catch (NoSuchElementException e) { System.out.println("no first"); }
        try { new ArrayDeque<String>().add(null); } catch (NullPointerException e) { System.out.println("no null"); }
        List<String> fixed = Collections.unmodifiableList(Arrays.asList("x", "y"));
        try { fixed.add("z"); } catch (UnsupportedOperationException e) { System.out.println("fixed " + fixed); }
        try { List.of(1, 2).set(0, 3); } catch (UnsupportedOperationException e) { System.out.println("constant"); }
        try { new ArrayList<Integer>(-1); } catch (IllegalArgumentException e) { System.out.println(e.getMessage()); }
        System.out.println(List.of(1, 2, 3).contains(2) + " " + Collections.emptyList().size() + " " + List.of("a").equals(Arrays.asList("a"))
            + " " + Collections.singletonList(7) + " " + Collections.nCopies(3, "ab") + " " + List.copyOf(list));
    }

    static void linked() {
        LinkedList<String> linked = new LinkedList<>();
        for (int i = 0; i < 6; i++) { linked.addFirst("a" + i); linked.addLast("z" + i); }
        linked.removeFirst();
        linked.pollLast();
        linked.add(3, "mid");
        linked.remove("z1");
        System.out.println(linked + " " + linked.peekFirst() + " " + linked.size() + " " + linked.indexOf("mid"));
        Iterator<String> down = linked.descendingIterator();
        StringBuilder b = new StringBuilder();
        while (down.hasNext()) { String s = down.next(); if (s.startsWith("a")) down.remove(); else b.append(s); }
        System.out.println(b + " " + linked);
    }

    static void queues() {
        ArrayDeque<Integer> deque = new ArrayDeque<>();
        for (int i = 0; i < 40; i++) { deque.push(i); if (i % 3 == 0) deque.pollLast(); }
        System.out.println(deque.peek() + " " + deque.size() + " " + deque.pop() + " " + deque.peekLast());
        Deque<String> stack = new ArrayDeque<>(List.of("a", "b"));
        stack.addFirst("c");
        stack.offerLast("d");
        System.out.println(stack + " " + stack.contains("b") + " " + stack.removeLast());
        PriorityQueue<Integer> queue = new PriorityQueue<>();
        for (int i = 0; i < 20; i++) queue.add((i * 13) % 17);
        StringBuilder b = new StringBuilder();
        while (queue.size() > 12) b.append(queue.poll()).append(' ');
        System.out.println(b + "" + queue.peek() + " " + queue.size());
        PriorityQueue<Job> jobs = new PriorityQueue<>(Comparator.comparingInt(Job::cost).thenComparing(Job::name));
        for (int i = 0; i < 9; i++) jobs.add(new Job("j" + i, (i * 5) % 4));
        jobs.remove(new Job("j4", 0));
        StringBuilder order = new StringBuilder();
        while (!jobs.isEmpty()) order.append(jobs.poll().name());
        System.out.println(order);
    }

    // Lists that come and go: with a small heap, the collector runs while
    // the code of the JDK holds references in its own frames.
    static void churn() {
        List<List<String>> kept = new ArrayList<>();
        long length = 0;
        for (int round = 0; round < 300; round++) {
            List<String> words = new LinkedList<>();
            for (int i = 0; i < 40; i++) words.add("w" + round + "-" + i);
            if (round % 50 == 0) kept.add(new ArrayList<>(words.subList(0, 3)));
            for (String w : words) length += w.length();
        }
        System.out.println(length + " " + kept.size() + " " + kept.get(5));
    }

    public static void main(String[] args) {
        arrayList();
        failures();
        linked();
        queues();
        churn();
    }
}
