import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.atomic.LongAdder;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.LongStream;
import java.util.stream.Stream;

// Parallel streams and the parallel methods of Arrays, in the common pool.
public class ThreadsParallel {
    record Point(int x, int y) {}

    public static void main(String[] args) {
        System.out.println("sum " + IntStream.range(0, 1_000_000).parallel().sum());
        System.out.println("long sum " + LongStream.rangeClosed(1, 2_000_000).parallel().map(x -> x * x % 1000).sum());
        System.out.println("count " + IntStream.range(0, 300_000).parallel().filter(x -> x % 7 == 3).count());
        System.out.println("max " + IntStream.range(0, 100_000).parallel().map(x -> (x * 37) % 99_991).max().getAsInt());
        System.out.println("average " + IntStream.rangeClosed(1, 1000).parallel().average().getAsDouble());
        System.out.println("statistics " + IntStream.range(0, 50_000).parallel().summaryStatistics());

        List<Integer> list = new ArrayList<>();
        for (int i = 0; i < 20_000; i++) list.add((i * 7919) % 20_011);
        List<Integer> doubled = list.parallelStream().map(x -> x * 2).collect(Collectors.toList());
        System.out.println("map collect " + doubled.size() + " " + doubled.subList(0, 5) + " " + doubled.get(19_999));
        System.out.println("filter toList " + list.parallelStream().filter(x -> x % 1000 == 1).sorted().toList());
        System.out.println("reduce " + list.parallelStream().reduce(0, Integer::sum));
        System.out.println("joining " + list.parallelStream().limit(8).map(String::valueOf).collect(Collectors.joining(",", "[", "]")));
        System.out.println("sorted " + list.parallelStream().sorted(Comparator.reverseOrder()).limit(5).toList());
        System.out.println("distinct " + list.parallelStream().map(x -> x % 100).distinct().count());
        System.out.println("anyMatch " + list.parallelStream().anyMatch(x -> x == 20_010) + " allMatch " + list.parallelStream().allMatch(x -> x >= 0));
        System.out.println("findFirst " + list.parallelStream().filter(x -> x > 20_000).findFirst().get());
        Map<Integer, Long> groups = list.parallelStream().collect(Collectors.groupingBy(x -> x % 5, TreeMap::new, Collectors.counting()));
        System.out.println("groupingBy " + groups);
        ConcurrentMap<Boolean, List<Integer>> parts = list.parallelStream().filter(x -> x < 50).collect(Collectors.groupingByConcurrent(x -> x % 2 == 0));
        System.out.println("groupingByConcurrent " + new TreeMap<>(parts).keySet() + " " + (parts.get(true).size() + parts.get(false).size()));
        Set<Integer> set = IntStream.range(0, 5000).parallel().boxed().collect(Collectors.toSet());
        System.out.println("toSet " + set.size());
        System.out.println("toArray " + Arrays.toString(Stream.of("d", "a", "c", "b").parallel().sorted().toArray(String[]::new)));
        StringBuilder ordered = new StringBuilder();
        IntStream.range(0, 20).parallel().map(x -> x * x).forEachOrdered(x -> ordered.append(x).append(' '));
        System.out.println("forEachOrdered " + ordered.toString().trim());
        LongAdder adder = new LongAdder();
        IntStream.range(0, 100_000).parallel().forEach(adder::add);
        System.out.println("forEach " + adder.sum());
        List<Point> points = IntStream.range(0, 1000).parallel().mapToObj(i -> new Point(i % 31, i % 17)).toList();
        System.out.println("records " + points.get(999) + " " + points.parallelStream().mapToInt(Point::x).sum());
        System.out.println("sequential again " + IntStream.range(0, 10).parallel().sequential().boxed().toList());

        // Arrays.parallelSort, above the size it sorts in one thread.
        int[] ints = new int[100_000];
        long seed = 42;
        for (int i = 0; i < ints.length; i++) {
            seed = seed * 6364136223846793005L + 1442695040888963407L;
            ints[i] = (int) (seed >> 32);
        }
        int[] copy = ints.clone();
        Arrays.parallelSort(ints);
        Arrays.sort(copy);
        System.out.println("parallelSort int " + Arrays.equals(ints, copy) + " " + ints[0] + " " + ints[ints.length - 1]);
        double[] doubles = new double[40_000];
        for (int i = 0; i < doubles.length; i++) doubles[i] = Math.floorMod(i * 7_919L, 40_009) / 3.0;
        Arrays.parallelSort(doubles);
        System.out.println("parallelSort double " + doubles[0] + " " + doubles[doubles.length - 1]);
        String[] words = new String[30_000];
        for (int i = 0; i < words.length; i++) words[i] = "w" + (i * 7_919) % 30_011;
        Arrays.parallelSort(words, Comparator.comparing(String::length).thenComparing(Comparator.reverseOrder()));
        System.out.println("parallelSort objects " + words[0] + " " + words[words.length - 1]);
        long[] prefix = new long[50_000];
        Arrays.parallelSetAll(prefix, i -> i % 10);
        Arrays.parallelPrefix(prefix, Long::sum);
        System.out.println("parallelPrefix " + prefix[prefix.length - 1]);

        BigInteger big = BigInteger.ONE.shiftLeft(200_000).subtract(BigInteger.valueOf(12345));
        BigInteger square = big.parallelMultiply(big);
        System.out.println("parallelMultiply " + square.equals(big.multiply(big)) + " " + square.bitLength());
    }
}
