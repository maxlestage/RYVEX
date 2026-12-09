import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.LongStream;
import java.util.stream.Stream;

// Streams, sequential: whose code is that of java.util.stream of the JDK
// the test finds.
public class JdkStreams {
    record City(String name, String country, int people) {}

    static void ranges() {
        System.out.println(IntStream.range(0, 10).sum() + " " + IntStream.rangeClosed(1, 5).reduce(1, (a, b) -> a * b) + " "
            + IntStream.range(0, 0).sum() + " " + IntStream.range(0, 100).filter(i -> i % 7 == 0).count());
        System.out.println(Arrays.toString(IntStream.range(0, 6).map(i -> i * i).toArray()));
        System.out.println(IntStream.of(3, 1, 4, 1, 5, 9, 2, 6).max().getAsInt() + " " + IntStream.of(3, 1, 4).min().getAsInt()
            + " " + IntStream.of(1, 2, 3, 4).average().getAsDouble() + " " + IntStream.empty().max().isPresent());
        System.out.println(IntStream.rangeClosed(1, 5).boxed().collect(Collectors.toList()));
        System.out.println(IntStream.range(0, 5).mapToObj(i -> "n" + i).collect(Collectors.joining(", ", "[", "]")));
        System.out.println(LongStream.rangeClosed(1, 20).reduce(1L, (a, b) -> a * b));
        System.out.println(IntStream.iterate(1, i -> i * 2).limit(10).sum() + " " + IntStream.range(0, 20).skip(15).sum());
        System.out.println(IntStream.of(5, 3, 5, 1, 3).distinct().sorted().boxed().toList());
        System.out.println(IntStream.range(0, 10).anyMatch(i -> i > 8) + " " + IntStream.range(0, 10).allMatch(i -> i < 5) + " "
            + IntStream.range(0, 10).noneMatch(i -> i > 10));
        System.out.println(IntStream.range(0, 5).summaryStatistics());
        System.out.println("hello".chars().filter(c -> c == 'l').count() + " "
            + "abc".chars().mapToObj(c -> String.valueOf((char) (c + 1))).collect(Collectors.joining()));
    }

    static void lists() {
        List<String> words = List.of("apple", "banana", "cherry", "date", "elderberry", "fig", "grape");
        System.out.println(words.stream().map(String::toUpperCase).collect(Collectors.toList()));
        System.out.println(words.stream().filter(w -> w.length() > 4).map(String::length).collect(Collectors.toList()));
        System.out.println(words.stream().mapToInt(String::length).sum());
        System.out.println(words.stream().collect(Collectors.joining("-")));
        System.out.println(words.stream().sorted((a, b) -> b.compareTo(a)).limit(3).toList());
        System.out.println(words.stream().filter(w -> w.contains("e")).count());
        Optional<String> longest = words.stream().reduce((a, b) -> a.length() >= b.length() ? a : b);
        System.out.println(longest.get() + " " + words.stream().findFirst().get() + " "
            + words.stream().filter(w -> w.startsWith("z")).findAny().isPresent());
        System.out.println(Stream.of(1, 2, 3, 4).map(i -> i * 10).reduce(0, Integer::sum));
        System.out.println(Arrays.stream(new int[] {4, 5, 6}).map(i -> -i).boxed().toList());
        System.out.println(Arrays.stream(new String[] {"b", "a", "c"}).sorted().collect(Collectors.joining()));
        List<List<Integer>> nested = List.of(List.of(1, 2), List.of(3), List.of(), List.of(4, 5, 6));
        System.out.println(nested.stream().flatMap(List::stream).map(i -> i + 1).toList());
        List<Integer> peeked = new ArrayList<>();
        System.out.println(Stream.of(3, 2, 1).peek(peeked::add).map(i -> i * i).toList() + " " + peeked);
        System.out.println(Stream.iterate(1, i -> i < 50, i -> i * 3).toList());
        System.out.println(Stream.generate(() -> "x").limit(4).collect(Collectors.joining()));
        System.out.println(words.stream().map(String::length).distinct().count());
    }

    static void collectors() {
        List<City> cities = List.of(new City("Paris", "FR", 2100), new City("Lyon", "FR", 520), new City("Madrid", "ES", 3300),
            new City("Sevilla", "ES", 690), new City("Berlin", "DE", 3600), new City("Nice", "FR", 340));
        Map<String, List<String>> byCountry = cities.stream().collect(
            Collectors.groupingBy(City::country, TreeMap::new, Collectors.mapping(City::name, Collectors.toList())));
        System.out.println(byCountry);
        Map<String, Integer> people = cities.stream().collect(
            Collectors.groupingBy(City::country, TreeMap::new, Collectors.summingInt(City::people)));
        System.out.println(people);
        Map<String, Long> counts = new TreeMap<>(cities.stream().collect(Collectors.groupingBy(City::country, Collectors.counting())));
        System.out.println(counts);
        Map<Boolean, List<String>> big = cities.stream().collect(
            Collectors.partitioningBy(c -> c.people() > 1000, Collectors.mapping(City::name, Collectors.toList())));
        System.out.println(big);
        Map<String, Integer> sizes = new TreeMap<>(cities.stream().collect(Collectors.toMap(City::name, City::people)));
        System.out.println(sizes);
        System.out.println(cities.stream().map(City::name).collect(Collectors.toSet()).size());
        System.out.println(cities.stream().mapToInt(City::people).max().getAsInt() + " "
            + cities.stream().max((a, b) -> Integer.compare(a.people(), b.people())).get().name());
        System.out.println(cities.stream().collect(Collectors.averagingInt(City::people)));
        System.out.println(cities.stream().sorted(java.util.Comparator.comparing(City::people)).map(City::name).toList());
        long sum = 0;
        for (int i = 0; i < 200; i++) {
            final int k = i;
            sum += IntStream.range(0, 50).filter(j -> (j + k) % 3 == 0).map(j -> j * k).sum();
        }
        System.out.println("sum " + sum);
    }

    enum Size { SMALL, MEDIUM, LARGE }

    // EnumMap and EnumSet, which ask the class library for the constants
    // of an enum.
    static void enums() {
        Map<Size, List<String>> bySize = List.of("ox", "cat", "horse", "elephant", "ant", "whale").stream().collect(
            Collectors.groupingBy(w -> w.length() < 4 ? Size.SMALL : w.length() < 6 ? Size.MEDIUM : Size.LARGE,
                () -> new java.util.EnumMap<>(Size.class), Collectors.toList()));
        System.out.println(bySize + " " + bySize.getClass().getSimpleName());
        java.util.EnumSet<Size> some = java.util.EnumSet.of(Size.LARGE, Size.SMALL);
        System.out.println(some + " " + java.util.EnumSet.complementOf(some) + " " + java.util.EnumSet.allOf(Size.class).size()
            + " " + some.contains(Size.MEDIUM) + " " + java.util.EnumSet.range(Size.SMALL, Size.MEDIUM));
    }

    public static void main(String[] args) {
        enums();
        ranges();
        lists();
        collectors();
    }
}
