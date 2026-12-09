import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

// Sorting and the other work of java.util.Arrays and Collections, whose
// code is that of the JDK the test finds: arrays long enough for every
// way of the sort of primitives, and for the merging sort of objects.
public class JdkSorts {
    record Person(String name, int age) {}

    static long mix(long x) {
        x ^= x << 13;
        x ^= x >>> 7;
        x ^= x << 17;
        return x;
    }

    static boolean ascending(int[] a) {
        for (int i = 1; i < a.length; i++) if (a[i - 1] > a[i]) return false;
        return true;
    }

    static void primitives() {
        int[] numbers = new int[300];
        for (int i = 0; i < numbers.length; i++) numbers[i] = (i * 7919) % 1009;
        Arrays.sort(numbers);
        System.out.println(numbers[0] + " " + numbers[150] + " " + numbers[299] + " " + Arrays.binarySearch(numbers, numbers[77]) + " "
            + Arrays.binarySearch(numbers, -5) + " " + Arrays.hashCode(numbers));
        long seed = 88172645463325252L;
        for (int length : new int[] {0, 1, 2, 17, 47, 48, 200, 1000, 5000, 70000}) {
            int[] random = new int[length], runs = new int[length], few = new int[length];
            long sum = 0;
            for (int i = 0; i < length; i++) {
                seed = mix(seed);
                random[i] = (int) seed;
                runs[i] = i % 100 < 50 ? i : length - i;
                few[i] = (int) (seed >>> 60);
                sum += random[i];
            }
            Arrays.sort(random);
            Arrays.sort(runs);
            Arrays.sort(few);
            long after = 0;
            for (int x : random) after += x;
            System.out.println(length + " " + ascending(random) + ascending(runs) + ascending(few) + " " + (sum == after) + " "
                + (length > 2 ? random[length / 2] + " " + runs[length / 3] + " " + few[length - 2] : ""));
        }
        long[] longs = new long[2000];
        double[] doubles = new double[2000];
        char[] chars = new char[2000];
        short[] shorts = new short[2000];
        byte[] bytes = new byte[2000];
        float[] floats = new float[500];
        for (int i = 0; i < 2000; i++) {
            seed = mix(seed);
            longs[i] = seed;
            doubles[i] = i % 97 == 0 ? Double.NaN : i % 89 == 0 ? -0.0 : i % 83 == 0 ? 0.0 : (seed >> 20) / 1024.0;
            chars[i] = (char) seed;
            shorts[i] = (short) (seed >> 8);
            bytes[i] = (byte) (seed >> 16);
            if (i < 500) floats[i] = i % 50 == 0 ? Float.NaN : (int) (seed >> 40) / 8f;
        }
        Arrays.sort(longs);
        Arrays.sort(doubles);
        Arrays.sort(chars);
        Arrays.sort(shorts);
        Arrays.sort(bytes);
        Arrays.sort(floats);
        Arrays.sort(numbers, 10, 20);
        System.out.println(longs[0] + " " + longs[1999] + " " + doubles[0] + " " + doubles[1999] + " " + doubles[1000] + " " + (int) chars[5] + " "
            + shorts[1] + " " + bytes[1998] + " " + floats[0] + " " + floats[499] + " " + Arrays.binarySearch(doubles, 0.0));
        double[] ds = {3.5, -1.0, 2.25};
        Arrays.sort(ds);
        long[] filled = new long[5];
        Arrays.fill(filled, 7);
        Arrays.fill(filled, 1, 3, -2);
        int[] copy = Arrays.copyOf(numbers, 4), part = Arrays.copyOfRange(numbers, 298, 302);
        System.out.println(Arrays.toString(ds) + " " + Arrays.toString(filled) + " " + Arrays.toString(copy) + Arrays.toString(part) + " "
            + Arrays.equals(copy, part) + Arrays.equals(copy, copy.clone()) + " " + Arrays.toString((int[]) null) + " "
            + Arrays.deepToString(new int[][] {{1, 2}, {3}}) + " " + Arrays.mismatch(copy, new int[] {copy[0], copy[1], -9}));
    }

    static void objects() {
        String[] words = {"pear", "apple", "fig", "banana", "kiwi"};
        Arrays.sort(words);
        System.out.println(Arrays.toString(words) + " " + Arrays.binarySearch(words, "fig"));
        Arrays.sort(words, Comparator.comparing(String::length));
        System.out.println(Arrays.asList(words) + " " + Arrays.equals(words, words.clone()) + " " + Arrays.hashCode(words));
        // Long enough for the merging of runs, and sorted in a stable way.
        List<Person> people = new ArrayList<>();
        long seed = 2463534242L;
        for (int i = 0; i < 3000; i++) {
            seed = mix(seed);
            people.add(new Person("n" + i, (int) (seed >>> 58)));
        }
        List<Person> byAge = new ArrayList<>(people);
        byAge.sort(Comparator.comparingInt(Person::age));
        boolean stable = true;
        for (int i = 1; i < byAge.size(); i++) {
            Person a = byAge.get(i - 1), b = byAge.get(i);
            if (a.age() > b.age() || a.age() == b.age() && Integer.parseInt(a.name().substring(1)) > Integer.parseInt(b.name().substring(1))) stable = false;
        }
        Collections.sort(people, Comparator.comparing(Person::name).reversed());
        System.out.println(stable + " " + byAge.get(0) + " " + byAge.get(2999) + " " + people.get(0) + " " + people.get(2999));
        Integer[] boxed = new Integer[1000];
        for (int i = 0; i < boxed.length; i++) boxed[i] = (i * 7919) % 1009;
        Arrays.sort(boxed, Collections.reverseOrder());
        Arrays.sort(boxed, 100, 200);
        List<Integer> list = Arrays.asList(boxed);
        System.out.println(boxed[0] + " " + boxed[100] + " " + boxed[999] + " " + Collections.max(list) + " " + list.indexOf(500) + " "
            + Collections.binarySearch(new ArrayList<>(List.of(1, 4, 9, 16)), 9) + " " + Collections.binarySearch(List.of(1, 4), 3));
        try { Arrays.sort(new Object[] {"a", 1}); } catch (ClassCastException e) { System.out.println("cannot be compared"); }
        try { Arrays.sort(new int[3], 2, 9); } catch (ArrayIndexOutOfBoundsException e) { System.out.println(e.getMessage()); }
        try { Arrays.copyOfRange(new int[3], 2, 1); } catch (IllegalArgumentException e) { System.out.println(e.getMessage()); }
    }

    public static void main(String[] args) {
        primitives();
        objects();
    }
}
