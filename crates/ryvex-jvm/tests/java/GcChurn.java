// Programs that allocate many times the heap they are given, with a part
// of what they made alive at every moment.
public class GcChurn {
    static final class Tree {
        final Tree left, right;
        final int value;

        Tree(Tree left, Tree right, int value) {
            this.left = left;
            this.right = right;
            this.value = value;
        }

        static Tree make(int depth, int value) {
            return depth == 0 ? new Tree(null, null, value) : new Tree(make(depth - 1, 2 * value), make(depth - 1, 2 * value + 1), value);
        }

        int check() {
            return left == null ? value : value + left.check() - right.check();
        }
    }

    static final class Link {
        long value;
        Link next;
        Link other;

        Link(long value) {
            this.value = value;
        }
    }

    static final class Entry {
        final Integer key;
        String value;
        Entry next;

        Entry(Integer key, String value, Entry next) {
            this.key = key;
            this.value = value;
            this.next = next;
        }
    }

    static final class Table {
        Entry[] buckets = new Entry[16];
        int size;

        String put(Integer key, String value) {
            int at = key.hashCode() & (buckets.length - 1);
            for (Entry e = buckets[at]; e != null; e = e.next) {
                if (e.key.equals(key)) {
                    String old = e.value;
                    e.value = value;
                    return old;
                }
            }
            buckets[at] = new Entry(key, value, buckets[at]);
            if (++size > 2 * buckets.length) {
                grow();
            }
            return null;
        }

        String remove(Integer key) {
            int at = key.hashCode() & (buckets.length - 1);
            Entry before = null;
            for (Entry e = buckets[at]; e != null; before = e, e = e.next) {
                if (e.key.equals(key)) {
                    if (before == null) {
                        buckets[at] = e.next;
                    } else {
                        before.next = e.next;
                    }
                    size--;
                    return e.value;
                }
            }
            return null;
        }

        void grow() {
            Entry[] old = buckets;
            buckets = new Entry[2 * old.length];
            for (Entry head : old) {
                for (Entry e = head; e != null; e = e.next) {
                    int at = e.key.hashCode() & (buckets.length - 1);
                    buckets[at] = new Entry(e.key, e.value, buckets[at]);
                }
            }
        }
    }

    static long seed = 42;

    static int random(int n) {
        seed = seed * 6364136223846793005L + 1442695040888963407L;
        return (int) ((seed >>> 33) % n);
    }

    static long bytes;

    // Trees made and dropped, beside one that stays.
    static void trees() {
        Tree kept = Tree.make(8, 1);
        long total = 0;
        for (int i = 0; i < 260; i++) {
            Tree t = Tree.make(7, i);
            total += t.check();
            if (i % 64 == 0) {
                kept = Tree.make(8, i + 1);
            }
        }
        bytes += 260L * 255 * 32;
        System.out.println("trees " + total + " " + kept.check());
    }

    // A queue that keeps its length while everything in it is replaced.
    static void queue() {
        Link head = new Link(0);
        Link tail = head;
        for (int i = 1; i < 400; i++) {
            tail.next = new Link(i);
            tail = tail.next;
        }
        long total = 0;
        for (int i = 0; i < 150000; i++) {
            total += head.value;
            head = head.next;
            tail.next = new Link(i ^ total);
            tail = tail.next;
        }
        bytes += 150000L * 32;
        int length = 0;
        for (Link l = head; l != null; l = l.next) {
            length++;
        }
        System.out.println("queue " + total + " " + length);
    }

    // Arrays of all sizes, the large ones in pages of their own, in a
    // table whose entries are replaced at random.
    static void arrays() {
        int[][] table = new int[12][];
        byte[][] bytesTable = new byte[6][];
        long total = 0;
        for (int i = 0; i < 9000; i++) {
            int size = i % 9 == 0 ? 600 + random(700) : random(120);
            int[] made = new int[size];
            for (int k = 0; k < size; k += 16) {
                made[k] = i + k;
            }
            bytes += 16 + 4L * size;
            table[random(table.length)] = made;
            if (i % 50 == 0) {
                byte[] block = new byte[3000 + random(5000)];
                block[block.length - 1] = (byte) i;
                bytesTable[random(bytesTable.length)] = block;
                bytes += block.length;
            }
            int[] seen = table[random(table.length)];
            if (seen != null && seen.length > 0) {
                total += seen[0] + seen.length;
            }
        }
        for (byte[] block : bytesTable) {
            total += block == null ? 0 : block[block.length - 1] + block.length;
        }
        long[][][] deep = null;
        for (int i = 0; i < 60; i++) {
            deep = new long[3][5][7 + i % 4];
            deep[2][4][6] = i;
            bytes += 3 * 5 * (16 + 8 * 8);
        }
        System.out.println("arrays " + total + " " + deep[2][4][6] + " " + deep[1][3].length);
    }

    // Strings: every one is made of new arrays.
    static void strings() {
        String[] window = new String[40];
        int hash = 0;
        for (int i = 0; i < 12000; i++) {
            StringBuilder b = new StringBuilder();
            b.append("item ").append(i).append('/').append(i * 0.25).append(' ').append((long) i * i);
            String s = b.toString();
            if (i % 3 == 0) {
                s = s.substring(2) + window[random(window.length)];
                s = s.length() > 60 ? s.substring(0, 60) : s;
            }
            window[i % window.length] = s;
            hash = hash * 31 + s.hashCode();
            bytes += 150;
        }
        System.out.println("strings " + hash + " " + window[7] + " " + window[39].toUpperCase());
    }

    // Rings and pairs that refer to each other and that nothing else
    // refers to.
    static void cycles() {
        long total = 0;
        Link kept = null;
        for (int i = 0; i < 4000; i++) {
            Link first = new Link(i);
            Link last = first;
            for (int k = 0; k < 12; k++) {
                Link l = new Link(k);
                l.next = last;
                l.other = first;
                last.other = l;
                last = l;
            }
            first.next = last;
            total += last.other.value + first.other.value;
            if (i % 1000 == 999) {
                kept = first;
            }
        }
        bytes += 4000L * 13 * 32;
        int around = 0;
        for (Link l = kept.next; l != kept; l = l.next) {
            around++;
        }
        System.out.println("cycles " + total + " " + around + " " + kept.value);
    }

    // A map with boxed keys, filled and emptied.
    static void map() {
        Table table = new Table();
        long total = 0;
        for (int i = 0; i < 40000; i++) {
            int key = random(1500);
            if (i % 3 == 2) {
                String old = table.remove(key);
                total += old == null ? 0 : old.length();
            } else {
                String old = table.put(key, "v" + i);
                total += old == null ? 1 : old.charAt(1);
            }
            bytes += 90;
        }
        System.out.println("map " + total + " " + table.size + " " + table.buckets.length);
    }

    // More objects reachable at once, each with references of its own,
    // than the collector can note: it has to walk the heap for the rest.
    static void wide() {
        Link[] all = new Link[1200];
        for (int i = 0; i < all.length; i++) {
            all[i] = new Link(i);
            all[i].other = new Link(-2L * i);
        }
        for (int i = 0; i < all.length; i++) {
            all[i].next = all[(i * 7 + 1) % all.length];
        }
        long total = 0;
        for (int round = 0; round < 40; round++) {
            for (int i = 0; i < 300; i++) {
                total += new Link(i).value + new int[20].length;
            }
            bytes += 300L * (32 + 96);
            Link l = all[round];
            for (int i = 0; i < 500; i++) {
                total += l.value + l.other.value;
                l = l.next;
            }
        }
        System.out.println("wide " + total);
    }

    public static void main(String[] args) {
        for (int round = 0; round < 2; round++) {
            trees();
            queue();
            arrays();
            strings();
            cycles();
            map();
            wide();
        }
        Runtime runtime = Runtime.getRuntime();
        System.gc();
        boolean sane = runtime.freeMemory() > 0 && runtime.freeMemory() <= runtime.totalMemory()
                && runtime.totalMemory() <= runtime.maxMemory();
        System.out.println("at least " + bytes / (1 << 20) + " MiB allocated, " + sane);
    }
}
