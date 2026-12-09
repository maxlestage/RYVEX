public class WordFrequency {
    static final String TEXT = "It was the best of times, it was the worst of times, it was the age of wisdom, "
            + "it was the age of foolishness, it was the epoch of belief, it was the epoch of incredulity, "
            + "it was the season of Light, it was the season of Darkness, it was the spring of hope, "
            + "it was the winter of despair, we had everything before us, we had nothing before us, "
            + "we were all going direct to Heaven, we were all going direct the other way - in short, "
            + "the period was so far like the present period, that some of its noisiest authorities "
            + "insisted on its being received, for good or for evil, in the superlative degree of comparison only.";

    static class Entry {
        final String word;
        int count;
        Entry next;

        Entry(String word, Entry next) {
            this.word = word;
            this.count = 1;
            this.next = next;
        }
    }

    static class Counts {
        Entry[] buckets = new Entry[8];
        int size;

        void add(String word) {
            int h = (word.hashCode() & 0x7fffffff) % buckets.length;
            for (Entry e = buckets[h]; e != null; e = e.next) {
                if (e.word.equals(word)) {
                    e.count++;
                    return;
                }
            }
            buckets[h] = new Entry(word, buckets[h]);
            if (++size > buckets.length * 3 / 4) {
                grow();
            }
        }

        void grow() {
            Entry[] old = buckets;
            buckets = new Entry[old.length * 2];
            for (Entry chain : old) {
                while (chain != null) {
                    Entry next = chain.next;
                    int h = (chain.word.hashCode() & 0x7fffffff) % buckets.length;
                    chain.next = buckets[h];
                    buckets[h] = chain;
                    chain = next;
                }
            }
        }

        Entry[] sorted() {
            Entry[] all = new Entry[size];
            int n = 0;
            for (Entry chain : buckets) {
                for (Entry e = chain; e != null; e = e.next) {
                    all[n++] = e;
                }
            }
            sort(all, 0, n - 1);
            return all;
        }

        static boolean before(Entry a, Entry b) {
            return a.count != b.count ? a.count > b.count : a.word.compareTo(b.word) < 0;
        }

        static void sort(Entry[] a, int lo, int hi) {
            if (lo >= hi) {
                return;
            }
            Entry pivot = a[(lo + hi) >>> 1];
            int i = lo, j = hi;
            while (i <= j) {
                while (before(a[i], pivot)) {
                    i++;
                }
                while (before(pivot, a[j])) {
                    j--;
                }
                if (i <= j) {
                    Entry t = a[i];
                    a[i] = a[j];
                    a[j] = t;
                    i++;
                    j--;
                }
            }
            sort(a, lo, j);
            sort(a, i, hi);
        }
    }

    public static void main(String[] args) {
        Counts counts = new Counts();
        int words = 0, letters = 0, longest = 0;
        StringBuilder word = new StringBuilder();
        for (int i = 0; i <= TEXT.length(); i++) {
            char c = i < TEXT.length() ? TEXT.charAt(i) : ' ';
            if (Character.isLetter(c)) {
                word.append(Character.toLowerCase(c));
            } else if (word.length() > 0) {
                counts.add(word.toString());
                words++;
                letters += word.length();
                longest = Math.max(longest, word.length());
                word.setLength(0);
            }
        }
        System.out.println(words + " words, " + counts.size + " distinct, " + letters + " letters, longest " + longest
                + ", " + counts.buckets.length + " buckets");
        Entry[] sorted = counts.sorted();
        for (int i = 0; i < sorted.length; i++) {
            Entry e = sorted[i];
            if (i < 12 || e.word.length() == longest) {
                StringBuilder bar = new StringBuilder();
                for (int k = 0; k < e.count; k++) {
                    bar.append('#');
                }
                System.out.println(e.word + " ".repeat(14 - e.word.length()) + e.count + " " + bar);
            }
        }
        int once = 0;
        for (Entry e : sorted) {
            if (e.count == 1) {
                once++;
            }
        }
        System.out.println(once + " words appear once; the mean length is " + (double) letters / words);
    }
}
