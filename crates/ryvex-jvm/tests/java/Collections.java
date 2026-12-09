import java.util.Iterator;
import java.util.NoSuchElementException;
import java.util.function.Function;
import java.util.function.Predicate;

public class Collections {
    static class LinkedList<T> implements Iterable<T> {
        private static class Node<T> {
            T value;
            Node<T> next;

            Node(T value, Node<T> next) {
                this.value = value;
                this.next = next;
            }
        }

        private Node<T> head, tail;
        private int size;

        void addFirst(T value) {
            head = new Node<>(value, head);
            if (tail == null) {
                tail = head;
            }
            size++;
        }

        void addLast(T value) {
            Node<T> node = new Node<>(value, null);
            if (tail == null) {
                head = tail = node;
            } else {
                tail.next = node;
                tail = node;
            }
            size++;
        }

        T removeFirst() {
            if (head == null) {
                throw new NoSuchElementException("empty list");
            }
            T value = head.value;
            head = head.next;
            if (head == null) {
                tail = null;
            }
            size--;
            return value;
        }

        void reverse() {
            Node<T> previous = null, node = head;
            tail = head;
            while (node != null) {
                Node<T> next = node.next;
                node.next = previous;
                previous = node;
                node = next;
            }
            head = previous;
        }

        <R> LinkedList<R> map(Function<? super T, ? extends R> f) {
            LinkedList<R> out = new LinkedList<>();
            for (T t : this) {
                out.addLast(f.apply(t));
            }
            return out;
        }

        LinkedList<T> filter(Predicate<? super T> keep) {
            LinkedList<T> out = new LinkedList<>();
            for (T t : this) {
                if (keep.test(t)) {
                    out.addLast(t);
                }
            }
            return out;
        }

        public Iterator<T> iterator() {
            return new Iterator<T>() {
                Node<T> at = head;

                public boolean hasNext() {
                    return at != null;
                }

                public T next() {
                    if (at == null) {
                        throw new NoSuchElementException();
                    }
                    T value = at.value;
                    at = at.next;
                    return value;
                }
            };
        }

        public String toString() {
            StringBuilder sb = new StringBuilder("[");
            for (T t : this) {
                if (sb.length() > 1) {
                    sb.append(", ");
                }
                sb.append(t);
            }
            return sb.append(']').toString();
        }
    }

    static class Tree<K extends Comparable<K>, V> {
        private class Node {
            final K key;
            V value;
            Node left, right;
            int height = 1;

            Node(K key, V value) {
                this.key = key;
                this.value = value;
            }
        }

        private Node root;
        private int size;

        private int height(Node n) {
            return n == null ? 0 : n.height;
        }

        private void update(Node n) {
            n.height = 1 + Math.max(height(n.left), height(n.right));
        }

        private Node rotateRight(Node n) {
            Node l = n.left;
            n.left = l.right;
            l.right = n;
            update(n);
            update(l);
            return l;
        }

        private Node rotateLeft(Node n) {
            Node r = n.right;
            n.right = r.left;
            r.left = n;
            update(n);
            update(r);
            return r;
        }

        private Node balance(Node n) {
            update(n);
            int lean = height(n.left) - height(n.right);
            if (lean > 1) {
                if (height(n.left.left) < height(n.left.right)) {
                    n.left = rotateLeft(n.left);
                }
                return rotateRight(n);
            }
            if (lean < -1) {
                if (height(n.right.right) < height(n.right.left)) {
                    n.right = rotateRight(n.right);
                }
                return rotateLeft(n);
            }
            return n;
        }

        private Node put(Node n, K key, V value) {
            if (n == null) {
                size++;
                return new Node(key, value);
            }
            int c = key.compareTo(n.key);
            if (c < 0) {
                n.left = put(n.left, key, value);
            } else if (c > 0) {
                n.right = put(n.right, key, value);
            } else {
                n.value = value;
            }
            return balance(n);
        }

        void put(K key, V value) {
            root = put(root, key, value);
        }

        V get(K key) {
            Node n = root;
            while (n != null) {
                int c = key.compareTo(n.key);
                if (c == 0) {
                    return n.value;
                }
                n = c < 0 ? n.left : n.right;
            }
            return null;
        }

        private void walk(Node n, LinkedList<K> into) {
            if (n != null) {
                walk(n.left, into);
                into.addLast(n.key);
                walk(n.right, into);
            }
        }

        LinkedList<K> keys() {
            LinkedList<K> out = new LinkedList<>();
            walk(root, out);
            return out;
        }

        int height() {
            return height(root);
        }
    }

    public static void main(String[] args) {
        LinkedList<Integer> list = new LinkedList<>();
        for (int i = 0; i < 10; i++) {
            if (i % 2 == 0) {
                list.addLast(i);
            } else {
                list.addFirst(i);
            }
        }
        System.out.println(list + " " + list.size);
        list.reverse();
        System.out.println(list);
        System.out.println(list.map(x -> x * x).filter(x -> x % 3 != 0) + " " + list.map(x -> "<" + x + ">"));
        int sum = 0;
        for (int x : list) {
            sum += x;
        }
        System.out.println(sum + " " + list.removeFirst() + " " + list.removeFirst() + " " + list);
        LinkedList<String> empty = new LinkedList<>();
        try {
            empty.removeFirst();
        } catch (NoSuchElementException e) {
            System.out.println(e.getMessage() + " " + empty + " " + empty.iterator().hasNext());
        }
        try {
            empty.iterator().next();
        } catch (NoSuchElementException e) {
            System.out.println(e);
        }

        Tree<Integer, String> tree = new Tree<>();
        int key = 7;
        for (int i = 0; i < 500; i++) {
            key = (key * 31 + 11) % 1009;
            tree.put(key, "v" + i);
        }
        System.out.println(tree.size + " " + tree.height() + " " + tree.get(7) + " " + tree.get(228) + " "
                + tree.get(-1));
        int previous = -1, count = 0;
        boolean sorted = true;
        long keySum = 0;
        for (int k : tree.keys()) {
            sorted &= k > previous;
            previous = k;
            keySum += k;
            count++;
        }
        System.out.println(sorted + " " + count + " " + keySum + " " + previous);
        Tree<String, Integer> words = new Tree<>();
        String[] text = {"the", "quick", "brown", "fox", "jumps", "over", "the", "lazy", "dog", "the", "end"};
        for (String w : text) {
            Integer seen = words.get(w);
            words.put(w, seen == null ? 1 : seen + 1);
        }
        for (String w : words.keys()) {
            System.out.print(w + "=" + words.get(w) + " ");
        }
        System.out.println();
    }
}
