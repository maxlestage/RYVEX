public class Interpreter {
    enum Kind {
        NUMBER, NAME, PLUS("+", 1), MINUS("-", 1), STAR("*", 2), SLASH("/", 2), PERCENT("%", 2), CARET("^", 3),
        LEFT("("), RIGHT(")"), COMMA(","), ASSIGN("="), END;

        final String symbol;
        final int precedence;

        Kind() {
            this(null, 0);
        }

        Kind(String symbol) {
            this(symbol, 0);
        }

        Kind(String symbol, int precedence) {
            this.symbol = symbol;
            this.precedence = precedence;
        }
    }

    static class Token {
        final Kind kind;
        final String text;
        final int at;

        Token(Kind kind, String text, int at) {
            this.kind = kind;
            this.text = text;
            this.at = at;
        }
    }

    static class SyntaxError extends RuntimeException {
        SyntaxError(String message, int at) {
            super(message + " at " + at);
        }
    }

    interface Node {
        long eval(Env env);

        String show();

        default int size() {
            return 1;
        }
    }

    static class Env {
        final String[] names = new String[16];
        final long[] values = new long[16];
        int count;

        long get(String name) {
            for (int i = 0; i < count; i++) {
                if (names[i].equals(name)) {
                    return values[i];
                }
            }
            throw new IllegalStateException("undefined variable " + name);
        }

        void set(String name, long value) {
            for (int i = 0; i < count; i++) {
                if (names[i].equals(name)) {
                    values[i] = value;
                    return;
                }
            }
            names[count] = name;
            values[count++] = value;
        }
    }

    static class Num implements Node {
        final long value;

        Num(long value) {
            this.value = value;
        }

        public long eval(Env env) {
            return value;
        }

        public String show() {
            return Long.toString(value);
        }
    }

    static class Var implements Node {
        final String name;

        Var(String name) {
            this.name = name;
        }

        public long eval(Env env) {
            return env.get(name);
        }

        public String show() {
            return name;
        }
    }

    static class Binary implements Node {
        final Kind op;
        final Node left, right;

        Binary(Kind op, Node left, Node right) {
            this.op = op;
            this.left = left;
            this.right = right;
        }

        public long eval(Env env) {
            long a = left.eval(env), b = right.eval(env);
            switch (op) {
                case PLUS: return a + b;
                case MINUS: return a - b;
                case STAR: return a * b;
                case SLASH: return a / b;
                case PERCENT: return a % b;
                case CARET: {
                    long r = 1;
                    for (long i = 0; i < b; i++) {
                        r *= a;
                    }
                    return r;
                }
                default: throw new IllegalStateException("not an operator: " + op);
            }
        }

        public String show() {
            return "(" + left.show() + " " + op.symbol + " " + right.show() + ")";
        }

        public int size() {
            return 1 + left.size() + right.size();
        }
    }

    static class Negate implements Node {
        final Node operand;

        Negate(Node operand) {
            this.operand = operand;
        }

        public long eval(Env env) {
            return -operand.eval(env);
        }

        public String show() {
            return "-" + operand.show();
        }

        public int size() {
            return 1 + operand.size();
        }
    }

    static class Call implements Node {
        final String function;
        final Node[] arguments;

        Call(String function, Node[] arguments) {
            this.function = function;
            this.arguments = arguments;
        }

        public long eval(Env env) {
            long[] v = new long[arguments.length];
            for (int i = 0; i < v.length; i++) {
                v[i] = arguments[i].eval(env);
            }
            switch (function) {
                case "max": return Math.max(v[0], v[1]);
                case "min": return Math.min(v[0], v[1]);
                case "abs": return Math.abs(v[0]);
                case "gcd": {
                    long a = v[0], b = v[1];
                    while (b != 0) {
                        long t = a % b;
                        a = b;
                        b = t;
                    }
                    return a;
                }
                default: throw new IllegalStateException("unknown function " + function);
            }
        }

        public String show() {
            StringBuilder sb = new StringBuilder(function).append('(');
            for (int i = 0; i < arguments.length; i++) {
                sb.append(i == 0 ? "" : ", ").append(arguments[i].show());
            }
            return sb.append(')').toString();
        }

        public int size() {
            int n = 1;
            for (Node a : arguments) {
                n += a.size();
            }
            return n;
        }
    }

    static class Assign implements Node {
        final String name;
        final Node value;

        Assign(String name, Node value) {
            this.name = name;
            this.value = value;
        }

        public long eval(Env env) {
            long v = value.eval(env);
            env.set(name, v);
            return v;
        }

        public String show() {
            return name + " = " + value.show();
        }
    }

    static class Parser {
        final String source;
        final Token[] tokens = new Token[64];
        int count, position;

        Parser(String source) {
            this.source = source;
            tokenize();
        }

        void tokenize() {
            int i = 0;
            while (i < source.length()) {
                char c = source.charAt(i);
                if (c == ' ') {
                    i++;
                } else if (Character.isDigit(c)) {
                    int start = i;
                    while (i < source.length() && Character.isDigit(source.charAt(i))) {
                        i++;
                    }
                    tokens[count++] = new Token(Kind.NUMBER, source.substring(start, i), start);
                } else if (Character.isLetter(c)) {
                    int start = i;
                    while (i < source.length() && Character.isLetterOrDigit(source.charAt(i))) {
                        i++;
                    }
                    tokens[count++] = new Token(Kind.NAME, source.substring(start, i), start);
                } else {
                    Kind found = null;
                    for (Kind k : Kind.values()) {
                        if (k.symbol != null && k.symbol.charAt(0) == c) {
                            found = k;
                        }
                    }
                    if (found == null) {
                        throw new SyntaxError("unexpected character '" + c + "'", i);
                    }
                    tokens[count++] = new Token(found, String.valueOf(c), i);
                    i++;
                }
            }
            tokens[count++] = new Token(Kind.END, "", source.length());
        }

        Token peek() {
            return tokens[position];
        }

        Token take(Kind kind) {
            Token t = tokens[position];
            if (t.kind != kind) {
                throw new SyntaxError("expected " + kind + " but found " + t.kind, t.at);
            }
            position++;
            return t;
        }

        Node statement() {
            Node n;
            if (peek().kind == Kind.NAME && tokens[position + 1].kind == Kind.ASSIGN) {
                String name = take(Kind.NAME).text;
                take(Kind.ASSIGN);
                n = new Assign(name, expression(1));
            } else {
                n = expression(1);
            }
            take(Kind.END);
            return n;
        }

        Node expression(int level) {
            Node left = unary();
            while (peek().kind.precedence >= level) {
                Kind op = peek().kind;
                position++;
                // The power associates to the right.
                Node right = expression(op == Kind.CARET ? op.precedence : op.precedence + 1);
                left = new Binary(op, left, right);
            }
            return left;
        }

        Node unary() {
            Token t = peek();
            switch (t.kind) {
                case MINUS:
                    position++;
                    return new Negate(unary());
                case NUMBER:
                    position++;
                    return new Num(Long.parseLong(t.text));
                case LEFT: {
                    position++;
                    Node inner = expression(1);
                    take(Kind.RIGHT);
                    return inner;
                }
                case NAME: {
                    position++;
                    if (peek().kind != Kind.LEFT) {
                        return new Var(t.text);
                    }
                    position++;
                    Node[] arguments = new Node[4];
                    int n = 0;
                    if (peek().kind != Kind.RIGHT) {
                        arguments[n++] = expression(1);
                        while (peek().kind == Kind.COMMA) {
                            position++;
                            arguments[n++] = expression(1);
                        }
                    }
                    take(Kind.RIGHT);
                    Node[] exact = new Node[n];
                    System.arraycopy(arguments, 0, exact, 0, n);
                    return new Call(t.text, exact);
                }
                default:
                    throw new SyntaxError("unexpected " + t.kind, t.at);
            }
        }
    }

    public static void main(String[] args) {
        String[] program = {"x = 6 * 7", "y = x - 2 ^ 3 ^ 2 + 1", "-(x + y) * 3 % 100", "max(x, abs(y)) / gcd(84, 36)",
            "z = (1 + 2) * (3 + 4) * (5 + 6)", "z / (x - 42)", "undefined + 1", "3 + * 4", "2 $ 3", "min(1, 2",
            "big = 9223372036854775807 + 1", "99999999999999999999", "nothing(1)", "max(1)", "x = x + 1", "x"};
        Env env = new Env();
        for (String line : program) {
            try {
                Node node = new Parser(line).statement();
                System.out.println(node.show() + " [" + node.size() + "] => " + node.eval(env));
            } catch (SyntaxError e) {
                System.out.println("syntax error: " + e.getMessage());
            } catch (ArithmeticException | IllegalStateException | NumberFormatException
                    | ArrayIndexOutOfBoundsException e) {
                System.out.println(e.getClass().getSimpleName() + ": " + e.getMessage());
            }
        }
        System.out.println(env.count + " variables");
    }
}
