// A calculator: a recursive-descent parser that reports every error with
// an exception, variables in a map, functions, and a driver that goes on
// after each error.
#include <cmath>
#include <cstdio>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

class ParseError : public std::runtime_error {
public:
    std::size_t at;
    ParseError(const std::string& what, std::size_t where) : std::runtime_error(what), at(where) {}
};

class EvalError : public std::runtime_error {
public:
    explicit EvalError(const std::string& what) : std::runtime_error(what) {}
};

struct Node {
    virtual ~Node() { live--; }
    Node() { live++; }
    virtual double eval(const std::map<std::string, double>& vars) const = 0;
    static int live;
};
int Node::live = 0;

typedef std::unique_ptr<Node> NodePtr;

struct Number : Node {
    double value;
    explicit Number(double v) : value(v) {}
    double eval(const std::map<std::string, double>&) const override { return value; }
};

struct Variable : Node {
    std::string name;
    explicit Variable(std::string n) : name(std::move(n)) {}
    double eval(const std::map<std::string, double>& vars) const override {
        auto it = vars.find(name);
        if (it == vars.end()) throw EvalError("unknown variable " + name);
        return it->second;
    }
};

struct Binary : Node {
    char op;
    NodePtr left, right;
    Binary(char o, NodePtr l, NodePtr r) : op(o), left(std::move(l)), right(std::move(r)) {}
    double eval(const std::map<std::string, double>& vars) const override {
        double a = left->eval(vars), b = right->eval(vars);
        switch (op) {
        case '+': return a + b;
        case '-': return a - b;
        case '*': return a * b;
        case '/':
            if (b == 0) throw EvalError("division by zero");
            return a / b;
        default: return std::pow(a, b);
        }
    }
};

struct Call : Node {
    std::string name;
    std::vector<NodePtr> args;
    double eval(const std::map<std::string, double>& vars) const override {
        std::vector<double> v;
        for (const NodePtr& a : args) v.push_back(a->eval(vars));
        if (name == "sqrt" && v.size() == 1) {
            if (v[0] < 0) throw EvalError("sqrt of a negative number");
            return std::sqrt(v[0]);
        }
        if (name == "max" && !v.empty()) {
            double m = v[0];
            for (double x : v) m = x > m ? x : m;
            return m;
        }
        if (name == "abs" && v.size() == 1) return std::fabs(v[0]);
        throw EvalError("no function " + name + " of " + std::to_string(v.size()) + " arguments");
    }
};

class Parser {
    const std::string& text;
    std::size_t pos = 0;
    int depth = 0;

    void spaces() {
        while (pos < text.size() && text[pos] == ' ') pos++;
    }
    bool eat(char c) {
        spaces();
        if (pos < text.size() && text[pos] == c) {
            pos++;
            return true;
        }
        return false;
    }
    void expect(char c) {
        if (!eat(c)) throw ParseError(std::string("expected `") + c + "`", pos);
    }

    NodePtr primary() {
        spaces();
        if (pos >= text.size()) throw ParseError("unexpected end", pos);
        char c = text[pos];
        if (c == '(') {
            pos++;
            if (++depth > 20) throw ParseError("too deep", pos);
            NodePtr e = sum();
            depth--;
            expect(')');
            return e;
        }
        if (c == '-') {
            pos++;
            return NodePtr(new Binary('-', NodePtr(new Number(0)), primary()));
        }
        if (c >= '0' && c <= '9') {
            std::size_t used = 0;
            double v = std::stod(text.substr(pos), &used);
            pos += used;
            return NodePtr(new Number(v));
        }
        if ((c >= 'a' && c <= 'z') || c == '_') {
            std::size_t start = pos;
            while (pos < text.size() && ((text[pos] >= 'a' && text[pos] <= 'z') || text[pos] == '_')) pos++;
            std::string name = text.substr(start, pos - start);
            if (!eat('(')) return NodePtr(new Variable(name));
            std::unique_ptr<Call> call(new Call);
            call->name = name;
            if (!eat(')')) {
                do {
                    call->args.push_back(sum());
                } while (eat(','));
                expect(')');
            }
            return call;
        }
        throw ParseError(std::string("unexpected `") + c + "`", pos);
    }

    NodePtr power() {
        NodePtr base = primary();
        if (eat('^')) return NodePtr(new Binary('^', std::move(base), power()));
        return base;
    }

    NodePtr product() {
        NodePtr left = power();
        for (;;) {
            if (eat('*')) left.reset(new Binary('*', std::move(left), power()));
            else if (eat('/')) left.reset(new Binary('/', std::move(left), power()));
            else return left;
        }
    }

    NodePtr sum() {
        NodePtr left = product();
        for (;;) {
            if (eat('+')) left.reset(new Binary('+', std::move(left), product()));
            else if (eat('-')) left.reset(new Binary('-', std::move(left), product()));
            else return left;
        }
    }

public:
    explicit Parser(const std::string& t) : text(t) {}
    NodePtr parse() {
        NodePtr e = sum();
        spaces();
        if (pos != text.size()) throw ParseError("trailing text", pos);
        return e;
    }
};

int main() {
    std::map<std::string, double> vars;
    vars["pi"] = 3.25;
    vars["x"] = 4;
    const char* lines[] = {
        "1 + 2 * 3",
        "(1 + 2) * 3",
        "2 ^ 3 ^ 2",
        "x * x - pi",
        "sqrt(x) + max(1, x, 3) - abs(-2.5)",
        "1 / (x - 4)",
        "1 +",
        "(1 + 2",
        "3 $ 4",
        "y + 1",
        "sqrt(0 - 1)",
        "frob(1, 2)",
        "max()",
        "((((((((((((((((((((((1))))))))))))))))))))))",
        "1 2",
        "max(1, (2 + ), 3)",
        "-x ^ 2 + 10 / 4",
    };
    int errors = 0;
    double total = 0;
    for (const char* line : lines) {
        std::string text(line);
        try {
            NodePtr tree = Parser(text).parse();
            double v = tree->eval(vars);
            total += v;
            std::printf("%-48s = %g\n", line, v);
        } catch (const ParseError& e) {
            errors++;
            std::printf("%-48s : parse error at %zu: %s\n", line, e.at, e.what());
        } catch (const EvalError& e) {
            errors += 100;
            std::printf("%-48s : %s\n", line, e.what());
        }
        if (Node::live != 0) std::printf("%d nodes leaked\n", Node::live);
    }
    std::printf("total %g, errors %d\n", total, errors);
    return errors % 100;
}
