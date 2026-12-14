// The exceptions of the standard library, its containers and its strings.
#include <cstdio>
#include <exception>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

class ConfigError : public std::runtime_error {
    int line_;

public:
    ConfigError(const std::string& what, int line) : std::runtime_error(what), line_(line) {}
    int line() const { return line_; }
};

static std::map<std::string, int> parse(const std::vector<std::string>& lines) {
    std::map<std::string, int> out;
    int n = 0;
    for (const std::string& l : lines) {
        n++;
        std::size_t eq = l.find('=');
        if (eq == std::string::npos) throw ConfigError("no `=` in `" + l + "`", n);
        std::string key = l.substr(0, eq);
        try {
            out[key] = std::stoi(l.substr(eq + 1));
        } catch (const std::invalid_argument&) {
            throw ConfigError("the value of " + key + " is not a number", n);
        } catch (const std::out_of_range&) {
            throw ConfigError("the value of " + key + " is too large", n);
        }
    }
    return out;
}

static void report(const std::vector<std::string>& lines) {
    try {
        std::map<std::string, int> m = parse(lines);
        long sum = 0;
        for (const auto& kv : m) sum += kv.second;
        std::printf("%zu keys, sum %ld, width %d\n", m.size(), sum, m.at("width"));
    } catch (const ConfigError& e) {
        std::printf("line %d: %s\n", e.line(), e.what());
    } catch (const std::exception& e) {
        std::printf("std::exception: %s\n", e.what());
    }
}

struct Resource {
    std::string name;
    explicit Resource(std::string n) : name(std::move(n)) { std::printf("open %s\n", name.c_str()); }
    ~Resource() { std::printf("close %s\n", name.c_str()); }
};

static std::size_t smart(int fail) {
    std::unique_ptr<Resource> a(new Resource("a"));
    std::shared_ptr<Resource> b = std::make_shared<Resource>("b with a name longer than the small buffer");
    std::vector<std::string> v;
    for (int i = 0; i < 20; i++) v.push_back(std::string(i, 'x') + std::to_string(i));
    if (fail == 1) throw std::logic_error("logic");
    if (fail == 2) return v.at(100).size();
    if (fail == 3) throw std::length_error(v[19]);
    std::string s;
    if (fail == 4) s.replace(10, 1, "y");
    return v.size() + b->name.size();
}

int main() {
    report({"width=10", "height=20", "depth=30"});
    report({"width=10", "height"});
    report({"width=ten"});
    report({"width=99999999999999999999"});
    report({"height=5"});
    for (int i = 0; i <= 4; i++) {
        try {
            std::printf("smart %zu\n", smart(i));
        } catch (const std::out_of_range& e) {
            std::printf("out_of_range\n");
        } catch (const std::logic_error& e) {
            std::printf("logic_error: %s\n", e.what());
        }
    }
    try {
        std::vector<int> big;
        big.reserve(big.max_size() + 1);
    } catch (const std::length_error&) {
        std::printf("length_error\n");
    }
    std::exception_ptr saved;
    try {
        throw std::domain_error("kept for later");
    } catch (...) {
        saved = std::current_exception();
    }
    try {
        std::rethrow_exception(saved);
    } catch (const std::exception& e) {
        std::printf("again: %s\n", e.what());
    }
    return 0;
}
