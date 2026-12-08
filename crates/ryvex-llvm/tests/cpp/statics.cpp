// Global objects with constructors (llvm.global_ctors) and static locals.
#include "../c/common.h"

struct Registry {
    int values[8];
    int count;
    Registry() : count(0) {
        for (int i = 0; i < 8; i++)
            values[i] = -1;
    }
    void add(int v) { values[count++] = v; }
};

Registry registry;

struct AutoAdd {
    explicit AutoAdd(int v) { registry.add(v * v); }
};

AutoAdd first(3);
AutoAdd second(5);
static int computed = registry.count * 100 + 7;

static int &instance() {
    static int value = computed + 1;
    return value;
}

int main() {
    instance() += 10;
    printf("count %d values %d %d computed %d instance %d\n", registry.count, registry.values[0], registry.values[1],
           computed, instance());
    return registry.values[0] + registry.values[1];
}
