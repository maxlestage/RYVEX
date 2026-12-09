/* The program around the two sides of abi.c where there is no C library:
   `write` is all it needs. */
long write(int, const void *, unsigned long);

void a_run(long long);
void b_run(long long);

static int count;

static int digits(char *to, unsigned long long v) {
    char tmp[24];
    int n = 0, len = 0;
    do tmp[n++] = (char)('0' + v % 10); while (v /= 10);
    while (n) to[len++] = tmp[--n];
    return len;
}

void check(unsigned long long value) {
    char line[64];
    int n = digits(line, (unsigned long long)++count);
    line[n++] = ':';
    line[n++] = ' ';
    n += digits(line + n, value);
    line[n++] = '\n';
    write(1, line, (unsigned long)n);
}

int main(void) {
    a_run(1);
    b_run(1);
    a_run(-3);
    b_run(-3);
    return count % 100 + 1;
}
