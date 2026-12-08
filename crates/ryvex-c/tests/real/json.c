/* A JSON parser, pretty printer and query tool in one file: values in a
   tagged union, objects as arrays of members, strings with escapes and
   \u sequences encoded to UTF-8, numbers kept as doubles (with integers
   printed exactly), errors with line and column. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <math.h>

enum kind { J_NULL, J_FALSE, J_TRUE, J_NUMBER, J_STRING, J_ARRAY, J_OBJECT };

struct value;

struct member {
    char *key;
    struct value *value;
};

struct value {
    enum kind kind;
    union {
        double number;
        struct {
            char *chars;
            size_t len;
        } string;
        struct {
            struct value **items;
            size_t len, cap;
        } array;
        struct {
            struct member *members;
            size_t len, cap;
        } object;
    } u;
};

struct parser {
    const char *src;
    size_t pos;
    int line, col;
    char error[128];
    int depth;
};

/* --- Building values --- */

static struct value *new_value(enum kind k) {
    struct value *v = calloc(1, sizeof *v);
    v->kind = k;
    return v;
}

static void array_push(struct value *a, struct value *item) {
    if (a->u.array.len == a->u.array.cap) {
        a->u.array.cap = a->u.array.cap ? a->u.array.cap * 2 : 4;
        a->u.array.items = realloc(a->u.array.items, a->u.array.cap * sizeof *a->u.array.items);
    }
    a->u.array.items[a->u.array.len++] = item;
}

static void object_put(struct value *o, char *key, struct value *v) {
    for (size_t i = 0; i < o->u.object.len; i++) {
        if (strcmp(o->u.object.members[i].key, key) == 0) {
            free(key);
            o->u.object.members[i].value = v;
            return;
        }
    }
    if (o->u.object.len == o->u.object.cap) {
        o->u.object.cap = o->u.object.cap ? o->u.object.cap * 2 : 4;
        o->u.object.members = realloc(o->u.object.members, o->u.object.cap * sizeof(struct member));
    }
    o->u.object.members[o->u.object.len++] = (struct member){ key, v };
}

static void free_value(struct value *v) {
    if (!v) return;
    switch (v->kind) {
    case J_STRING:
        free(v->u.string.chars);
        break;
    case J_ARRAY:
        for (size_t i = 0; i < v->u.array.len; i++) free_value(v->u.array.items[i]);
        free(v->u.array.items);
        break;
    case J_OBJECT:
        for (size_t i = 0; i < v->u.object.len; i++) {
            free(v->u.object.members[i].key);
            free_value(v->u.object.members[i].value);
        }
        free(v->u.object.members);
        break;
    default:
        break;
    }
    free(v);
}

/* --- Parsing --- */

static int peek(struct parser *p) { return (unsigned char)p->src[p->pos]; }

static int advance(struct parser *p) {
    int c = peek(p);
    if (c) {
        p->pos++;
        if (c == '\n') {
            p->line++;
            p->col = 1;
        } else {
            p->col++;
        }
    }
    return c;
}

static void fail(struct parser *p, const char *what) {
    if (!p->error[0]) snprintf(p->error, sizeof p->error, "%d:%d: %s", p->line, p->col, what);
}

static void skip_space(struct parser *p) {
    while (peek(p) == ' ' || peek(p) == '\t' || peek(p) == '\n' || peek(p) == '\r') advance(p);
}

static int literal(struct parser *p, const char *word) {
    size_t n = strlen(word);
    if (strncmp(p->src + p->pos, word, n) != 0) return 0;
    for (size_t i = 0; i < n; i++) advance(p);
    return 1;
}

struct buffer {
    char *data;
    size_t len, cap;
};

static void buf_push(struct buffer *b, char c) {
    if (b->len + 1 >= b->cap) {
        b->cap = b->cap ? b->cap * 2 : 16;
        b->data = realloc(b->data, b->cap);
    }
    b->data[b->len++] = c;
    b->data[b->len] = 0;
}

static void buf_utf8(struct buffer *b, unsigned cp) {
    if (cp < 0x80) {
        buf_push(b, (char)cp);
    } else if (cp < 0x800) {
        buf_push(b, (char)(0xc0 | cp >> 6));
        buf_push(b, (char)(0x80 | (cp & 0x3f)));
    } else if (cp < 0x10000) {
        buf_push(b, (char)(0xe0 | cp >> 12));
        buf_push(b, (char)(0x80 | ((cp >> 6) & 0x3f)));
        buf_push(b, (char)(0x80 | (cp & 0x3f)));
    } else {
        buf_push(b, (char)(0xf0 | cp >> 18));
        buf_push(b, (char)(0x80 | ((cp >> 12) & 0x3f)));
        buf_push(b, (char)(0x80 | ((cp >> 6) & 0x3f)));
        buf_push(b, (char)(0x80 | (cp & 0x3f)));
    }
}

static int hex4(struct parser *p, unsigned *out) {
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        int c = advance(p);
        if (!isxdigit(c)) {
            fail(p, "bad \\u escape");
            return 0;
        }
        v = v * 16 + (unsigned)(isdigit(c) ? c - '0' : tolower(c) - 'a' + 10);
    }
    *out = v;
    return 1;
}

static char *parse_string_raw(struct parser *p, size_t *len) {
    struct buffer b = { 0 };
    buf_push(&b, 0);
    b.len = 0;
    advance(p); /* the opening quote */
    for (;;) {
        int c = advance(p);
        if (c == 0) {
            fail(p, "unterminated string");
            break;
        }
        if (c == '"') break;
        if (c < 0x20) {
            fail(p, "control character in string");
            break;
        }
        if (c != '\\') {
            buf_push(&b, (char)c);
            continue;
        }
        c = advance(p);
        switch (c) {
        case '"': buf_push(&b, '"'); break;
        case '\\': buf_push(&b, '\\'); break;
        case '/': buf_push(&b, '/'); break;
        case 'b': buf_push(&b, '\b'); break;
        case 'f': buf_push(&b, '\f'); break;
        case 'n': buf_push(&b, '\n'); break;
        case 'r': buf_push(&b, '\r'); break;
        case 't': buf_push(&b, '\t'); break;
        case 'u': {
            unsigned cp;
            if (!hex4(p, &cp)) break;
            if (cp >= 0xd800 && cp < 0xdc00 && literal(p, "\\u")) {
                unsigned lo;
                if (hex4(p, &lo) && lo >= 0xdc00 && lo < 0xe000) cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
            }
            buf_utf8(&b, cp);
            break;
        }
        default:
            fail(p, "bad escape");
        }
    }
    *len = b.len;
    return b.data;
}

static struct value *parse_value(struct parser *p);

static struct value *parse_number(struct parser *p) {
    size_t start = p->pos;
    if (peek(p) == '-') advance(p);
    if (!isdigit(peek(p))) {
        fail(p, "bad number");
        return NULL;
    }
    while (isdigit(peek(p))) advance(p);
    if (peek(p) == '.') {
        advance(p);
        if (!isdigit(peek(p))) fail(p, "digit expected after '.'");
        while (isdigit(peek(p))) advance(p);
    }
    if (peek(p) == 'e' || peek(p) == 'E') {
        advance(p);
        if (peek(p) == '+' || peek(p) == '-') advance(p);
        if (!isdigit(peek(p))) fail(p, "digit expected in exponent");
        while (isdigit(peek(p))) advance(p);
    }
    struct value *v = new_value(J_NUMBER);
    v->u.number = strtod(p->src + start, NULL);
    return v;
}

static struct value *parse_array(struct parser *p) {
    struct value *a = new_value(J_ARRAY);
    advance(p);
    skip_space(p);
    if (peek(p) == ']') {
        advance(p);
        return a;
    }
    for (;;) {
        struct value *item = parse_value(p);
        if (!item) break;
        array_push(a, item);
        skip_space(p);
        if (peek(p) == ',') {
            advance(p);
            continue;
        }
        if (peek(p) == ']') {
            advance(p);
            return a;
        }
        fail(p, "',' or ']' expected");
        break;
    }
    free_value(a);
    return NULL;
}

static struct value *parse_object(struct parser *p) {
    struct value *o = new_value(J_OBJECT);
    advance(p);
    skip_space(p);
    if (peek(p) == '}') {
        advance(p);
        return o;
    }
    for (;;) {
        skip_space(p);
        if (peek(p) != '"') {
            fail(p, "key expected");
            break;
        }
        size_t len;
        char *key = parse_string_raw(p, &len);
        skip_space(p);
        if (advance(p) != ':') {
            free(key);
            fail(p, "':' expected");
            break;
        }
        struct value *v = parse_value(p);
        if (!v) {
            free(key);
            break;
        }
        object_put(o, key, v);
        skip_space(p);
        int c = advance(p);
        if (c == ',') continue;
        if (c == '}') return o;
        fail(p, "',' or '}' expected");
        break;
    }
    free_value(o);
    return NULL;
}

static struct value *parse_value(struct parser *p) {
    skip_space(p);
    if (++p->depth > 64) {
        fail(p, "too deep");
        return NULL;
    }
    struct value *v = NULL;
    int c = peek(p);
    if (c == '{') {
        v = parse_object(p);
    } else if (c == '[') {
        v = parse_array(p);
    } else if (c == '"') {
        v = new_value(J_STRING);
        v->u.string.chars = parse_string_raw(p, &v->u.string.len);
    } else if (c == '-' || isdigit(c)) {
        v = parse_number(p);
    } else if (literal(p, "true")) {
        v = new_value(J_TRUE);
    } else if (literal(p, "false")) {
        v = new_value(J_FALSE);
    } else if (literal(p, "null")) {
        v = new_value(J_NULL);
    } else {
        fail(p, c ? "unexpected character" : "unexpected end");
    }
    p->depth--;
    if (p->error[0] && v) {
        free_value(v);
        v = NULL;
    }
    return v;
}

static struct value *parse(const char *src, char *error, size_t n) {
    struct parser p = { src, 0, 1, 1, { 0 }, 0 };
    struct value *v = parse_value(&p);
    skip_space(&p);
    if (v && peek(&p)) {
        fail(&p, "trailing characters");
        free_value(v);
        v = NULL;
    }
    snprintf(error, n, "%s", p.error);
    return v;
}

/* --- Printing --- */

static void print_string(const char *s, size_t len) {
    putchar('"');
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"': fputs("\\\"", stdout); break;
        case '\\': fputs("\\\\", stdout); break;
        case '\n': fputs("\\n", stdout); break;
        case '\t': fputs("\\t", stdout); break;
        case '\r': fputs("\\r", stdout); break;
        case '\b': fputs("\\b", stdout); break;
        case '\f': fputs("\\f", stdout); break;
        default:
            if (c < 0x20) printf("\\u%04x", c);
            else putchar(c);
        }
    }
    putchar('"');
}

static void print_number(double d) {
    if (d == floor(d) && fabs(d) < 1e15) printf("%.0f", d);
    else printf("%.17g", d);
}

static void indent(int n) {
    while (n--) fputs("  ", stdout);
}

static void print_value(const struct value *v, int level, int pretty) {
    switch (v->kind) {
    case J_NULL: fputs("null", stdout); break;
    case J_FALSE: fputs("false", stdout); break;
    case J_TRUE: fputs("true", stdout); break;
    case J_NUMBER: print_number(v->u.number); break;
    case J_STRING: print_string(v->u.string.chars, v->u.string.len); break;
    case J_ARRAY:
        putchar('[');
        for (size_t i = 0; i < v->u.array.len; i++) {
            if (i) putchar(',');
            if (pretty) {
                putchar('\n');
                indent(level + 1);
            }
            print_value(v->u.array.items[i], level + 1, pretty);
        }
        if (pretty && v->u.array.len) {
            putchar('\n');
            indent(level);
        }
        putchar(']');
        break;
    case J_OBJECT:
        putchar('{');
        for (size_t i = 0; i < v->u.object.len; i++) {
            const struct member *m = &v->u.object.members[i];
            if (i) putchar(',');
            if (pretty) {
                putchar('\n');
                indent(level + 1);
            }
            print_string(m->key, strlen(m->key));
            fputs(pretty ? ": " : ":", stdout);
            print_value(m->value, level + 1, pretty);
        }
        if (pretty && v->u.object.len) {
            putchar('\n');
            indent(level);
        }
        putchar('}');
        break;
    }
}

/* --- Queries: a path like "items.2.name" --- */

static const struct value *query(const struct value *v, const char *path) {
    char part[64];
    while (v && *path) {
        size_t n = strcspn(path, ".");
        if (n >= sizeof part) return NULL;
        memcpy(part, path, n);
        part[n] = 0;
        path += n + (path[n] == '.');
        if (v->kind == J_ARRAY) {
            char *end;
            long i = strtol(part, &end, 10);
            v = (*end || i < 0 || (size_t)i >= v->u.array.len) ? NULL : v->u.array.items[i];
        } else if (v->kind == J_OBJECT) {
            const struct value *found = NULL;
            for (size_t i = 0; i < v->u.object.len; i++)
                if (strcmp(v->u.object.members[i].key, part) == 0) found = v->u.object.members[i].value;
            v = found;
        } else {
            v = NULL;
        }
    }
    return v;
}

struct stats {
    int values, numbers, strings, containers, depth;
    double sum;
};

static void collect(const struct value *v, int depth, struct stats *s) {
    s->values++;
    if (depth > s->depth) s->depth = depth;
    switch (v->kind) {
    case J_NUMBER:
        s->numbers++;
        s->sum += v->u.number;
        break;
    case J_STRING: s->strings++; break;
    case J_ARRAY:
        s->containers++;
        for (size_t i = 0; i < v->u.array.len; i++) collect(v->u.array.items[i], depth + 1, s);
        break;
    case J_OBJECT:
        s->containers++;
        for (size_t i = 0; i < v->u.object.len; i++) collect(v->u.object.members[i].value, depth + 1, s);
        break;
    default:
        break;
    }
}

static const char document[] =
    "{\n"
    "  \"name\": \"ryvex\", \"version\": 1.25, \"tags\": [\"compiler\", \"ir\", \"x86-64\"],\n"
    "  \"items\": [\n"
    "    {\"id\": 1, \"name\": \"alpha\", \"price\": 9.5, \"stock\": true},\n"
    "    {\"id\": 2, \"name\": \"beta\\tgamma\", \"price\": -0.125e2, \"stock\": false},\n"
    "    {\"id\": 3, \"name\": \"caf\\u00e9 \\ud83d\\ude00 \\\"q\\\"\", \"price\": 1e3, \"stock\": null}\n"
    "  ],\n"
    "  \"nested\": {\"a\": {\"b\": {\"c\": [[], {}, [1, [2, [3]]]]}}},\n"
    "  \"big\": 12345678901234, \"small\": 0.1, \"neg\": -42, \"name\": \"renamed\"\n"
    "}\n";

static const char *const bad_documents[] = {
    "{\"a\": }",
    "[1, 2,, 3]",
    "{\"key\" 1}",
    "\"unterminated",
    "[1.]",
    "{\"a\": [1, 2]} extra",
    "[\"bad \\x escape\"]",
    "",
};

int main(void) {
    char error[128];
    struct value *doc = parse(document, error, sizeof error);
    if (!doc) {
        printf("error %s\n", error);
        return 1;
    }
    print_value(doc, 0, 1);
    putchar('\n');
    print_value(doc, 0, 0);
    putchar('\n');
    const char *paths[] = { "name", "items.1.name", "items.2.price", "nested.a.b.c.2.1.1.0", "tags.5", "version" };
    for (size_t i = 0; i < sizeof paths / sizeof *paths; i++) {
        const struct value *v = query(doc, paths[i]);
        printf("%s = ", paths[i]);
        if (v) print_value(v, 0, 0);
        else fputs("(none)", stdout);
        putchar('\n');
    }
    struct stats s = { 0 };
    collect(doc, 0, &s);
    printf("values %d numbers %d strings %d containers %d depth %d sum %.3f\n", s.values, s.numbers, s.strings,
           s.containers, s.depth, s.sum);
    int failures = 0;
    for (size_t i = 0; i < sizeof bad_documents / sizeof *bad_documents; i++) {
        struct value *v = parse(bad_documents[i], error, sizeof error);
        if (v) {
            free_value(v);
            printf("unexpectedly parsed %zu\n", i);
        } else {
            printf("error %s\n", error);
            failures++;
        }
    }
    /* A round trip: printed compactly, parsed again, printed again. */
    char *text = NULL;
    size_t size = 0;
    FILE *mem = open_memstream(&text, &size);
    FILE *saved = stdout;
    stdout = mem;
    print_value(doc, 0, 0);
    stdout = saved;
    fclose(mem);
    struct value *again = parse(text, error, sizeof error);
    printf("round trip %s, %zu bytes\n", again ? "ok" : error, size);
    free(text);
    free_value(again);
    free_value(doc);
    return failures;
}
