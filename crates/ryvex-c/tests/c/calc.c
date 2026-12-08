/* A tokenizer, a recursive descent parser into a tree, and an evaluator
   with variables: a small interpreter. Needs no C library. */
#include "free.h"

enum tok { T_NUM, T_IDENT, T_OP, T_LPAREN, T_RPAREN, T_ASSIGN, T_SEMI, T_END, T_ERR };

struct token {
    enum tok kind;
    long value;
    char text[16];
};

struct lexer {
    const char *p;
    struct token cur;
};

static int is_digit(char c) { return c >= '0' && c <= '9'; }
static int is_alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }

static void next(struct lexer *lx) {
    while (*lx->p == ' ' || *lx->p == '\n' || *lx->p == '\t') lx->p++;
    struct token t = { T_END, 0, { 0 } };
    char c = *lx->p;
    if (!c) {
        lx->cur = t;
        return;
    }
    if (is_digit(c)) {
        t.kind = T_NUM;
        while (is_digit(*lx->p)) t.value = t.value * 10 + (*lx->p++ - '0');
    } else if (is_alpha(c)) {
        int n = 0;
        t.kind = T_IDENT;
        while (is_alpha(*lx->p) || is_digit(*lx->p)) {
            if (n < 15) t.text[n++] = *lx->p;
            lx->p++;
        }
        t.text[n] = 0;
    } else {
        lx->p++;
        switch (c) {
        case '+': case '-': case '*': case '/': case '%': case '<': case '>': case '?': case ':':
            t.kind = T_OP;
            t.text[0] = c;
            break;
        case '(': t.kind = T_LPAREN; break;
        case ')': t.kind = T_RPAREN; break;
        case '=': t.kind = T_ASSIGN; break;
        case ';': t.kind = T_SEMI; break;
        default: t.kind = T_ERR; t.text[0] = c;
        }
    }
    lx->cur = t;
}

enum node_kind { N_NUM, N_VAR, N_BIN, N_NEG, N_COND };

struct node {
    enum node_kind kind;
    char op;
    long value;
    int var;
    struct node *kids[3];
};

static struct node pool[512];
static int used;
static char names[32][16];
static long values[32];
static int nvars;
static int error;

static struct node *make(enum node_kind k) {
    struct node *n = &pool[used++];
    n->kind = k;
    return n;
}

static int str_eq(const char *a, const char *b) {
    while (*a && *a == *b) a++, b++;
    return *a == *b;
}

static int var_index(const char *name) {
    for (int i = 0; i < nvars; i++)
        if (str_eq(names[i], name)) return i;
    int k = 0;
    while ((names[nvars][k] = name[k])) k++;
    values[nvars] = 0;
    return nvars++;
}

static struct node *expr(struct lexer *lx);

static struct node *primary(struct lexer *lx) {
    struct token t = lx->cur;
    struct node *n;
    switch (t.kind) {
    case T_NUM:
        n = make(N_NUM);
        n->value = t.value;
        next(lx);
        return n;
    case T_IDENT:
        n = make(N_VAR);
        n->var = var_index(t.text);
        next(lx);
        return n;
    case T_LPAREN:
        next(lx);
        n = expr(lx);
        if (lx->cur.kind != T_RPAREN) error = 1;
        next(lx);
        return n;
    case T_OP:
        if (t.text[0] == '-') {
            next(lx);
            n = make(N_NEG);
            n->kids[0] = primary(lx);
            return n;
        }
        /* fallthrough */
    default:
        error = 1;
        next(lx);
        return make(N_NUM);
    }
}

static int prec(const struct token *t) {
    if (t->kind != T_OP) return 0;
    switch (t->text[0]) {
    case '<': case '>': return 1;
    case '+': case '-': return 2;
    case '*': case '/': case '%': return 3;
    }
    return 0;
}

static struct node *binary(struct lexer *lx, int min) {
    struct node *lhs = primary(lx);
    for (;;) {
        int p = prec(&lx->cur);
        if (p < min || p == 0) return lhs;
        char op = lx->cur.text[0];
        next(lx);
        struct node *n = make(N_BIN);
        n->op = op;
        n->kids[0] = lhs;
        n->kids[1] = binary(lx, p + 1);
        lhs = n;
    }
}

static struct node *expr(struct lexer *lx) {
    struct node *c = binary(lx, 1);
    if (lx->cur.kind == T_OP && lx->cur.text[0] == '?') {
        next(lx);
        struct node *n = make(N_COND);
        n->kids[0] = c;
        n->kids[1] = expr(lx);
        if (lx->cur.kind != T_OP || lx->cur.text[0] != ':') error = 1;
        next(lx);
        n->kids[2] = expr(lx);
        return n;
    }
    return c;
}

static long eval(const struct node *n) {
    switch (n->kind) {
    case N_NUM: return n->value;
    case N_VAR: return values[n->var];
    case N_NEG: return -eval(n->kids[0]);
    case N_COND: return eval(n->kids[0]) ? eval(n->kids[1]) : eval(n->kids[2]);
    case N_BIN: {
        long a = eval(n->kids[0]), b = eval(n->kids[1]);
        switch (n->op) {
        case '+': return a + b;
        case '-': return a - b;
        case '*': return a * b;
        case '/': return b ? a / b : 0;
        case '%': return b ? a % b : 0;
        case '<': return a < b;
        case '>': return a > b;
        }
    }
    }
    return 0;
}

static void print_tree(const struct node *n) {
    switch (n->kind) {
    case N_NUM: put_long(n->value); break;
    case N_VAR: put_str(names[n->var]); break;
    case N_NEG: put_str("(-"); print_tree(n->kids[0]); put_char(')'); break;
    case N_COND:
        put_char('(');
        print_tree(n->kids[0]);
        put_str(" ? ");
        print_tree(n->kids[1]);
        put_str(" : ");
        print_tree(n->kids[2]);
        put_char(')');
        break;
    case N_BIN:
        put_char('(');
        print_tree(n->kids[0]);
        put_char(' ');
        put_char(n->op);
        put_char(' ');
        print_tree(n->kids[1]);
        put_char(')');
        break;
    }
}

static long run(const char *src) {
    struct lexer lx = { src };
    long last = 0;
    next(&lx);
    while (lx.cur.kind != T_END && !error) {
        int target = -1;
        if (lx.cur.kind == T_IDENT) {
            struct lexer save = lx;
            next(&lx);
            if (lx.cur.kind == T_ASSIGN) {
                target = var_index(save.cur.text);
                next(&lx);
            } else {
                lx = save;
            }
        }
        struct node *n = expr(&lx);
        last = eval(n);
        print_tree(n);
        put_str(" => ");
        put_long(last);
        put_char('\n');
        if (target >= 0) values[target] = last;
        if (lx.cur.kind == T_SEMI) next(&lx);
    }
    return last;
}

int main(void) {
    long r = run("x = 6 * 7; y = x - 2 * (3 + 4) % 5; -x + y * 2;"
                 "fact = 1; n = 1; fact = fact * n; n = n + 1; fact = fact * n; n = n + 1; fact = fact * n * (n + 1);"
                 "big = 1000000 * 1000000; big / 7 > 1000 ? big % 97 : 0 - 1");
    put_str("vars ");
    put_long(nvars);
    put_str(" nodes ");
    put_long(used);
    put_str(error ? " error\n" : " ok\n");
    flush();
    return (int)(r & 0x7f);
}
