/* A singly linked list and a doubly linked queue on malloc: insertion,
   deletion, reversal, merge sort of the list. */
#include <stdio.h>
#include <stdlib.h>

struct node {
    int value;
    struct node *next;
};

static struct node *push(struct node *head, int v) {
    struct node *n = malloc(sizeof *n);
    n->value = v;
    n->next = head;
    return n;
}

static struct node *reverse(struct node *head) {
    struct node *prev = NULL;
    while (head) {
        struct node *next = head->next;
        head->next = prev;
        prev = head;
        head = next;
    }
    return prev;
}

static struct node *remove_if(struct node *head, int (*pred)(int)) {
    struct node **link = &head;
    while (*link) {
        if (pred((*link)->value)) {
            struct node *dead = *link;
            *link = dead->next;
            free(dead);
        } else {
            link = &(*link)->next;
        }
    }
    return head;
}

static struct node *merge(struct node *a, struct node *b) {
    struct node head = { 0, NULL }, *tail = &head;
    while (a && b) {
        if (a->value <= b->value) {
            tail->next = a;
            a = a->next;
        } else {
            tail->next = b;
            b = b->next;
        }
        tail = tail->next;
    }
    tail->next = a ? a : b;
    return head.next;
}

static struct node *sort(struct node *head) {
    if (!head || !head->next) return head;
    struct node *slow = head, *fast = head->next;
    while (fast && fast->next) {
        slow = slow->next;
        fast = fast->next->next;
    }
    struct node *second = slow->next;
    slow->next = NULL;
    return merge(sort(head), sort(second));
}

static void print(const char *label, const struct node *n) {
    printf("%s:", label);
    for (; n; n = n->next) printf(" %d", n->value);
    printf("\n");
}

static int is_even(int v) { return v % 2 == 0; }

struct dnode {
    struct dnode *prev, *next;
    char tag;
};

struct queue {
    struct dnode *front, *back;
    int size;
};

static void enqueue(struct queue *q, char tag) {
    struct dnode *n = calloc(1, sizeof *n);
    n->tag = tag;
    n->prev = q->back;
    if (q->back) q->back->next = n; else q->front = n;
    q->back = n;
    q->size++;
}

static char dequeue(struct queue *q) {
    struct dnode *n = q->front;
    char t = n->tag;
    q->front = n->next;
    if (q->front) q->front->prev = NULL; else q->back = NULL;
    free(n);
    q->size--;
    return t;
}

int main(void) {
    struct node *list = NULL;
    for (int i = 0; i < 12; i++) list = push(list, (i * 37) % 23);
    print("built", list);
    list = reverse(list);
    print("reversed", list);
    list = sort(list);
    print("sorted", list);
    list = remove_if(list, is_even);
    print("odd", list);
    int count = 0;
    while (list) {
        struct node *n = list;
        list = list->next;
        free(n);
        count++;
    }
    struct queue q = { 0 };
    for (char c = 'a'; c <= 'f'; c++) enqueue(&q, c);
    printf("queue %d:", q.size);
    while (q.size > 2) printf(" %c", dequeue(&q));
    printf(" back %c prev %c\n", q.back->tag, q.back->prev->tag);
    return count;
}
