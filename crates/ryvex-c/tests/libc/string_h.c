/* <string.h>: every function of C on texts and bytes. */
#include <stdio.h>
#include <string.h>

static int sign(int v) {
    return (v > 0) - (v < 0);
}

int main(void) {
    char a[32] = "hello", b[32], bytes[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    char sentence[] = "one, two;three  four", *word;
    const char *text = "the quick brown fox";

    printf("%d %d %d\n", (int)strlen(""), (int)strlen(a), (int)strlen(text));
    printf("%s", strcpy(b, a));
    printf(" %s\n", strcat(b, " world"));
    memset(b, 'x', 10);
    b[10] = 0;
    printf("%s %s", strncpy(b, "abc", 2), strncpy(b + 5, "q", 3));
    printf(" %d%d\n", b[6], b[7]);
    strcpy(b, "ab");
    printf("%s", strncat(b, "cdefgh", 3));
    printf(" %s\n", strncat(b, "ij", 10));
    printf("%d %d %d %d\n", sign(strcmp("abc", "abd")), sign(strcmp("abc", "abc")), sign(strcmp("b", "abc")),
           sign(strcmp("\xff", "a")));
    printf("%d %d %d\n", sign(strncmp("abcd", "abcf", 3)), sign(strncmp("abcd", "abcf", 4)), strncmp("a", "b", 0));
    printf("%d %d\n", sign(strcoll("abc", "abd")), sign(strcoll("same", "same")));
    printf("%d [%s]\n", (int)strxfrm(b, "key", sizeof b), b);
    printf("%s %s %d\n", strchr(text, 'q'), strrchr(text, 'o'), strchr(text, 'z') == NULL);
    printf("%d %d\n", (int)(strchr(text, 0) - text), (int)(strrchr(text, 't') - text));
    printf("%d %d\n", (int)strspn(text, "eht "), (int)strcspn(text, "kq"));
    printf("%s %d\n", strpbrk(text, "xbw"), strpbrk(text, "XYZ") == NULL);
    printf("%s %d %s\n", strstr(text, "brown"), strstr(text, "red") == NULL, strstr(text, ""));
    for (word = strtok(sentence, " ,;"); word; word = strtok(NULL, " ,;")) printf("[%s]", word);
    printf("\n");

    memcpy(b, bytes, 8);
    printf("%d %d\n", memcmp(b, bytes, 8), sign(memcmp("ab\0c", "ab\0d", 4)));
    memmove(b + 2, b, 6);
    printf("%d%d%d%d%d%d%d%d\n", b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]);
    memmove(b, b + 1, 7);
    printf("%d%d%d%d%d%d%d%d\n", b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]);
    printf("%d %d\n", (int)((char *)memchr(bytes, 5, 8) - bytes), memchr(bytes, 9, 8) == NULL);
    printf("%d %d\n", ((unsigned char *)memset(b, 0xee, 4))[3], b[4]);
    printf("%d %d\n", strlen(strerror(0)) > 0, strerror(1) != NULL);
    return 0;
}
