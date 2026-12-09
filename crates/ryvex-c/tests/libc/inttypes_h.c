/* <inttypes.h>: the macros that print and read the types of <stdint.h>,
   and the functions for the widest type. */
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

int main(void) {
    int16_t i16 = 0;
    uint16_t u16 = 0;
    int32_t i32 = 0;
    uint32_t x32 = 0;
    int64_t i64 = 0;
    uint64_t u64 = 0, x64 = 0;
    intmax_t m = 0;
    intptr_t p = 0;
    imaxdiv_t q;
    char *end;
    wchar_t *wend;
    int n;

    printf("%" PRId8 " %" PRIi8 " %" PRIu8 " %" PRIx8 " %" PRIX8 " %" PRIo8 "\n", (int8_t)-100, (int8_t)100,
           (uint8_t)200, (uint8_t)0xab, (uint8_t)0xab, (uint8_t)8);
    printf("%" PRId16 " %" PRIu16 " %" PRIx16 "\n", (int16_t)-30000, (uint16_t)60000, (uint16_t)0xbeef);
    printf("%" PRId32 " %" PRIu32 " %" PRIx32 " %" PRIo32 "\n", INT32_MIN, UINT32_MAX, UINT32_C(0xdeadbeef),
           UINT32_C(511));
    printf("%" PRId64 " %" PRIi64 " %" PRIu64 "\n", INT64_MIN, INT64_MAX, UINT64_MAX);
    printf("%" PRIx64 " %" PRIX64 " %" PRIo64 "\n", UINT64_C(0x123456789abcdef0), UINT64_C(0xfedcba9876543210),
           UINT64_C(01234567012345670));
    printf("%" PRIdLEAST8 " %" PRIdLEAST16 " %" PRIdLEAST32 " %" PRIdLEAST64 "\n", (int_least8_t)-1,
           (int_least16_t)-2, (int_least32_t)-3, (int_least64_t)-4000000000000);
    printf("%" PRIdFAST8 " %" PRIdFAST16 " %" PRIdFAST32 " %" PRIdFAST64 "\n", (int_fast8_t)-5, (int_fast16_t)-6,
           (int_fast32_t)-7, (int_fast64_t)-8000000000000);
    printf("%" PRIuFAST8 " %" PRIuFAST16 " %" PRIxFAST32 " %" PRIXFAST64 "\n", (uint_fast8_t)5, (uint_fast16_t)6,
           (uint_fast32_t)0x7f, (uint_fast64_t)0xabcdef012345);
    printf("%" PRIdMAX " %" PRIuMAX " %" PRIxMAX "\n", INTMAX_MIN, UINTMAX_MAX, (uintmax_t)0xfeedface);
    printf("%" PRIdPTR " %" PRIuPTR " %" PRIxPTR "\n", (intptr_t)-123456789012, (uintptr_t)123456789012,
           (uintptr_t)0xcafe0000beef);
    printf("[%20" PRId64 "] [%-20" PRIu64 "] [%020" PRIx64 "]\n", INT64_C(-42), UINT64_C(42), UINT64_C(0x42));

    n = sscanf("-12345 54321 -1234567890 cafebabe", "%" SCNd16 " %" SCNu16 " %" SCNd32 " %" SCNx32, &i16, &u16, &i32,
               &x32);
    printf("%d: %d %d %d %x\n", n, i16, u16, i32, x32);
    n = sscanf("-9007199254740993 18446744073709551615 123456789abcdef0", "%" SCNd64 " %" SCNu64 " %" SCNx64, &i64,
               &u64, &x64);
    printf("%d: %" PRId64 " %" PRIu64 " %" PRIx64 "\n", n, i64, u64, x64);
    n = sscanf("-77 -88", "%" SCNdMAX " %" SCNdPTR, &m, &p);
    printf("%d: %" PRIdMAX " %" PRIdPTR "\n", n, m, p);

    printf("%" PRIdMAX " %" PRIdMAX "\n", imaxabs(-INTMAX_MAX), imaxabs(12));
    q = imaxdiv(-100000000000007, 1000);
    printf("%" PRIdMAX " %" PRIdMAX "\n", q.quot, q.rem);
    printf("%" PRIdMAX, strtoimax("  -9223372036854775808 and more", &end, 10));
    printf(" [%s]\n", end);
    printf("%" PRIuMAX, strtoumax("ffffffffffffffffg", &end, 16));
    printf(" [%s]\n", end);
    printf("%" PRIdMAX " %" PRIuMAX "\n", strtoimax("0x7f", NULL, 0), strtoumax("0777", NULL, 0));
    printf("%" PRIdMAX, wcstoimax(L"-123456789012345 wide", &wend, 10));
    printf(" [%d]\n", (int)wcslen(wend));
    printf("%" PRIuMAX "\n", wcstoumax(L"18446744073709551615", NULL, 10));
    return 0;
}
