/* Minimal assertion helpers shared by the host tests. */
#ifndef NI_TEST_H
#define NI_TEST_H

#include <stdio.h>
#include <string.h>

static int ni_test_failures;
static int ni_test_checks;

#define NI_CHECK(cond)                                                        \
    do {                                                                      \
        ni_test_checks++;                                                     \
        if (!(cond)) {                                                        \
            ni_test_failures++;                                               \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);            \
        }                                                                     \
    } while (0)

#define NI_CHECK_STR_EQ(a, b)                                                 \
    do {                                                                      \
        ni_test_checks++;                                                     \
        const char *ni_a_ = (a);                                              \
        const char *ni_b_ = (b);                                              \
        if (strcmp(ni_a_, ni_b_) != 0) {                                      \
            ni_test_failures++;                                               \
            printf("FAIL %s:%d: \"%s\" != \"%s\"\n", __FILE__, __LINE__,      \
                   ni_a_, ni_b_);                                             \
        }                                                                     \
    } while (0)

static int ni_test_summary(const char *suite)
{
    printf("%s: %d checks, %d failures\n", suite, ni_test_checks,
           ni_test_failures);
    return ni_test_failures == 0 ? 0 : 1;
}

#endif /* NI_TEST_H */
