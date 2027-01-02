/* Minimal assertion helpers shared by the host tests. */
#ifndef PI_TEST_H
#define PI_TEST_H

#include <stdio.h>
#include <string.h>

static int pi_test_failures;
static int pi_test_checks;

#define PI_CHECK(cond)                                                        \
    do {                                                                      \
        pi_test_checks++;                                                     \
        if (!(cond)) {                                                        \
            pi_test_failures++;                                               \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);            \
        }                                                                     \
    } while (0)

#define PI_CHECK_STR_EQ(a, b)                                                 \
    do {                                                                      \
        pi_test_checks++;                                                     \
        const char *pi_a_ = (a);                                              \
        const char *pi_b_ = (b);                                              \
        if (strcmp(pi_a_, pi_b_) != 0) {                                      \
            pi_test_failures++;                                               \
            printf("FAIL %s:%d: \"%s\" != \"%s\"\n", __FILE__, __LINE__,      \
                   pi_a_, pi_b_);                                             \
        }                                                                     \
    } while (0)

static int pi_test_summary(const char *suite)
{
    printf("%s: %d checks, %d failures\n", suite, pi_test_checks,
           pi_test_failures);
    return pi_test_failures == 0 ? 0 : 1;
}

#endif /* PI_TEST_H */
