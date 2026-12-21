/* Auth-failure response-delay policy (src/server/auth_backoff.h,
 * DESIGN Sec. 11.1): credential-less probes deliver their 401
 * immediately, credential failures back off exponentially, and
 * the hold never exceeds the cap that keeps the 401 visible to
 * Basic-auth clients instead of masking it as a timeout. */
#include <stdio.h>
#include <stdlib.h>

#include "../../src/server/auth_backoff.h"

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x);                           \
            abort();                                                                               \
        }                                                                                          \
    } while (0)

int main(void) {
    /* No username: the 401 is never held, whatever the streak
     * or jitter would have produced for a credential failure. */
    CHECK(ad_auth_fail_delay_ms(false, 0, 100) == 0);
    CHECK(ad_auth_fail_delay_ms(false, 1, 100) == 0);
    CHECK(ad_auth_fail_delay_ms(false, 64, 125) == 0);

    /* First credential failure: base delay at nominal jitter. */
    CHECK(ad_auth_fail_delay_ms(true, 0, 100) == 250);
    CHECK(ad_auth_fail_delay_ms(true, 1, 100) == 250);
    /* Doubling per consecutive failure. */
    CHECK(ad_auth_fail_delay_ms(true, 2, 100) == 500);
    CHECK(ad_auth_fail_delay_ms(true, 3, 100) == 1000);
    CHECK(ad_auth_fail_delay_ms(true, 4, 100) == 2000);
    CHECK(ad_auth_fail_delay_ms(true, 5, 100) == 4000);
    /* The exponential reaches the cap and stays there. */
    CHECK(ad_auth_fail_delay_ms(true, 6, 100) == AD_AUTH_FAIL_DELAY_CAP_MS);
    CHECK(ad_auth_fail_delay_ms(true, 64, 100) == AD_AUTH_FAIL_DELAY_CAP_MS);

    /* Jitter scales inside the band and clamps outside it; the
     * final hold still never exceeds the cap. */
    CHECK(ad_auth_fail_delay_ms(true, 1, 75) == 187);
    CHECK(ad_auth_fail_delay_ms(true, 1, 125) == 312);
    CHECK(ad_auth_fail_delay_ms(true, 1, 0) == 187);
    CHECK(ad_auth_fail_delay_ms(true, 1, 1000) == 312);
    CHECK(ad_auth_fail_delay_ms(true, 64, 125) <= AD_AUTH_FAIL_DELAY_CAP_MS);
    CHECK(ad_auth_fail_delay_ms(true, 64, 75) <= AD_AUTH_FAIL_DELAY_CAP_MS);

    fprintf(stderr, "test_auth_backoff: ok\n");
    return 0;
}
