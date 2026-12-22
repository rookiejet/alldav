/*
 * Auth-failure response-delay policy for the h2o adapter
 * (DESIGN Sec. 11.1). Failed credential verifications hold
 * their finished 401 for an exponentially increasing delay so
 * password guessing stays slow, but the hold is capped well
 * below typical client response timeouts: past about five
 * seconds many Basic-auth clients abort and report a timeout
 * instead of surfacing the 401 (and the later 429) to the
 * user. No delay at all is applied to requests that carried
 * no username: standard clients send an unauthenticated probe
 * before their stored credentials, and that probe cannot be a
 * password guess. Credential-less failures are audit-only at
 * the caller too: they spend no rate-limit token, so parallel
 * probe fan-out cannot drain a shared bucket and turn the
 * credentialed retries into 429s.
 */
#ifndef ALLDAV_SERVER_AUTH_BACKOFF_H
#define ALLDAV_SERVER_AUTH_BACKOFF_H

#include <stdbool.h>
#include <stdint.h>

#define AD_AUTH_FAIL_DELAY_BASE_MS 250u
#define AD_AUTH_FAIL_DELAY_CAP_MS 5000u

/* Response-hold delay for one failed verification.
 * has_username is false when the request carried no Basic
 * username (or an empty one). streak is the consecutive
 * credential-failure count for the (peer, username) bucket
 * AFTER this failure (0 or 1 both mean the first failure).
 * jitter_pct is 75..125 (the caller supplies the +-25% mix);
 * values outside that range are clamped. Returns 0 when the
 * 401 must be delivered immediately. */
static inline uint32_t ad_auth_fail_delay_ms(bool has_username, unsigned streak,
                                             unsigned jitter_pct) {
    if (!has_username)
        return 0;
    if (jitter_pct < 75)
        jitter_pct = 75;
    if (jitter_pct > 125)
        jitter_pct = 125;
    uint64_t ms = AD_AUTH_FAIL_DELAY_BASE_MS;
    for (unsigned i = 1; i < streak && ms < AD_AUTH_FAIL_DELAY_CAP_MS; i++)
        ms *= 2;
    if (ms > AD_AUTH_FAIL_DELAY_CAP_MS)
        ms = AD_AUTH_FAIL_DELAY_CAP_MS;
    uint64_t delay = ms * jitter_pct / 100;
    if (delay > AD_AUTH_FAIL_DELAY_CAP_MS)
        delay = AD_AUTH_FAIL_DELAY_CAP_MS;
    return delay == 0 ? 1 : (uint32_t)delay;
}

#endif /* ALLDAV_SERVER_AUTH_BACKOFF_H */
