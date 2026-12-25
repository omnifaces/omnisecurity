/*
 * Copyright OmniFaces
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */
package org.omnifaces.security;

import java.time.Duration;

/**
 * Counts attempts per key within a time window, for the rate limits {@link SecurityConfig#clientRateLimit()}, {@link SecurityConfig#loginRateLimit()},
 * {@link SecurityConfig#mfaRateLimit()} and {@link SecurityConfig#linkRateLimit()}. The application may provide a CDI bean of it, e.g. to count in a store
 * which every node of a cluster shares, or to let a gateway in front decide; or to keep counting across a restart, to count by another algorithm, such as a
 * sliding window, to let certain keys through, such as those of an office network, or to log and alert on refusals. Without one, OmniSecurity counts in the
 * memory of each node, so with several nodes a client gets the limit once per node.
 * <p>
 * It runs on the thread of the request which makes the attempt, also within a login, so keep it fast. For the sending of a link, it also runs in the
 * background, without request scope, once the user is found, see {@link SecurityConfig#linkRateLimit()}. When it throws, the attempt fails with that exception;
 * in the background, the link is not sent, and a warning is logged. The application may have one such bean at most: with more, every attempt fails with an
 * {@code AmbiguousResolutionException}.
 */
public interface SecurityRateLimiter {

    /**
     * Counts an attempt for the given key, and returns whether it is within the given limit: at most {@code maxAttempts} attempts in a fixed window of the
     * given duration, which starts at the first attempt after the previous window. An attempt beyond the limit need not be counted.
     *
     * @param key The key, e.g. {@code omnisecurity:client:203.0.113.7}. An email or caller unique ID in it is hashed by unsalted SHA-256: pseudonymized, not
     * anonymous, as whoever knows one can hash it too, so treat the keys as personal data. Each limit has keys of its own.
     * @param maxAttempts The most attempts within the window, at least 1 and at most 1,000.
     * @param window The duration of the window, at least 1 second and at most 1 day.
     * @return Whether the attempt is within the limit. When {@code false}, OmniSecurity refuses the attempt.
     */
    boolean tryAcquire(String key, int maxAttempts, Duration window);

}
