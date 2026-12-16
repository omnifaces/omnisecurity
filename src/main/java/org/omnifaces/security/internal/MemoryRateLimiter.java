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
package org.omnifaces.security.internal;

import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

import org.omnifaces.security.SecurityRateLimiter;

/**
 * Counts attempts in the memory of this node, in a fixed window per key, limit and window, measured by the monotonic {@link System#nanoTime()}, so that a
 * change of the wall clock neither stretches nor ends a window. It keeps about a fixed number of counters, so that many keys cannot fill the memory. When that
 * number is reached, it drops the expired counters, at most once per second; when none is expired, it refuses an attempt which needs a new counter, so that
 * filling the counters does not bypass a limit, while existing counters go on as usual.
 */
final class MemoryRateLimiter implements SecurityRateLimiter {

    private static final long PURGE_INTERVAL_NANOS = Duration.ofSeconds(1).toNanos();
    private static final String SEPARATOR = "/";

    private final LongSupplier nanoTime;
    private final int maxCounters;
    private final Map<String, Counter> counters = new ConcurrentHashMap<>();
    private final AtomicLong lastPurge;

    private record Counter(long expires, int count) {

        boolean isExpired(long now) {
            return now - expires >= 0;
        }

        Counter next() {
            return new Counter(expires, count + 1);
        }

    }

    MemoryRateLimiter(int maxCounters) {
        this(System::nanoTime, maxCounters);
    }

    MemoryRateLimiter(LongSupplier nanoTime, int maxCounters) {
        this.nanoTime = nanoTime;
        this.maxCounters = maxCounters;
        this.lastPurge = new AtomicLong(nanoTime.getAsLong() - PURGE_INTERVAL_NANOS);
    }

    @Override
    public boolean tryAcquire(String key, int maxAttempts, Duration window) {
        var now = nanoTime.getAsLong();
        var counterKey = key + SEPARATOR + maxAttempts + SEPARATOR + window;

        if (!counters.containsKey(counterKey) && counters.size() >= maxCounters) {
            purge(now);

            if (counters.size() >= maxCounters) {
                return false;
            }
        }

        var counter = counters.compute(counterKey, (k, existing) -> {
            if (existing == null || existing.isExpired(now)) {
                return new Counter(now + window.toNanos(), 1);
            }

            return existing.count() <= maxAttempts ? existing.next() : existing;
        });

        return counter.count() <= maxAttempts;
    }

    private void purge(long now) {
        var last = lastPurge.get();

        if (now - last < PURGE_INTERVAL_NANOS || !lastPurge.compareAndSet(last, now)) {
            return;
        }

        counters.values().removeIf(counter -> counter.isExpired(now));
    }

}
