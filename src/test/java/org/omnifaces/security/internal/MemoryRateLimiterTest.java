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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;

import org.junit.jupiter.api.Test;

class MemoryRateLimiterTest {

    private static final String KEY = "omnisecurity:client:203.0.113.7";
    private static final String OTHER_KEY = "omnisecurity:client:203.0.113.8";
    private static final String THIRD_KEY = "omnisecurity:client:203.0.113.9";
    private static final int MAX_ATTEMPTS = 3;
    private static final Duration WINDOW = Duration.ofMinutes(1);
    private static final int MAX_COUNTERS = 2;
    private static final int ROOMY_MAX_COUNTERS = 10;

    private long now;
    private final MemoryRateLimiter limiter = new MemoryRateLimiter(() -> now, MAX_COUNTERS);

    private void advance(Duration duration) {
        now += duration.toNanos();
    }

    private void exhaust(String key) {
        for (var i = 0; i < MAX_ATTEMPTS; i++) {
            assertTrue(limiter.tryAcquire(key, MAX_ATTEMPTS, WINDOW));
        }
    }

    @Test
    void attemptBeyondLimitIsRefusedUntilWindowEnds() {
        exhaust(KEY);
        assertFalse(limiter.tryAcquire(KEY, MAX_ATTEMPTS, WINDOW));
        advance(WINDOW.minusSeconds(1));
        assertFalse(limiter.tryAcquire(KEY, MAX_ATTEMPTS, WINDOW));
        advance(Duration.ofSeconds(1));
        assertTrue(limiter.tryAcquire(KEY, MAX_ATTEMPTS, WINDOW));
    }

    @Test
    void refusedAttemptsDoNotExtendWindow() {
        exhaust(KEY);

        for (var i = 0; i < MAX_ATTEMPTS * 2; i++) {
            assertFalse(limiter.tryAcquire(KEY, MAX_ATTEMPTS, WINDOW));
        }

        advance(WINDOW);
        exhaust(KEY);
    }

    @Test
    void keysCountApart() {
        exhaust(KEY);
        assertTrue(limiter.tryAcquire(OTHER_KEY, MAX_ATTEMPTS, WINDOW));
    }

    @Test
    void otherLimitOfSameKeyCountsApart() {
        var roomyLimiter = new MemoryRateLimiter(() -> now, ROOMY_MAX_COUNTERS);

        for (var i = 0; i < MAX_ATTEMPTS; i++) {
            assertTrue(roomyLimiter.tryAcquire(KEY, MAX_ATTEMPTS, WINDOW));
        }

        assertFalse(roomyLimiter.tryAcquire(KEY, MAX_ATTEMPTS, WINDOW));
        assertTrue(roomyLimiter.tryAcquire(KEY, MAX_ATTEMPTS + 1, WINDOW));
        assertTrue(roomyLimiter.tryAcquire(KEY, MAX_ATTEMPTS, WINDOW.plusSeconds(1)));
    }

    @Test
    void newCounterBeyondMaxCountersIsRefusedWhileExistingCountersGoOn() {
        assertTrue(limiter.tryAcquire(KEY, MAX_ATTEMPTS, WINDOW));
        assertTrue(limiter.tryAcquire(OTHER_KEY, MAX_ATTEMPTS, WINDOW));
        assertFalse(limiter.tryAcquire(THIRD_KEY, MAX_ATTEMPTS, WINDOW));
        assertTrue(limiter.tryAcquire(KEY, MAX_ATTEMPTS, WINDOW));
    }

    @Test
    void expiredCountersMakeRoomForNewCounter() {
        assertTrue(limiter.tryAcquire(KEY, MAX_ATTEMPTS, WINDOW));
        assertTrue(limiter.tryAcquire(OTHER_KEY, MAX_ATTEMPTS, WINDOW));
        advance(WINDOW);
        assertTrue(limiter.tryAcquire(THIRD_KEY, MAX_ATTEMPTS, WINDOW));
    }

    @Test
    void expiredCountersArePurgedAtMostOncePerSecond() {
        var shortWindow = Duration.ofMillis(100);
        var fourthKey = "omnisecurity:client:203.0.113.10";
        assertTrue(limiter.tryAcquire(KEY, MAX_ATTEMPTS, shortWindow));
        assertTrue(limiter.tryAcquire(OTHER_KEY, MAX_ATTEMPTS, WINDOW));
        advance(shortWindow);
        assertTrue(limiter.tryAcquire(THIRD_KEY, MAX_ATTEMPTS, shortWindow));
        advance(shortWindow);
        assertFalse(limiter.tryAcquire(fourthKey, MAX_ATTEMPTS, WINDOW));
        advance(Duration.ofSeconds(1));
        assertTrue(limiter.tryAcquire(fourthKey, MAX_ATTEMPTS, WINDOW));
    }

    @Test
    void windowSurvivesOverflowOfNanoTime() {
        now = Long.MAX_VALUE - WINDOW.toNanos() / 2;
        exhaust(KEY);
        assertFalse(limiter.tryAcquire(KEY, MAX_ATTEMPTS, WINDOW));
        advance(WINDOW);
        assertTrue(limiter.tryAcquire(KEY, MAX_ATTEMPTS, WINDOW));
    }

}
