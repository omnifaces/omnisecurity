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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.time.Duration;
import java.util.concurrent.FutureTask;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

class FirstUseTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    private final AtomicInteger calls = new AtomicInteger();

    @Test
    void supplierIsCalledOnce() {
        var firstUse = new FirstUse<>(calls::incrementAndGet);
        assertEquals(1, firstUse.get());
        assertEquals(1, firstUse.get());
        assertEquals(1, calls.get());
    }

    @Test
    void supplierWhichThrowsIsCalledAgainOnNextUse() {
        var firstUse = new FirstUse<>(() -> {
            if (calls.incrementAndGet() == 1) {
                throw new IllegalStateException();
            }

            return calls.get();
        });
        assertThrows(IllegalStateException.class, firstUse::get);
        assertEquals(2, firstUse.get());
        assertEquals(2, firstUse.get());
    }

    @Test
    void threadWhichWaitsForSupplierGetsSameValue() {
        var firstUse = new AtomicReference<FirstUse<Integer>>();
        var waiting = new FutureTask<>(() -> firstUse.get().get());
        firstUse.set(new FirstUse<>(() -> {
            var thread = new Thread(waiting);
            thread.start();

            while (thread.isAlive() && thread.getState() != Thread.State.BLOCKED) {
                Thread.onSpinWait();
            }

            return calls.incrementAndGet();
        }));
        assertTimeoutPreemptively(TIMEOUT, () -> {
            assertEquals(1, firstUse.get().get());
            assertEquals(1, waiting.get());
        });
    }

}
