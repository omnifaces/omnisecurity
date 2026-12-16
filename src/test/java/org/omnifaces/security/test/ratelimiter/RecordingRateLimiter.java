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
package org.omnifaces.security.test.ratelimiter;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import jakarta.enterprise.context.ApplicationScoped;

import org.omnifaces.security.SecurityRateLimiter;

/**
 * Records the keys it gets, and refuses every attempt whose key starts with {@link #setRefusing(String)}, if any.
 */
@ApplicationScoped
public class RecordingRateLimiter implements SecurityRateLimiter {

    private final List<String> keys = new CopyOnWriteArrayList<>();
    private volatile String refusing;

    @Override
    public boolean tryAcquire(String key, int maxAttempts, Duration window) {
        keys.add(key);
        return refusing == null || !key.startsWith(refusing);
    }

    public List<String> getKeys() {
        return keys;
    }

    public void setRefusing(String refusing) {
        this.refusing = refusing;
    }

    public void forget() {
        keys.clear();
        refusing = null;
    }

}
