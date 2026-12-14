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
package org.omnifaces.security.test.config;

import java.util.concurrent.atomic.AtomicInteger;

import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Named;

/**
 * An {@code @ApplicationScoped} bean in an expression of the configuration, which counts how often it is destroyed.
 */
@Named
@ApplicationScoped
public class TestPrefix {

    static final AtomicInteger DESTROYED = new AtomicInteger();

    public String getValue() {
        return "";
    }

    @PreDestroy
    void destroy() {
        DESTROYED.incrementAndGet();
    }

}
