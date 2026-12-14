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

import java.util.concurrent.Executor;
import java.util.function.Supplier;

import jakarta.annotation.Resource;
import jakarta.enterprise.concurrent.ManagedExecutorService;
import jakarta.enterprise.context.ApplicationScoped;

/**
 * Holds the default {@link ManagedExecutorService} by resource injection. {@link BackgroundExecutor} selects it by class name only, so that on a server without
 * Jakarta Concurrency only this bean is skipped.
 */
@ApplicationScoped
public class ManagedExecutorHolder implements Supplier<Executor> {

    @Resource
    private ManagedExecutorService executor;

    /**
     * Returns the default {@link ManagedExecutorService}.
     *
     * @return The default {@link ManagedExecutorService}.
     */
    @Override
    public Executor get() {
        return executor;
    }

}
