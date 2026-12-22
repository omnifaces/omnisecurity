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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Hashtable;
import java.util.List;
import java.util.concurrent.Executor;

import javax.naming.Context;
import javax.naming.spi.InitialContextFactory;

import org.junit.jupiter.api.Test;

/**
 * Without an injected executor, tasks run on the one which the server has in JNDI; without any, a task fails with a message which tells what is missing.
 */
class BackgroundExecutorTest {

    private static final List<String> LOOKUPS = new ArrayList<>();

    /**
     * Gives a JNDI context whose every name is an executor which runs a task at once.
     */
    public static class ContextFactory implements InitialContextFactory {

        @Override
        public Context getInitialContext(Hashtable<?, ?> environment) {
            return Stubs.stub(Context.class, (method, args) -> switch (method) {
                case "lookup" -> {
                    LOOKUPS.add((String) args[0]);
                    yield (Executor) Runnable::run;
                }
                case "close" -> null;
                default -> throw new UnsupportedOperationException(method);
            });
        }

    }

    @Test
    void executorOfJndiRunsTask() {
        System.setProperty(Context.INITIAL_CONTEXT_FACTORY, ContextFactory.class.getName());
        var executor = new BackgroundExecutor();

        try {
            executor.init();
        }
        finally {
            System.clearProperty(Context.INITIAL_CONTEXT_FACTORY);
        }

        var ran = new ArrayList<Boolean>();
        executor.execute(() -> ran.add(true));
        assertEquals(List.of(true), ran);
        assertEquals(List.of("java:comp/DefaultManagedExecutorService"), LOOKUPS);
    }

    @Test
    void taskFailsWithoutManagedExecutor() {
        var executor = new BackgroundExecutor();
        executor.init();
        var exception = assertThrows(IllegalStateException.class, () -> executor.execute(() -> {
        }));
        assertTrue(exception.getMessage().contains("needs a managed executor"), exception.getMessage());
    }

}
