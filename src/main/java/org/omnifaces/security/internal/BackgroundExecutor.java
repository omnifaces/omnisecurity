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

import static java.util.logging.Level.FINE;

import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Supplier;
import java.util.logging.Logger;

import javax.naming.InitialContext;
import javax.naming.NamingException;

import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.spi.CDI;

/**
 * Runs tasks in the background on a managed executor of the server, so that they run with the context of the application: its classloader, CDI and
 * transactions. It takes the default {@code ManagedExecutorService} of Jakarta Concurrency by resource injection in {@link ManagedExecutorHolder}, else by its
 * JNDI name, else the {@code ManagedExecutor} of MicroProfile Context Propagation. It uses none of these types in a signature, and selects the holder by class
 * name only, so that it loads also on a server which offers none of them.
 */
@ApplicationScoped
public class BackgroundExecutor {

    private static final Logger logger = Logger.getLogger(BackgroundExecutor.class.getName());

    private static final String MANAGED_EXECUTOR_HOLDER = "org.omnifaces.security.internal.ManagedExecutorHolder";
    private static final String DEFAULT_MANAGED_EXECUTOR_SERVICE = "java:comp/DefaultManagedExecutorService";
    private static final String MICROPROFILE_MANAGED_EXECUTOR = "org.eclipse.microprofile.context.ManagedExecutor";
    private static final String MISSING = "Running in the background needs a managed executor: the default ManagedExecutorService of Jakarta Concurrency, e.g."
        + " by the feature concurrent on Open Liberty, or a ManagedExecutor of MicroProfile Context Propagation.";

    private Executor executor;

    /**
     * Looks up the managed executor of the server.
     */
    @PostConstruct
    void init() {
        executor = injectedJakartaConcurrency();

        if (executor == null) {
            executor = lookupJakartaConcurrency();
        }

        if (executor == null) {
            executor = lookupMicroProfile();
        }
    }

    /**
     * Runs the given task in the background.
     *
     * @param task The task.
     * @throws IllegalStateException When the server offers no managed executor.
     * @throws RejectedExecutionException When the executor does not accept the task.
     */
    public void execute(Runnable task) {
        requireAvailable();
        executor.execute(task);
    }

    /**
     * Checks that the server offers a managed executor.
     *
     * @throws IllegalStateException When the server offers no managed executor.
     */
    void requireAvailable() {
        if (executor == null) {
            throw new IllegalStateException(MISSING);
        }
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    private static Executor injectedJakartaConcurrency() {
        try {
            return ((Supplier<Executor>) CDI.current().select(Class.forName(MANAGED_EXECUTOR_HOLDER)).get()).get();
        }
        catch (ReflectiveOperationException | RuntimeException | LinkageError e) {
            logger.log(FINE, "No injected ManagedExecutorService.", e);
            return null;
        }
    }

    private static Executor lookupJakartaConcurrency() {
        try {
            var context = new InitialContext();

            try {
                return (Executor) context.lookup(DEFAULT_MANAGED_EXECUTOR_SERVICE);
            }
            finally {
                context.close();
            }
        }
        catch (NamingException | RuntimeException | LinkageError e) {
            logger.log(FINE, "No default ManagedExecutorService.", e);
            return null;
        }
    }

    private static Executor lookupMicroProfile() {
        try {
            return (Executor) CDI.current().select(Class.forName(MICROPROFILE_MANAGED_EXECUTOR)).get();
        }
        catch (ReflectiveOperationException | RuntimeException | LinkageError e) {
            logger.log(FINE, "No MicroProfile ManagedExecutor.", e);
            return null;
        }
    }

}
