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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URL;
import java.net.URLClassLoader;
import java.util.Hashtable;
import java.util.List;

import javax.naming.Context;
import javax.naming.spi.InitialContextFactory;

import jakarta.servlet.ServletContext;
import jakarta.transaction.Status;
import jakarta.transaction.TransactionSynchronizationRegistry;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * A call within a Jakarta transaction fails during development, else it logs a warning. A call after its commit or rollback, or without Jakarta Transactions,
 * is fine.
 */
class TransactionsTest {

    private static int status;
    private static boolean foreign;

    private String projectStage;
    private SecuritySettings settings;

    /**
     * Gives a JNDI context which only has the registry of the transactions.
     */
    public static class ContextFactory implements InitialContextFactory {

        @Override
        public Context getInitialContext(Hashtable<?, ?> environment) {
            return Stubs.stub(Context.class, (method, args) -> switch (method) {
                case "lookup" -> {
                    assertEquals("java:comp/TransactionSynchronizationRegistry", args[0]);
                    yield foreign ? new Object() : Stubs.stub(TransactionSynchronizationRegistry.class, (name, none) -> status);
                }
                case "close" -> null;
                default -> throw new UnsupportedOperationException(method);
            });
        }

    }

    @BeforeEach
    void register() {
        System.setProperty(Context.INITIAL_CONTEXT_FACTORY, ContextFactory.class.getName());
        settings = SecuritySettings.register(Stubs.stub(ServletContext.class, (method, args) -> switch (method) {
            case "setAttribute" -> null;
            case "getAttribute" -> settings;
            case "getInitParameter" -> "jakarta.faces.PROJECT_STAGE".equals(args[0]) ? projectStage : null;
            default -> throw new UnsupportedOperationException(method);
        }), null);
    }

    @AfterEach
    void unregister() {
        foreign = false;
        System.clearProperty(Context.INITIAL_CONTEXT_FACTORY);
        settings.unregister();
    }

    @ParameterizedTest
    @ValueSource(ints = { Status.STATUS_ACTIVE, Status.STATUS_MARKED_ROLLBACK })
    void failsWithinTransactionInDevelopment(int running) {
        projectStage = "Development";
        status = running;
        var exception = assertThrows(IllegalStateException.class, Transactions::refuse);
        assertTrue(exception.getMessage().contains("within a Jakarta transaction"), exception.getMessage());
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = { "Production", "SystemTest", "UnitTest" })
    void warnsWithinTransactionInOtherStage(String stage) {
        projectStage = stage;
        status = Status.STATUS_ACTIVE;
        var warnings = RecordedLog.of(Transactions.class, Transactions::refuse);
        assertEquals(1, warnings.size());
        assertTrue(warnings.get(0).contains("within a Jakarta transaction"), warnings::toString);
    }

    @ParameterizedTest
    @ValueSource(ints = { Status.STATUS_NO_TRANSACTION, Status.STATUS_COMMITTED, Status.STATUS_ROLLEDBACK })
    void allowsCallOutsideTransaction(int ended) {
        projectStage = "Development";
        status = ended;
        assertEquals(List.of(), RecordedLog.of(Transactions.class, Transactions::refuse));
    }

    @Test
    void allowsCallWhenRegistryIsOfAnotherType() {
        foreign = true;
        projectStage = "Development";
        assertEquals(List.of(), RecordedLog.of(Transactions.class, Transactions::refuse));
    }

    @Test
    void allowsCallWithoutJta() {
        System.clearProperty(Context.INITIAL_CONTEXT_FACTORY);
        projectStage = "Development";
        assertEquals(List.of(), RecordedLog.of(Transactions.class, Transactions::refuse));
    }

    @Test
    void worksWithoutJtaClasses() throws Exception {
        System.clearProperty(Context.INITIAL_CONTEXT_FACTORY);

        try (var classLoader = new URLClassLoader(new URL[] { Transactions.class.getProtectionDomain().getCodeSource().getLocation() }, new WithoutJta())) {
            var type = classLoader.loadClass(Transactions.class.getName());
            assertNotSame(Transactions.class, type);
            assertThrows(ClassNotFoundException.class, () -> classLoader.loadClass(Status.class.getName()));
            assertDoesNotThrow(type::getDeclaredMethods); // CDI does this when it scans the JAR.
            type.getMethod("refuse").invoke(null);
        }
    }

    /**
     * Hides the classes of Jakarta Transactions, and those of OmniSecurity, which the class loader below it then loads itself.
     */
    private static final class WithoutJta extends ClassLoader {

        private WithoutJta() {
            super(TransactionsTest.class.getClassLoader());
        }

        @Override
        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            if (name.startsWith("jakarta.transaction.") || name.startsWith("org.omnifaces.security.")) {
                throw new ClassNotFoundException(name);
            }

            return super.loadClass(name, resolve);
        }

    }

}
