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

import java.util.logging.Logger;

import jakarta.transaction.Status;
import jakarta.transaction.TransactionSynchronizationRegistry;

/**
 * Detects a Jakarta transaction of the application around a call of OmniSecurity, whose stores must commit by themselves. It does not detect a transaction of
 * an {@code EntityManager} without Jakarta Transactions.
 */
public final class Transactions {

    private static final Logger logger = Logger.getLogger(Transactions.class.getName());

    private static final String REGISTRY = "java:comp/TransactionSynchronizationRegistry";
    private static final String WITHIN_TRANSACTION = "SecurityAuthenticator is called within a Jakarta transaction of the application, so what it stores is not"
        + " committed when it returns, and what the application stored before may not be found. Call it outside the transaction, e.g. from a bean without"
        + " @Transactional which is no EJB.";

    private Transactions() {
        throw new AssertionError();
    }

    /**
     * Reports a call within a Jakarta transaction. After the commit or rollback, e.g. in an observer with {@code TransactionPhase.AFTER_SUCCESS}, the call is
     * fine. So it is on a server without Jakarta Transactions.
     *
     * @throws IllegalStateException When the current thread is within a Jakarta transaction, in the Faces project stage {@code Development}, by its context
     * parameter in {@code web.xml}. In any other stage, and without that parameter, it logs a warning instead.
     */
    public static void refuse() {
        if (Jndi.find(REGISTRY).filter(Transactions::isRunning).isPresent()) {
            Mistakes.report(SecuritySettings.current().getServletContext(), logger, WITHIN_TRANSACTION);
        }
    }

    private static boolean isRunning(Object registry) {
        if (!(registry instanceof TransactionSynchronizationRegistry transactions)) {
            return false;
        }

        var status = transactions.getTransactionStatus();
        return status == Status.STATUS_ACTIVE || status == Status.STATUS_MARKED_ROLLBACK;
    }

}
