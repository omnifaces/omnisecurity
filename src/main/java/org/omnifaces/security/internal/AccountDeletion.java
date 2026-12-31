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

import jakarta.enterprise.inject.spi.Bean;
import jakarta.enterprise.inject.spi.BeanManager;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityMailer;
import org.omnifaces.security.SecurityUserStore;

/**
 * Checks that the application can delete an account by a link, see {@link LinkKind#ACCOUNT_DELETION}.
 */
final class AccountDeletion {

    private static final RequiredMethods METHODS = new RequiredMethods("accountDeletionPage", "leave accountDeletionPage out");

    private AccountDeletion() {
        throw new AssertionError();
    }

    /**
     * Checks that the user store and the mailer of the application have the methods which an application with a {@link SecurityConfig#accountDeletionPage()}
     * needs.
     *
     * @param beanManager The bean manager of the application.
     * @throws IllegalStateException When one is missing.
     */
    static void require(BeanManager beanManager) {
        RequiredMethods.findBean(beanManager, RequiredMethods.USER_STORE).map(Bean::getBeanClass)
            .ifPresent(type -> METHODS.require(SecurityUserStore.class, "deleteUser", type));
        RequiredMethods.findBean(beanManager, RequiredMethods.MAILER).map(Bean::getBeanClass)
            .ifPresent(type -> METHODS.require(SecurityMailer.class, "sendAccountDeletion", type));
    }

}
