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
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Set;

import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

class LoginFailuresTest {

    private interface PlainUser extends SecurityUser {
    }

    private static class ConcretePlainUser implements PlainUser {

        @Override
        public String getCallerUniqueId() {
            return "1";
        }

        @Override
        public Set<String> getCallerGroups() {
            return Set.of();
        }

        @Override
        public String getEmail() {
            return "alice@example.com";
        }

        @Override
        public boolean isEmailVerified() {
            return true;
        }

        @Override
        public String getPasswordHash() {
            return null;
        }

    }

    private interface CountingStore<U extends SecurityUser> extends SecurityUserStore<U> {

        @Override
        default void addLoginFailure(U user) {
            throw new AssertionError();
        }

        @Override
        default void resetLoginFailures(U user) {
            throw new AssertionError();
        }

    }

    private abstract static class StoreOfPlainUser implements CountingStore<ConcretePlainUser>, SecurityUserStore<ConcretePlainUser> {
    }

    private abstract static class StoreOfPlainSubclass<U extends ConcretePlainUser> implements CountingStore<U>, SecurityUserStore<U> {
    }

    private static final class GenericPlainUser<T> extends ConcretePlainUser {
    }

    private abstract static class StoreOfGenericUser
        implements
            CountingStore<GenericPlainUser<Long>>,
            SecurityUserStore<GenericPlainUser<Long>> {
    }

    private abstract static class StoreOfAnyUser implements CountingStore<SecurityUser>, SecurityUserStore<SecurityUser> {
    }

    @Test
    void userTypeOfStoreIsCheckedUnlessAbstract() {
        assertThrows(IllegalStateException.class, () -> requireMethods(StoreOfPlainUser.class));
        assertThrows(IllegalStateException.class, () -> requireMethods(StoreOfPlainSubclass.class));
        assertThrows(IllegalStateException.class, () -> requireMethods(StoreOfGenericUser.class));
        assertDoesNotThrow(() -> requireMethods(StoreOfAnyUser.class));
    }

    private static void requireMethods(Class<?> store) {
        LoginFailures.requireMethods(store, Set.of(store.getGenericInterfaces()));
    }

}
