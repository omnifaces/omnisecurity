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
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.internal.Stubs.stub;

import java.lang.reflect.ParameterizedType;
import java.net.URI;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;

import jakarta.enterprise.inject.spi.Bean;
import jakarta.enterprise.inject.spi.BeanManager;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.omnifaces.security.SecurityMailer;
import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

/**
 * A default method which a setting needs, and which only throws, is named when the application starts.
 */
class RequiredMethodsTest {

    private static final RequiredMethods METHODS = new RequiredMethods("someSetting", "leave it out");

    private interface PlainUser extends SecurityUser {
    }

    private interface CountingUser extends SecurityUser {

        @Override
        default int getLoginFailures() {
            return 0;
        }

    }

    private interface InheritingUser extends CountingUser {
    }

    private interface PlainUserStore extends SecurityUserStore<PlainUser> {
    }

    private interface UndoingUserStore extends PlainUserStore {

        @Override
        default void updatePasswordHash(PlainUser user, String passwordHash) {
            throw new AssertionError();
        }

    }

    private interface ChangingUserStore extends PlainUserStore {

        @Override
        default boolean updateEmail(PlainUser user, String newEmail) {
            throw new AssertionError();
        }

    }

    private interface FullUserStore extends ChangingUserStore, UndoingUserStore {
    }

    private abstract static class PlainTokenStore implements SecurityTokenStore<PlainUser> {

        @Override
        public void persist(PlainUser user, String hash, SecurityTokenType type, Instant expires) {
            throw new AssertionError();
        }

    }

    private abstract static class FullTokenStore extends PlainTokenStore {

        @Override
        public void persist(PlainUser user, String hash, SecurityTokenType type, Instant expires, String email) {
            throw new AssertionError();
        }

    }

    private interface PlainMailer extends SecurityMailer<PlainUser> {
    }

    private interface ChangeMailer extends PlainMailer {

        @Override
        default void sendEmailChange(PlainUser user, String newEmail, URI link) {
            throw new AssertionError();
        }

    }

    private interface NoticeMailer extends ChangeMailer {

        @Override
        default void sendEmailChangeNotice(PlainUser user, String oldEmail, Optional<URI> undoLink) {
            throw new AssertionError();
        }

    }

    private interface FullMailer extends NoticeMailer {

        @Override
        default void sendEmailChangeUndoNotice(PlainUser user, String undoneEmail) {
            throw new AssertionError();
        }

    }

    private interface DeletingUserStore extends PlainUserStore {

        @Override
        default void deleteUser(PlainUser user) {
            throw new AssertionError();
        }

    }

    private interface DeletionMailer extends PlainMailer {

        @Override
        default void sendAccountDeletion(PlainUser user, URI link) {
            throw new AssertionError();
        }

    }

    private static final class Producer {
    }

    @Test
    void missingMethodIsNamedWithSettingClassAndAlternative() {
        var message = assertThrows(IllegalStateException.class, () -> METHODS.require(SecurityUser.class, "getLoginFailures", PlainUser.class)).getMessage();

        for (var expected : Set.of("someSetting", "SecurityUser#getLoginFailures", PlainUser.class.getName(), "leave it out")) {
            assertTrue(message.contains(expected), message);
        }
    }

    @Test
    void ownOrInheritedMethodIsFound() {
        assertDoesNotThrow(() -> METHODS.require(SecurityUser.class, "getLoginFailures", CountingUser.class));
        assertDoesNotThrow(() -> METHODS.require(SecurityUser.class, "getLoginFailures", InheritingUser.class));
    }

    @Test
    void classOfProducerIsNotChecked() {
        assertDoesNotThrow(() -> METHODS.require(SecurityUserStore.class, "addLoginFailure", Producer.class));
    }

    @Test
    void overloadDoesNotReplaceMissingMethod() {
        var failure = assertThrows(IllegalStateException.class, () -> METHODS.require(SecurityTokenStore.class, "persist", PlainTokenStore.class));
        assertTrue(failure.getMessage().contains("persist(SecurityUser, String, SecurityTokenType, Instant, String)"), failure.getMessage());
        assertDoesNotThrow(() -> METHODS.require(SecurityTokenStore.class, "persist", FullTokenStore.class));
    }

    @Test
    void emailChangeNeedsMethodsOfStoresAndMailer() {
        assertDoesNotThrow(() -> requireEmailChange(true, FullUserStore.class, FullTokenStore.class, FullMailer.class));
        assertDoesNotThrow(() -> requireEmailChange(true, null, null, null));
        assertMissing("SecurityUserStore#updateEmail", true, UndoingUserStore.class, FullTokenStore.class, FullMailer.class);
        assertMissing("SecurityTokenStore#persist", true, FullUserStore.class, PlainTokenStore.class, FullMailer.class);
        assertMissing("SecurityMailer#sendEmailChange", true, FullUserStore.class, FullTokenStore.class, PlainMailer.class);
        assertMissing("SecurityMailer#sendEmailChangeNotice", true, FullUserStore.class, FullTokenStore.class, ChangeMailer.class);
    }

    @Test
    void onlyUndoOfEmailChangeNeedsNewPasswordAndItsNotice() {
        assertMissing("SecurityUserStore#updatePasswordHash", true, ChangingUserStore.class, FullTokenStore.class, FullMailer.class);
        assertMissing("SecurityMailer#sendEmailChangeUndoNotice", true, FullUserStore.class, FullTokenStore.class, NoticeMailer.class);
        assertDoesNotThrow(() -> requireEmailChange(false, ChangingUserStore.class, FullTokenStore.class, NoticeMailer.class));
    }

    @Test
    void accountDeletionNeedsMethodsOfUserStoreAndMailer() {
        assertDoesNotThrow(() -> requireAccountDeletion(DeletingUserStore.class, DeletionMailer.class));
        assertDoesNotThrow(() -> requireAccountDeletion(null, null));
        assertMissing("SecurityUserStore#deleteUser", "accountDeletionPage", () -> requireAccountDeletion(PlainUserStore.class, DeletionMailer.class));
        assertMissing("SecurityMailer#sendAccountDeletion", "accountDeletionPage", () -> requireAccountDeletion(DeletingUserStore.class, PlainMailer.class));
    }

    private static void assertMissing(String expected, boolean undoable, Class<?> userStore, Class<?> tokenStore, Class<?> mailer) {
        assertMissing(expected, "emailChangePage", () -> requireEmailChange(undoable, userStore, tokenStore, mailer));
    }

    private static void assertMissing(String expected, String setting, Executable check) {
        var message = assertThrows(IllegalStateException.class, check).getMessage();
        assertTrue(message.contains(expected + "(") && message.contains(setting), message);
    }

    private static void requireAccountDeletion(Class<?> userStore, Class<?> mailer) {
        AccountDeletion.require(beanManager(userStore, null, mailer));
    }

    private static void requireEmailChange(boolean undoable, Class<?> userStore, Class<?> tokenStore, Class<?> mailer) {
        EmailChanges.require(beanManager(userStore, tokenStore, mailer), undoable);
    }

    /**
     * Returns the bean manager of an application with beans of the given classes; {@code null} is no bean.
     */
    private static BeanManager beanManager(Class<?> userStore, Class<?> tokenStore, Class<?> mailer) {
        return stub(BeanManager.class, (method, args) -> {
            if ("resolve".equals(method)) {
                return ((Set<?>) args[0]).stream().findFirst().orElse(null);
            }

            var contract = ((ParameterizedType) args[0]).getRawType();
            var type = contract == SecurityUserStore.class ? userStore : contract == SecurityTokenStore.class ? tokenStore : mailer;
            return type == null ? Set.of() : Set.of(stub(Bean.class, (beanMethod, beanArgs) -> type));
        });
    }

}
