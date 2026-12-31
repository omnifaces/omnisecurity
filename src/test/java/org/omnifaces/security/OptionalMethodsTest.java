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
package org.omnifaces.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.omnifaces.security.test.notokenstore.control.StubTokenStore;

/**
 * What an application gets when it implements only the required methods: no MFA, no sign-up by a provider, no email verification, no password reset, no email
 * change, no magic link, and no outdated password hashes.
 */
class OptionalMethodsTest {

    private static final class User implements SecurityUser {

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

    private static final class Mailer implements SecurityMailer<User> {

        @Override
        public void sendEmailVerification(User user, URI link) {
            throw new AssertionError();
        }

        @Override
        public void sendPasswordReset(User user, URI link) {
            throw new AssertionError();
        }

        @Override
        public void sendLoginChangeNotice(User user, SecurityLoginChange change) {
            throw new AssertionError();
        }

    }

    private static class UserStore implements SecurityUserStore<User> {

        @Override
        public Optional<User> findByCallerUniqueId(String callerUniqueId) {
            return Optional.empty();
        }

        @Override
        public Optional<User> findByEmail(String email) {
            return Optional.empty();
        }

        @Override
        public boolean replacePasswordHash(User user, String currentHash, String newHash) {
            throw new UnsupportedOperationException();
        }

    }

    private record Token(User getUser, Instant getExpires) implements SecurityToken<User> {
    }

    private static final class ExternalLoginStore implements SecurityExternalLoginStore<User> {

        @Override
        public Optional<User> findByExternalLogin(String provider, String subject) {
            return Optional.empty();
        }

        @Override
        public List<String> findProviders(User user) {
            return List.of();
        }

        @Override
        public void linkExternalLogin(User user, String provider, String subject) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void unlinkExternalLogin(User user, String provider) {
            throw new UnsupportedOperationException();
        }

    }

    private static final class PasswordHasher implements SecurityPasswordHasher {

        @Override
        public String hash(String password) {
            return password;
        }

        @Override
        public boolean verify(String password, String hash) {
            return password.equals(hash);
        }

    }

    private final User user = new User();

    @Test
    void userHasNoMfaAndNeedsNone() {
        assertNull(user.getTotpSecret());
        assertFalse(user.isMfaRequired());
        assertTrue(user.isMfaSetupAllowedAtLogin());
    }

    @Test
    void emailIsInUseWhenItsUserIsFound() {
        assertFalse(new UserStore().isEmailInUse(user.getEmail()));
        assertTrue(new UserStore() {

            @Override
            public Optional<User> findByEmail(String email) {
                return Optional.of(user);
            }

        }.isEmailInUse(user.getEmail()));
    }

    @Test
    void mfaFailsWithNameOfMissingMethod() {
        var store = new UserStore();
        assertUnsupported("createTotpSecret", () -> store.createTotpSecret(user, "secret", 0));
        assertUnsupported("updateTotpTimeStep", () -> store.updateTotpTimeStep(user, 0));
        assertUnsupported("deleteTotpSecret", () -> store.deleteTotpSecret(user));
    }

    @Test
    void emailVerificationAndPasswordResetTellWhichMethodIsMissing() {
        var userStore = new UserStore();
        assertUnsupported("SecurityUserStore#markEmailVerified", () -> userStore.markEmailVerified(user));
        assertUnsupported("SecurityUserStore#updatePasswordHash", () -> userStore.updatePasswordHash(user, "hash"));
    }

    @Test
    void emailChangeAndMagicLinkTellWhichMethodIsMissing() {
        var mailer = new Mailer();
        var link = URI.create("https://example.com");
        assertUnsupported("SecurityMailer#sendMagicLink", () -> mailer.sendMagicLink(user, link));
        assertUnsupported("SecurityMailer#sendEmailChange ", () -> mailer.sendEmailChange(user, "new@example.com", link));
        assertUnsupported("SecurityMailer#sendEmailChangeNotice", () -> mailer.sendEmailChangeNotice(user, "old@example.com", Optional.of(link)));
        assertUnsupported("SecurityMailer#sendEmailChangeUndoNotice", () -> mailer.sendEmailChangeUndoNotice(user, "new@example.com"));
        assertUnsupported("SecurityUserStore#updateEmail", () -> new UserStore().updateEmail(user, "new@example.com"));
        SecurityToken<User> token = new Token(user, Instant.EPOCH);
        assertUnsupported("SecurityToken#getEmail", token::getEmail);
        assertUnsupported(
            "SecurityTokenStore#persist with email",
            () -> new StubTokenStore().persist(user, "hash", SecurityTokenType.EMAIL_CHANGE, Instant.EPOCH, "new@example.com")
        );
    }

    @Test
    void accountDeletionTellsWhichMethodIsMissing() {
        assertUnsupported("SecurityUserStore#deleteUser", () -> new UserStore().deleteUser(user));
        assertUnsupported("SecurityMailer#sendAccountDeletion", () -> new Mailer().sendAccountDeletion(user, URI.create("https://example.com")));
    }

    @Test
    void providerDoesNotSignUp() {
        assertEquals(Optional.empty(), new ExternalLoginStore().createUser("google", new SecurityOAuthUser("1", user.getEmail(), true)));
    }

    @Test
    void passwordHashIsNeverOutdated() {
        assertFalse(new PasswordHasher().needsRehash("hash"));
    }

    @Test
    void countingLoginFailuresNeedsAnImplementation() {
        assertUnsupported("SecurityUser#getLoginFailures", user::getLoginFailures);
        assertUnsupported("SecurityUserStore#addLoginFailure", () -> new UserStore().addLoginFailure(user));
        assertUnsupported("SecurityUserStore#resetLoginFailures", () -> new UserStore().resetLoginFailures(user));
    }

    private static void assertUnsupported(String method, Executable call) {
        var exception = assertThrows(UnsupportedOperationException.class, call);
        assertTrue(exception.getMessage().contains(method), exception.getMessage());
    }

}
