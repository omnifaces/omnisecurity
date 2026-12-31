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

import static java.util.stream.Collectors.toSet;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.internal.Stubs.stub;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.enterprise.inject.spi.Bean;
import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityMailer;
import org.omnifaces.security.SecurityToken;
import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

/**
 * An email change link does not outlive a password reset, also when the reset comes while the link is created, mailed or used. The old email can undo the
 * change as long as the user cannot change the email again, and nothing which a thief can do ends that.
 */
class EmailChangeTest {

    private static final String ID = "1";
    private static final String EMAIL = "alice@example.com";
    private static final String NEW_EMAIL = "new@example.com";
    private static final String OTHER_EMAIL = "bob@example.com";
    private static final String HASH = "hash";
    private static final String NEW_HASH = "new hash";
    private static final String NOTICE = "notice " + EMAIL;
    private static final String LINK = "link " + NEW_EMAIL;
    private static final String UNDO = "undo " + EMAIL;
    private static final String PASSWORD = "new password";
    private static final HttpServletRequest REQUEST = stub(HttpServletRequest.class, (method, args) -> null);

    @SecurityConfig(baseURL = "https://example.com", emailChangePage = "/user/email", emailChangeUndoPage = "/undo", accountDeletionPage = "/user/delete")
    private static final class Config {
    }

    @SecurityConfig(baseURL = "https://example.com", emailChangePage = "/user/email", emailChangeUndoGracePeriod = "0")
    private static final class NoGracePeriod {
    }

    @SecurityConfig(baseURL = "https://example.com", emailChangePage = "/user/email")
    private static final class NoUndoPage {
    }

    @SecurityConfig(baseURL = "https://example.com", emailChangePage = "/user/email", emailChangeUndoPage = "/undo", emailChangeUndoGracePeriod = "0")
    private static final class UndoPageWithoutGracePeriod {
    }

    @SecurityConfig(baseURL = "https://example.com", emailChangePage = "/user/email", emailChangeUndoPage = "/undo", emailChangeUndoGracePeriod = "PT1H")
    private static final class InvalidGracePeriod {
    }

    @SecurityConfig(baseURL = "https://example.com", emailChangePage = "/user/email", emailChangeUndoPage = "undo")
    private static final class InvalidUndoPage {
    }

    private record User(String getCallerUniqueId, String getEmail, String getPasswordHash, boolean isEmailVerified) implements SecurityUser {

        @Override
        public Set<String> getCallerGroups() {
            return Set.of();
        }

    }

    private record Token(SecurityUser getUser, SecurityTokenType type, Instant getExpires, String getEmail) implements SecurityToken<SecurityUser> {
    }

    private final TokenLinks links = new TokenLinks();
    private final List<String> mails = new ArrayList<>();
    private final Map<String, Token> tokens = new HashMap<>();
    private SecuritySettings settings;
    private User user = new User(ID, EMAIL, HASH, true);
    private String token;
    private String undoToken;
    private boolean unlinked;
    private boolean refusesUpdate;
    private Runnable queued = () -> {
    };
    private Runnable onNotice = () -> {
    };
    private Runnable onUpdate = () -> {
    };
    private Runnable onPasswordUpdate = () -> {
    };
    private Runnable onLink = () -> {
    };
    private Runnable onDeleteExpired = () -> {
    };
    private Runnable onDeleteLimit = () -> {
    };
    private Runnable onDeleteMagicLinks = () -> {
    };
    private String inUse = OTHER_EMAIL;
    private final UserStores userStores = new UserStores();

    private final SecurityTokenStore<SecurityUser> tokenStore = new SecurityTokenStore<>() {

        @Override
        public void persist(SecurityUser user, String hash, SecurityTokenType type, Instant expires) {
            persist(user, hash, type, expires, null);
        }

        @Override
        public void persist(SecurityUser user, String hash, SecurityTokenType type, Instant expires, String email) {
            if (tokens.putIfAbsent(hash, new Token(user, type, expires, email)) != null) {
                throw new IllegalStateException("Hash is not unique.");
            }
        }

        @Override
        public Optional<? extends SecurityToken<SecurityUser>> find(String hash, SecurityTokenType type) {
            return Optional.ofNullable(tokens.get(hash))
                .filter(token -> token.type() == type && token.getExpires().isAfter(Instant.now()))
                .map(
                    token -> new Token(
                        token.getUser().getCallerUniqueId().equals(ID) ? EmailChangeTest.this.user : token.getUser(), type, token.getExpires(), token.getEmail()
                    )
                );
        }

        @Override
        public boolean update(String hash, SecurityTokenType type, Instant expires) {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean delete(String hash) {
            return tokens.remove(hash) != null;
        }

        @Override
        public void deleteStale(SecurityUser user, SecurityTokenType type) {
            tokens.values().removeIf(
                token -> token.getUser().getCallerUniqueId().equals(user.getCallerUniqueId())
                    && (token.type() == type || !token.getExpires().isAfter(Instant.now()))
            );

            if (type == null) {
                onDeleteExpired.run();
            }

            if (type == SecurityTokenType.EMAIL_CHANGE_LIMIT) {
                onDeleteLimit.run();
            }

            if (type == SecurityTokenType.MAGIC_LINK) {
                onDeleteMagicLinks.run();
            }
        }

        @Override
        public void deleteOthers(SecurityUser user, SecurityTokenType type, String hash) {
            throw new UnsupportedOperationException();
        }

    };

    @BeforeEach
    void inject() {
        inject(Config.class);
    }

    @SuppressWarnings("unchecked")
    private void inject(Class<?> config) {
        settings = SecuritySettings.register(Stubs.servletContext(), config.getAnnotation(SecurityConfig.class));
        SecurityUserStore<SecurityUser> userStore = stub(SecurityUserStore.class, (method, args) -> switch (method) {
            case "findByCallerUniqueId" -> Optional.of(user);
            case "isEmailInUse" -> args[0].equals(inUse) || args[0].equals(user.getEmail());
            case "updateEmail" -> {
                onUpdate.run();

                if (refusesUpdate) {
                    yield false;
                }

                user = new User(ID, (String) args[1], user.getPasswordHash(), true);
                yield true;
            }
            case "updatePasswordHash" -> {
                onPasswordUpdate.run();
                user = new User(ID, user.getEmail(), (String) args[1], user.isEmailVerified());
                yield null;
            }
            default -> throw new UnsupportedOperationException(method);
        });
        SecurityMailer<SecurityUser> mailer = stub(SecurityMailer.class, (method, args) -> {
            switch (method) {
                case "sendEmailChange" -> {
                    mails.add("link " + args[1]);
                    token = tokenOf(args[2]);
                    onLink.run();
                }
                case "sendEmailChangeNotice" -> {
                    assertEquals(args[1], user.getEmail());
                    var undoLink = (Optional<?>) args[2];
                    mails.add((undoLink.isPresent() ? "undo " : "notice ") + args[1]);
                    undoToken = undoLink.map(EmailChangeTest::tokenOf).orElse(undoToken);
                    onNotice.run();
                }
                case "sendAccountDeletion" -> {
                    mails.add("deletion " + user.getEmail());
                    token = tokenOf(args[1]);
                }
                case "sendEmailChangeUndoNotice" -> mails.add("undone " + args[1]);
                default -> throw new UnsupportedOperationException(method);
            }

            return null;
        });
        Bean<SecurityMailer<?>> bean = stub(Bean.class, (method, args) -> ApplicationScoped.class);
        Instance.Handle<SecurityMailer<?>> handle = stub(Instance.Handle.class, (method, args) -> method.equals("get") ? mailer : bean);
        var tokenStores = new TokenStores();
        var rateLimits = new RateLimits();
        Stubs.inject(tokenStores, "tokenStore", new FirstUse<>(() -> Optional.of(tokenStore)));
        Stubs.inject(userStores, "tokenStores", tokenStores);
        Stubs.inject(userStores, "userStore", new FirstUse<>(() -> userStore));
        Stubs.inject(rateLimits, "rateLimiter", new FirstUse<>(() -> new MemoryRateLimiter(10)));
        Stubs.inject(links, "tokenStores", tokenStores);
        Stubs.inject(links, "userStores", userStores);
        Stubs.inject(links, "rateLimits", rateLimits);
        Stubs.inject(links, "externalLogins", new ExternalLogins() {

            @Override
            public void unlinkAll(SecurityUser user) {
                unlinked = true;
            }

        });
        Stubs.inject(links, "passwordHashing", new PasswordHashing() {

            @Override
            public String hash(String password) {
                return "hash of " + password;
            }

        });
        Stubs.inject(links, "mailers", stub(Instance.class, (method, args) -> method.equals("getHandle") ? handle : false));
        Stubs.inject(links, "executor", new BackgroundExecutor() {

            @Override
            void requireAvailable() {
                // It is.
            }

            @Override
            public void execute(Runnable task) {
                queued.run();
                task.run();
            }

        });
    }

    @AfterEach
    void unregister() {
        settings.unregister();
    }

    @Test
    void linkWhichCannotBeSentFailsBeforePasswordIsCheckedAndCounted() {
        var failure = new IllegalStateException();
        var authenticator = new SecurityAuthenticator();
        Stubs.inject(authenticator, "tokenLinks", new TokenLinks() {

            @Override
            public void requireSendable(LinkKind kind) {
                throw failure;
            }

        });
        assertSame(failure, assertThrows(IllegalStateException.class, () -> authenticator.sendEmailChange("password", NEW_EMAIL)));
    }

    @Test
    void oldEmailGetsOneNoticeWithUndoOnceLinkIsUsed() {
        assertTrue(send(NEW_EMAIL));
        assertEquals(List.of(LINK), mails);
        assertTrue(use());
        assertEquals(List.of(LINK, UNDO), mails);
        assertEquals(NEW_EMAIL, user.getEmail());
    }

    @Test
    void failingNoticeWithoutUndoLeavesEmailAndLinkUsable() {
        settings.unregister();
        inject(NoGracePeriod.class);
        send(NEW_EMAIL);
        onNotice = () -> {
            throw new UnsupportedOperationException();
        };
        assertThrows(UnsupportedOperationException.class, this::use);
        assertEquals(EMAIL, user.getEmail());
        onNotice = () -> {
        };
        assertTrue(use());
        assertEquals(NEW_EMAIL, user.getEmail());
    }

    @Test
    void emailInUseGetsNoLinkAndEndsEarlierOne() {
        send(NEW_EMAIL);
        mails.clear();
        assertTrue(send(OTHER_EMAIL));
        assertEquals(List.of(), mails);
        assertTrue(tokens.isEmpty());
    }

    @Test
    void resetBeforeLinkIsCreatedLeavesNoLink() {
        queued = this::reset;
        assertTrue(send(NEW_EMAIL));
        assertEquals(List.of(), mails);
        assertTrue(tokens.isEmpty());
    }

    @Test
    void resetWhileLinkIsMailedEndsLink() {
        onLink = this::reset;
        assertTrue(send(NEW_EMAIL));
        assertFalse(use());
        assertEquals(EMAIL, user.getEmail());
    }

    @Test
    void failingUpdateLeavesLinkUsable() {
        send(NEW_EMAIL);
        onUpdate = () -> {
            throw new IllegalStateException();
        };
        assertThrows(IllegalStateException.class, this::use);
        onUpdate = () -> {
        };
        assertTrue(use());
        assertEquals(NEW_EMAIL, user.getEmail());
    }

    @Test
    void resetDuringFailingUpdateEndsLink() {
        send(NEW_EMAIL);
        onUpdate = () -> {
            reset();
            throw new IllegalStateException();
        };
        assertThrows(IllegalStateException.class, this::use);
        assertTrue(tokens.isEmpty());
    }

    @Test
    void undoRestoresEmailWithNewPasswordAndForgetsLogins() {
        change();
        tokens.put("magic", new Token(user, SecurityTokenType.MAGIC_LINK, Instant.MAX, null));
        assertEquals(Optional.of(EMAIL), links.findOldEmail(undoToken));
        assertTrue(undo());
        assertEquals(new User(ID, EMAIL, "hash of " + PASSWORD, true), user);
        assertTrue(unlinked);
        assertTrue(tokens.isEmpty(), tokens::toString);
        assertEquals(List.of(LINK, UNDO, "undone " + NEW_EMAIL), mails);
        assertFalse(undo());
    }

    @Test
    void undoWhoseUpdateIsRefusedFailsAndStaysUsable() {
        change();
        refusesUpdate = true;
        assertThrows(IllegalStateException.class, this::undo);
        assertEquals(NEW_EMAIL, user.getEmail());
        refusesUpdate = false;
        assertTrue(undo());
        assertEquals(EMAIL, user.getEmail());
    }

    @Test
    void failingNoticeWithUndoLeavesEmailAndLinkUsable() {
        send(NEW_EMAIL);
        onNotice = () -> {
            throw new UnsupportedOperationException();
        };
        assertThrows(UnsupportedOperationException.class, this::use);
        assertEquals(EMAIL, user.getEmail());
        assertEquals(Set.of(SecurityTokenType.EMAIL_CHANGE), types());
        assertTrue(links.allowsChange(user));
        onNotice = () -> {
        };
        assertTrue(use());
        assertTrue(undo());
    }

    @Test
    void oldEmailIsInUseForOthersUntilUndo() {
        change();
        assertTrue(userStores.isEmailInUse(EMAIL.toUpperCase()));
        assertTrue(changes().isInUse(otherUser(), EMAIL));
        assertFalse(changes().isInUse(user, EMAIL));
        undo();
        user = new User(ID, NEW_EMAIL, HASH, true);
        assertFalse(userStores.isEmailInUse(EMAIL));
    }

    @Test
    void expiredReservationOfAnotherUserDoesNotStopChange() {
        var other = otherUser();
        changes().change(new User(other.getCallerUniqueId(), EMAIL, HASH, true), NEW_EMAIL, noticeWithUndo(Duration.ofDays(-1)));
        user = new User(ID, EMAIL, HASH, true);
        change();
        assertEquals(NEW_EMAIL, user.getEmail());
        assertTrue(undo());
    }

    @Test
    void nextChangeHasToWaitButNotBackToOldEmail() {
        change();
        assertFalse(links.allowsChange(user));
        assertFalse(links.allowsChange(REQUEST, user, OTHER_EMAIL));
        assertTrue(links.allowsChange(REQUEST, user, EMAIL));
        assertFalse(changes().change(user, "third@example.com", noticeWithUndo(Duration.ofDays(1))));
        mails.clear();
        send(EMAIL);
        assertTrue(use());
        assertEquals(EMAIL, user.getEmail());
        assertEquals(List.of("link " + EMAIL, "notice " + NEW_EMAIL), mails);
        assertTrue(tokens.isEmpty(), tokens::toString);
        assertFalse(undo());
    }

    @Test
    void failingChangeBackKeepsUndoAndLimit() {
        change();
        send(EMAIL);
        onNotice = () -> {
            throw new IllegalStateException();
        };
        assertThrows(IllegalStateException.class, this::use);
        assertUndoAndLimitAreKept();
        onNotice = () -> {
        };
        refusesUpdate = true;
        assertFalse(use());
        assertUndoAndLimitAreKept();
        refusesUpdate = false;
        assertTrue(undo());
        assertEquals(EMAIL, user.getEmail());
    }

    private void assertUndoAndLimitAreKept() {
        assertEquals(NEW_EMAIL, user.getEmail());
        assertFalse(links.allowsChange(user));
        assertEquals(Optional.of(EMAIL), links.findOldEmail(undoToken));
    }

    @Test
    void invalidUndoFailsBeforeLinkIsSent() {
        Stream.of(InvalidGracePeriod.class, InvalidUndoPage.class, NoUndoPage.class, UndoPageWithoutGracePeriod.class).forEach(config -> {
            settings.unregister();
            inject(config);
            assertThrows(IllegalStateException.class, () -> links.requireSendable(LinkKind.EMAIL_CHANGE), config::getSimpleName);
        });
        Stream.of(Config.class, NoGracePeriod.class).forEach(config -> {
            settings.unregister();
            inject(config);
            links.requireSendable(LinkKind.EMAIL_CHANGE);
        });
    }

    @Test
    void changeDuringAnotherOneLoses() {
        send(NEW_EMAIL);
        onNotice = () -> {
            onNotice = () -> {
            };
            assertFalse(changes().change(user, "third@example.com", noticeWithUndo(Duration.ofDays(1))));
        };
        assertTrue(use());
        assertEquals(1, tokens.values().stream().filter(stored -> stored.type() == SecurityTokenType.EMAIL_CHANGE_UNDO).count());
        assertTrue(undo());
    }

    @Test
    void changeWhichAnotherOneOvertakesLoses() {
        send(NEW_EMAIL);
        onDeleteExpired = () -> {
            onDeleteExpired = () -> {
            };
            assertTrue(changes().change(user, "third@example.com", noticeWithUndo(Duration.ofDays(1))));
        };
        assertFalse(use());
        assertEquals("third@example.com", user.getEmail());
        assertEquals(1, tokens.values().stream().filter(stored -> stored.type() == SecurityTokenType.EMAIL_CHANGE_UNDO).count());
    }

    @Test
    void forgedRememberMeCookieEndsNoLimitAndNoReservation() {
        change();
        var stored = Map.copyOf(tokens);
        Stream.of("email change of user " + ID, "email change from " + EMAIL).forEach(value -> {
            assertTrue(tokens.containsKey(Tokens.marker(value)), value);
            assertFalse(tokenStore.delete(Tokens.hash(value)));
        });
        stored.keySet().stream().filter(hash -> stored.get(hash).type() == SecurityTokenType.EMAIL_CHANGE_LIMIT).forEach(hash -> {
            assertEquals(44, hash.length());
            assertFalse(hash.endsWith("="), hash);
        });
        assertEquals(stored, tokens);
        assertFalse(links.allowsChange(user));
        assertTrue(userStores.isEmailInUse(EMAIL));
    }

    @Test
    void oldEmailWithTagIsInUseForOthersAndNoWayBack() {
        change();
        assertTrue(userStores.isEmailInUse("alice+x@example.com"));
        assertTrue(changes().isInUse(otherUser(), "alice+x@example.com"));
        assertFalse(links.allowsChange(REQUEST, user, "alice+x@example.com"));
    }

    @Test
    void usersOfSameMailboxEachKeepTheirOldEmail() {
        var first = new User("2", "alice+one@example.com", HASH, true);
        var second = new User("3", "alice+two@example.com", HASH, true);
        var notice = noticeWithUndo(Duration.ofDays(1));
        assertTrue(changes().change(first, "first@example.com", notice));
        assertTrue(changes().change(second, "second@example.com", notice));
        assertTrue(changes().isInUse(first, second.getEmail()));
        assertFalse(changes().isInUse(second, second.getEmail()));
        assertTrue(changes().isReservedFor(second, second.getEmail()));
        changes().forgetChangedBack(first);
        assertTrue(userStores.isEmailInUse(second.getEmail()));
        assertTrue(changes().isInUse(first, second.getEmail()));
        assertTrue(changes().change(second, second.getEmail(), notice));
        assertTrue(tokens.isEmpty(), tokens::toString);
    }

    @Test
    void laterChangeOfSameMailboxLeavesReservationOfFirst() {
        var first = new User("2", "alice+one@example.com", HASH, true);
        var second = new User("3", "alice+two@example.com", HASH, true);
        var notice = noticeWithUndo(Duration.ofDays(1));
        assertTrue(changes().change(first, "first@example.com", notice));
        assertTrue(changes().change(second, "second@example.com", notice));
        changes().forgetChangedBack(second);
        assertTrue(userStores.isEmailInUse("alice+three@example.com"));
        assertTrue(changes().isReservedFor(first, first.getEmail()));
    }

    @Test
    void failureToEndLimitDoesNotFailUndoNorChangeBack() {
        onDeleteLimit = () -> {
            throw new IllegalStateException();
        };
        change();
        var warnings = RecordedLog.of(EmailChanges.class, () -> assertTrue(undo()));
        assertEquals(EMAIL, user.getEmail());
        assertEquals("undone " + NEW_EMAIL, mails.get(mails.size() - 1));
        assertEquals(1, warnings.size(), warnings::toString);
        change();
        send(EMAIL);
        assertEquals(1, RecordedLog.of(EmailChanges.class, () -> assertTrue(use())).size());
        assertEquals(EMAIL, user.getEmail());
    }

    @Test
    void failureToForgetLoginsLeavesUndoUsable() {
        change();
        onDeleteMagicLinks = () -> {
            if (user.getPasswordHash().endsWith(PASSWORD)) {
                throw new IllegalStateException();
            }
        };
        assertThrows(IllegalStateException.class, this::undo);
        assertEquals(NEW_EMAIL, user.getEmail());
        onDeleteMagicLinks = () -> {
        };
        assertTrue(undo());
        assertEquals(EMAIL, user.getEmail());
    }

    @Test
    void failureAfterEmailIsStoredKeepsUndo() {
        send(NEW_EMAIL);
        onUpdate = () -> {
            user = new User(ID, NEW_EMAIL, HASH, true);
            throw new IllegalStateException();
        };
        assertThrows(IllegalStateException.class, this::use);
        onUpdate = () -> {
        };
        assertFalse(links.allowsChange(user));
        assertTrue(undo());
        assertEquals(EMAIL, user.getEmail());
    }

    @Test
    void unverifiedEmailGetsNoUndoAndNoLimit() {
        user = new User(ID, EMAIL, HASH, false);
        change();
        assertEquals(List.of(LINK, NOTICE), mails);
        assertTrue(tokens.isEmpty(), tokens::toString);
        assertTrue(links.allowsChange(user));
    }

    @Test
    void noGracePeriodGivesNoUndoAndNoLimit() {
        settings.unregister();
        inject(NoGracePeriod.class);
        change();
        assertEquals(List.of(LINK, NOTICE), mails);
        assertTrue(tokens.isEmpty(), tokens::toString);
        assertTrue(links.allowsChange(user));
    }

    @Test
    void newPasswordAndForgottenLoginsLeaveUndoUsable() {
        change();
        PasswordChanger.forgetLogins(tokenStore, user, true);
        user = new User(ID, NEW_EMAIL, NEW_HASH, true);
        assertTrue(undo());
        assertEquals(EMAIL, user.getEmail());
    }

    @Test
    void failingUndoStaysUsableAlsoWhenPasswordChangesMeanwhile() {
        change();
        Runnable failing = () -> {
            user = new User(ID, user.getEmail(), NEW_HASH, true);
            throw new IllegalStateException();
        };
        onPasswordUpdate = failing;
        assertThrows(IllegalStateException.class, this::undo);
        assertEquals(NEW_EMAIL, user.getEmail());
        onPasswordUpdate = () -> {
        };
        onUpdate = failing;
        assertThrows(IllegalStateException.class, this::undo);
        assertEquals(NEW_EMAIL, user.getEmail());
        onUpdate = () -> {
        };
        assertTrue(undo());
        assertEquals(EMAIL, user.getEmail());
    }

    @Test
    void undoStaysUsableWhileAnotherUserHasOldEmail() {
        change();
        inUse = EMAIL;
        assertFalse(undo());
        inUse = OTHER_EMAIL;
        assertTrue(undo());
    }

    @Test
    void undoEndsWhenUserHasThirdEmail() {
        change();
        user = new User(ID, "third@example.com", HASH, true);
        assertEquals(Optional.empty(), links.findOldEmail(undoToken));
        assertFalse(undo());
    }

    @Test
    void accountDeletionHasToWaitAfterEmailChange() {
        assertTrue(links.allowsDeletion(REQUEST, user));
        change();
        assertFalse(links.allowsDeletion(REQUEST, user));
        assertTrue(undo());
        assertTrue(links.allowsDeletion(REQUEST, user));
    }

    @Test
    void accountDeletionLinkGoesToCurrentEmailUnlessUserChangedMeanwhile() {
        assertTrue(links.sendDeletion(REQUEST, user));
        assertEquals(List.of("deletion " + EMAIL), mails);
        mails.clear();
        queued = this::reset;
        assertTrue(links.sendDeletion(REQUEST, user));
        assertEquals(List.of(), mails);
        assertTrue(tokens.isEmpty());
    }

    @Test
    void emailChangeEndsAccountDeletionLink() {
        links.sendDeletion(REQUEST, user);
        var deletionToken = token;
        assertTrue(links.find(LinkKind.ACCOUNT_DELETION, deletionToken).isPresent());
        change();
        assertTrue(links.find(LinkKind.ACCOUNT_DELETION, deletionToken).isEmpty());
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static String tokenOf(Object link) {
        return ((URI) link).getQuery().substring("token=".length());
    }

    private static EmailChanges.Notice noticeWithUndo(Duration maxAge) {
        return new EmailChanges.Notice(Optional.of(maxAge), (user, oldEmail, undoToken) -> {
        });
    }

    private static User otherUser() {
        return new User("2", OTHER_EMAIL, HASH, true);
    }

    private EmailChanges changes() {
        return new EmailChanges(userStores.get(), tokenStore);
    }

    private Set<SecurityTokenType> types() {
        return tokens.values().stream().map(Token::type).collect(toSet());
    }

    private void change() {
        send(NEW_EMAIL);
        assertTrue(use());
    }

    private boolean undo() {
        return links.undoChange(undoToken, PASSWORD).isPresent();
    }

    /**
     * Changes the password and forgets the links, as a password reset does.
     */
    private void reset() {
        tokens.clear();
        user = new User(ID, user.getEmail(), NEW_HASH, true);
        tokens.clear();
    }

    private boolean send(String newEmail) {
        return links.sendChange(stub(HttpServletRequest.class), user, newEmail);
    }

    private boolean use() {
        return links.verify(LinkKind.EMAIL_CHANGE, token, null).isPresent();
    }

}
