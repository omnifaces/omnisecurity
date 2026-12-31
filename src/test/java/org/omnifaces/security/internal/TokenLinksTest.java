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

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.internal.Stubs.stub;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URLDecoder;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.function.Supplier;

import jakarta.enterprise.context.Dependent;
import jakarta.enterprise.inject.Instance;
import jakarta.enterprise.inject.UnsatisfiedResolutionException;
import jakarta.enterprise.inject.spi.Bean;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityLoginChange;
import org.omnifaces.security.SecurityMailer;
import org.omnifaces.security.SecurityToken;
import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

class TokenLinksTest {

    private static final String EMAIL = "alice@example.com";
    private static final String TOKEN = Tokens.generateFor(EMAIL);
    private static final String HASH = "newhash";
    private static final String NEW_EMAIL = "new@example.com";

    private Instant expires = Instant.now().plus(Duration.ofDays(1));
    private boolean emailVerified;
    private String email = EMAIL;
    private final SecurityUser user = stub(SecurityUser.class, (method, args) -> switch (method) {
        case "isEmailVerified" -> emailVerified;
        case "getEmail" -> email;
        case "getCallerUniqueId" -> "1";
        case "getPasswordHash" -> HASH;
        default -> throw new UnsupportedOperationException(method);
    });
    private final List<String> calls = new ArrayList<>();
    private boolean marksEmailVerified = true;
    private boolean emailInUse;
    private boolean updatesEmail = true;
    private boolean failingDeleteStale;
    private boolean failingPersist;
    private boolean failingUnblock;
    private boolean failingDeleteUser;
    private String storedPasswordHash = HASH;
    private int destroyedMailers;

    @Test
    void validTokenGivesUserAndIsDeleted() {
        assertSame(user, TokenLinks.verify(use(store(true), userStore()), LinkKind.MAGIC_LINK, TOKEN).orElseThrow());
        assertEquals(List.of("find " + Tokens.hash(TOKEN) + " " + SecurityTokenType.MAGIC_LINK, "delete " + Tokens.hash(TOKEN)), calls);
    }

    @Test
    void tokenWhichAnotherCallDeletedGivesNoUser() {
        assertTrue(TokenLinks.verify(use(store(false), userStore()), LinkKind.MAGIC_LINK, TOKEN).isEmpty());
    }

    @Test
    void emptyOrNullTokenGivesNoUserWithoutStore() {
        assertTrue(TokenLinks.verify(use(store(true), userStore()), LinkKind.MAGIC_LINK, "").isEmpty());
        assertTrue(TokenLinks.verify(use(store(true), userStore()), LinkKind.MAGIC_LINK, null).isEmpty());
        assertTrue(calls.isEmpty(), calls::toString);
    }

    @Test
    void tokenForEarlierEmailGivesNoUserAndIsNotUsed() {
        email = "changed@example.com";
        assertTrue(TokenLinks.verify(use(store(true), userStore()), LinkKind.EMAIL_VERIFICATION, TOKEN).isEmpty());
        assertEquals(List.of("find " + Tokens.hash(TOKEN) + " " + SecurityTokenType.EMAIL_VERIFICATION), calls);
    }

    @Test
    void expiredTokenGivesNoUserAndIsNotUsedAlsoWhenStoreReturnsIt() {
        expires = Instant.now().minusSeconds(1);
        assertTrue(TokenLinks.verify(use(store(true), userStore()), LinkKind.MAGIC_LINK, TOKEN).isEmpty());
        assertEquals(List.of("find " + Tokens.hash(TOKEN) + " " + SecurityTokenType.MAGIC_LINK), calls);
    }

    @Test
    void emailVerificationTokenMarksUnverifiedEmailVerifiedAfterDeletingToken() {
        assertSame(user, TokenLinks.verify(use(store(true), userStore()), LinkKind.EMAIL_VERIFICATION, TOKEN).orElseThrow());
        assertEquals(
            List.of("find " + Tokens.hash(TOKEN) + " " + SecurityTokenType.EMAIL_VERIFICATION, "delete " + Tokens.hash(TOKEN), "markEmailVerified"), calls
        );
    }

    @Test
    void tokenWhichAnotherCallDeletedChangesNothing() {
        assertTrue(TokenLinks.verify(use(store(false), userStore()), LinkKind.PASSWORD_RESET, TOKEN).isEmpty());
        assertEquals(List.of("find " + Tokens.hash(TOKEN) + " " + SecurityTokenType.PASSWORD_RESET, "delete " + Tokens.hash(TOKEN)), calls);
    }

    @Test
    void emailVerificationTokenDoesNotMarkVerifiedEmailAgain() {
        TokenLinks.verify(use(store(true), userStore()), LinkKind.EMAIL_VERIFICATION, TOKEN);
        emailVerified = true;
        calls.clear();
        TokenLinks.verify(use(store(true), userStore()), LinkKind.EMAIL_VERIFICATION, TOKEN);
        assertFalse(calls.contains("markEmailVerified"), calls::toString);
    }

    @Test
    @SuppressWarnings("unchecked")
    void failingMarkLeavesEmailVerificationTokenUsable() {
        SecurityUserStore<SecurityUser> failing = stub(SecurityUserStore.class, (method, args) -> {
            throw new IllegalStateException(method);
        });
        assertThrows(IllegalStateException.class, () -> TokenLinks.verify(use(store(true), failing), LinkKind.EMAIL_VERIFICATION, TOKEN));
        assertEquals("persist " + Tokens.hash(TOKEN) + " " + SecurityTokenType.EMAIL_VERIFICATION + " " + expires, calls.get(calls.size() - 1));
    }

    @Test
    void checkedExceptionOfStoreLeavesTokenUsable() {
        for (var kind : List.of(LinkKind.EMAIL_VERIFICATION, LinkKind.PASSWORD_RESET)) {
            assertThrows(TimeoutException.class, () -> TokenLinks.verify(use(store(true), new UncommittableUserStore()), kind, TOKEN));
            assertEquals("persist " + Tokens.hash(TOKEN) + " " + kind.tokenType() + " " + expires, calls.get(calls.size() - 1));
        }
    }

    @Test
    void checkedExceptionOfStoreInBackgroundIsLogged() {
        assertEquals(List.of("Sending a link failed: " + TimeoutException.class.getName()), warningsOfSend(EMAIL, Runnable::run));
        assertEquals(1, destroyedMailers);
    }

    @Test
    void newUserWhoIsNotFoundIsLoggedWithoutEmail() {
        var warnings = warningsOf(this::userStore, Runnable::run, links -> links.sendToNewUser(EMAIL));
        assertEquals(1, warnings.size(), warnings::toString);
        assertTrue(warnings.get(0).contains("SecurityUserCreator") && !warnings.get(0).contains(EMAIL), warnings::toString);
    }

    @Test
    void newUserWhomFindByEmailHidesIsNotLogged() {
        emailInUse = true;
        assertEquals(List.of(), warningsOf(this::userStore, Runnable::run, links -> links.sendToNewUser(EMAIL)));
    }

    @Test
    void linkToUnknownEmailIsNotLogged() {
        assertEquals(List.of(), warningsOf(this::userStore, Runnable::run, links -> links.send(LinkKind.PASSWORD_RESET, EMAIL)));
    }

    @Test
    void linkToNoEmailIsNotSent() {
        assertEquals(List.of(), warningsOfSend(null, Runnable::run));
        assertEquals(List.of(), calls);
    }

    @Test
    void rejectedTaskIsLoggedAndDestroysMailer() {
        assertEquals(List.of("Sending a link failed: " + RejectedExecutionException.class.getName()), warningsOfSend(EMAIL, task -> {
            throw new RejectedExecutionException();
        }));
        assertEquals(1, destroyedMailers);
    }

    @Test
    void noticeOfChangedLoginIsMailedInBackground() {
        var tasks = new ArrayList<Runnable>();
        assertEquals(List.of(), warningsOfNotice(mailers(), tasks::add));
        assertEquals(List.of(), calls);
        tasks.forEach(Runnable::run);
        assertEquals(List.of("sendLoginChangeNotice MFA_ENABLED"), calls);
        assertEquals(1, destroyedMailers);
    }

    @Test
    void noticeOfChangedLoginNeedsNoMailer() {
        assertEquals(List.of(), warningsOfNotice(mailers(true, false), Runnable::run));
        assertEquals(List.of(), calls);
    }

    @Test
    void noticeOfChangedLoginWhichCannotBeMailedIsOnlyLoggedWithCause() {
        var ambiguous = warningsOfNotice(mailers(false, true), Runnable::run);
        assertEquals(1, ambiguous.size(), ambiguous::toString);
        assertTrue(ambiguous.get(0).contains("one CDI bean which implements SecurityMailer"), ambiguous::toString);
        var missing = warningsOfNotice(mailers(), task -> {
            throw new IllegalStateException("no executor");
        });
        assertEquals(List.of("Mailing the notice of a changed login failed: no executor"), missing);
        var rejected = warningsOfNotice(mailers(), task -> {
            throw new RejectedExecutionException();
        });
        assertEquals(List.of("Mailing the notice of a changed login failed: " + RejectedExecutionException.class.getName()), rejected);
        assertEquals(List.of(), calls);
    }

    @Test
    void missingExecutorFailsAndDestroysMailer() {
        assertThrows(IllegalStateException.class, () -> warningsOfSend(EMAIL, task -> {
            throw new IllegalStateException();
        }));
        assertEquals(1, destroyedMailers);
    }

    @Test
    void linksAreSendableWithOneMailerAndExecutor() {
        requireSendable(mailers(), task -> {
        });
        assertEquals(List.of(), calls);
    }

    @Test
    void linksAreNotSendableWithoutOneMailerOrWithoutExecutor() {
        assertThrows(IllegalStateException.class, () -> requireSendable(mailers(true, false), task -> {
        }));
        assertThrows(IllegalStateException.class, () -> requireSendable(mailers(false, true), task -> {
        }));
        assertThrows(IllegalStateException.class, () -> requireSendable(mailers(), null));
    }

    @Test
    void linksAreNotSendableWithoutUserStore() {
        assertThrows(UnsatisfiedResolutionException.class, () -> requireSendable(() -> {
            throw new UnsatisfiedResolutionException();
        }, mailers(), task -> {
        }));
    }

    @Test
    void failingStoreLeavesPasswordResetTokenUsable() {
        failingDeleteStale = true;
        assertThrows(IllegalStateException.class, () -> TokenLinks.verify(use(store(true), userStore()), LinkKind.PASSWORD_RESET, TOKEN));
        assertEquals("persist " + Tokens.hash(TOKEN) + " " + SecurityTokenType.PASSWORD_RESET + " " + expires, calls.get(calls.size() - 1));
    }

    @Test
    void newPasswordIsUnblockedElseLinkStaysUsable() {
        for (var kind : List.of(LinkKind.PASSWORD_RESET, LinkKind.EMAIL_CHANGE_UNDO)) {
            calls.clear();
            failingUnblock = false;
            TokenLinks.verify(use(store(true), userStore()), kind, TOKEN);
            assertEquals(calls.indexOf("onPasswordStored") + 1, calls.indexOf("unblockPassword"), calls::toString);
            failingUnblock = true;
            assertThrows(IllegalStateException.class, () -> TokenLinks.verify(use(store(true), userStore()), kind, TOKEN));
            assertTrue(calls.get(calls.size() - 1).startsWith("persist " + Tokens.hash(TOKEN) + " " + kind.tokenType()), calls::toString);
        }
    }

    @Test
    void failingRestoreIsSuppressedByFailureOfUse() {
        failingDeleteStale = true;
        failingPersist = true;
        var exception = assertThrows(IllegalStateException.class, () -> TokenLinks.verify(use(store(true), userStore()), LinkKind.PASSWORD_RESET, TOKEN));
        assertEquals("deleteStale", exception.getMessage());
        assertEquals("persist", exception.getSuppressed()[0].getMessage());
    }

    @Test
    void magicLinkTokenDoesNotMarkEmailVerified() {
        TokenLinks.verify(use(store(true), userStore()), LinkKind.MAGIC_LINK, TOKEN);
        assertFalse(calls.contains("markEmailVerified"), calls::toString);
    }

    @Test
    void passwordResetTokenVerifiesEmailAndForgetsProvidersRememberMeAndLinksBeforeAndAfterSettingHash() {
        assertSame(user, TokenLinks.verify(use(store(true), userStore()), LinkKind.PASSWORD_RESET, TOKEN).orElseThrow());
        assertEquals(
            List.of(
                "find " + Tokens.hash(TOKEN) + " " + SecurityTokenType.PASSWORD_RESET, "delete " + Tokens.hash(TOKEN), "hash", "unlinkProviders",
                "deleteStale " + SecurityTokenType.REMEMBER_ME, "deleteStale " + SecurityTokenType.REMEMBER_ME_ROTATED,
                "deleteStale " + SecurityTokenType.REMEMBER_ME, "deleteStale " + SecurityTokenType.MAGIC_LINK,
                "deleteStale " + SecurityTokenType.PASSWORD_RESET,
                "deleteStale " + SecurityTokenType.EMAIL_CHANGE,
                "deleteStale " + SecurityTokenType.ACCOUNT_DELETION,
                "deleteStale " + SecurityTokenType.EMAIL_VERIFICATION, "markEmailVerified", "updatePasswordHash " + HASH, "onPasswordStored", "unblockPassword",
                "unlinkProviders",
                "deleteStale " + SecurityTokenType.REMEMBER_ME, "deleteStale " + SecurityTokenType.REMEMBER_ME_ROTATED,
                "deleteStale " + SecurityTokenType.REMEMBER_ME, "deleteStale " + SecurityTokenType.MAGIC_LINK,
                "deleteStale " + SecurityTokenType.PASSWORD_RESET,
                "deleteStale " + SecurityTokenType.EMAIL_CHANGE,
                "deleteStale " + SecurityTokenType.ACCOUNT_DELETION,
                "deleteStale " + SecurityTokenType.EMAIL_VERIFICATION
            ),
            calls
        );
    }

    @Test
    void passwordResetTokenOfVerifiedUserChecksEmailAndUnlinksProviders() {
        emailVerified = true;
        TokenLinks.verify(use(store(true), userStore()), LinkKind.PASSWORD_RESET, TOKEN);
        assertTrue(calls.contains("markEmailVerified"), calls::toString);
        assertTrue(calls.contains("unlinkProviders"), calls::toString);
    }

    @Test
    void linkWhoseEmailChangesDuringItsUseGivesNoUserAndKeepsPassword() {
        marksEmailVerified = false;

        for (var kind : List.of(LinkKind.EMAIL_VERIFICATION, LinkKind.PASSWORD_RESET)) {
            calls.clear();
            assertTrue(TokenLinks.verify(use(store(true), userStore()), kind, TOKEN).isEmpty());
            assertEquals("markEmailVerified", calls.get(calls.size() - 1));
        }
    }

    @Test
    void emailChangeStoresNewEmailUnlessInUseOrChangedMeanwhile() {
        assertSame(user, TokenLinks.verify(use(store(true), userStore()), LinkKind.EMAIL_CHANGE, TOKEN).orElseThrow());
        assertEquals("updateEmail " + NEW_EMAIL, calls.get(calls.size() - 1));
        updatesEmail = false;
        assertTrue(TokenLinks.verify(use(store(true), userStore()), LinkKind.EMAIL_CHANGE, TOKEN).isEmpty());
        calls.clear();
        emailInUse = true;
        assertTrue(TokenLinks.verify(use(store(true), userStore()), LinkKind.EMAIL_CHANGE, TOKEN).isEmpty());
        assertFalse(calls.contains("updateEmail " + NEW_EMAIL), calls::toString);
    }

    @Test
    void nobodyGetsEmailChangeOrAccountDeletionLinkByEmail() {
        assertFalse(LinkKind.EMAIL_CHANGE.isFor(user, false));
        assertFalse(LinkKind.ACCOUNT_DELETION.isFor(user, false));
    }

    @Test
    void accountDeletionForgetsRememberMeAndLinksBeforeItDeletesUser() {
        assertSame(user, TokenLinks.verify(use(store(true), userStore()), LinkKind.ACCOUNT_DELETION, TOKEN).orElseThrow());
        assertEquals(
            List.of(
                "find " + Tokens.hash(TOKEN) + " " + SecurityTokenType.ACCOUNT_DELETION, "delete " + Tokens.hash(TOKEN),
                "deleteStale " + SecurityTokenType.REMEMBER_ME, "deleteStale " + SecurityTokenType.REMEMBER_ME_ROTATED,
                "deleteStale " + SecurityTokenType.REMEMBER_ME, "deleteStale " + SecurityTokenType.MAGIC_LINK,
                "deleteStale " + SecurityTokenType.PASSWORD_RESET, "deleteStale " + SecurityTokenType.EMAIL_CHANGE,
                "deleteStale " + SecurityTokenType.ACCOUNT_DELETION, "deleteStale " + SecurityTokenType.EMAIL_VERIFICATION, "deleteUser"
            ),
            calls
        );
    }

    @Test
    void failingAccountDeletionLeavesLinkUsableUnlessPasswordChangedMeanwhile() {
        failingDeleteUser = true;
        assertThrows(IllegalStateException.class, () -> TokenLinks.verify(use(store(true), userStore()), LinkKind.ACCOUNT_DELETION, TOKEN));
        assertEquals("persist " + Tokens.hash(TOKEN) + " " + SecurityTokenType.ACCOUNT_DELETION + " " + expires, calls.get(calls.size() - 1));
        storedPasswordHash = "changed";
        assertThrows(IllegalStateException.class, () -> TokenLinks.verify(use(store(true), userStore()), LinkKind.ACCOUNT_DELETION, TOKEN));
        assertEquals("delete " + Tokens.hash(TOKEN), calls.get(calls.size() - 1));
    }

    @Test
    void invalidPasswordResetTokenDoesNotHashPassword() {
        email = "changed@example.com";
        assertTrue(TokenLinks.verify(use(store(true), userStore()), LinkKind.PASSWORD_RESET, TOKEN).isEmpty());
        assertEquals(List.of("find " + Tokens.hash(TOKEN) + " " + SecurityTokenType.PASSWORD_RESET), calls);
    }

    @Test
    void passwordResetLinkIsForEveryUser() {
        assertTrue(LinkKind.PASSWORD_RESET.isFor(user, true));
        emailVerified = true;
        assertTrue(LinkKind.PASSWORD_RESET.isFor(user, true));
    }

    @Test
    void magicLinkIsOnlyForVerifiedEmailWhenRequired() {
        assertFalse(LinkKind.MAGIC_LINK.isFor(user, true));
        assertTrue(LinkKind.MAGIC_LINK.isFor(user, false));
        emailVerified = true;
        assertTrue(LinkKind.MAGIC_LINK.isFor(user, true));
    }

    @Test
    void emailVerificationLinkIsOnlyForUnverifiedEmail() {
        assertTrue(LinkKind.EMAIL_VERIFICATION.isFor(user, true));
        emailVerified = true;
        assertFalse(LinkKind.EMAIL_VERIFICATION.isFor(user, true));
        assertFalse(LinkKind.EMAIL_VERIFICATION.isFor(user, false));
    }

    @Test
    void magicLinkIsGetOfPageWithToken() {
        withSettings(context -> {
            assertEquals(Optional.of(LinkKind.MAGIC_LINK), kindOf(request(context, "GET", "/login", "mode=link&token=x", "x")));
            assertFalse(kindOf(request(context, "POST", "/login", "mode=link&token=x", "x")).isPresent());
            assertFalse(kindOf(request(context, "GET", "/other.xhtml", "token=x", "x")).isPresent());
            assertFalse(kindOf(request(context, "GET", "/login", "mode=link", null)).isPresent());
            assertFalse(kindOf(request(context, "GET", "/login", null, null)).isPresent());
        });
    }

    @Test
    void encodedParameterNameIsMagicLink() {
        withSettings(
            context -> assertEquals(Optional.of(LinkKind.MAGIC_LINK), kindOf(request(context, "GET", "/login", "mode=link&%74oken=x", "x")))
        );
    }

    @Test
    void ownParameterNameOpensLink() {
        withSettings(OwnTokenParameter.class, context -> {
            assertEquals(Optional.of(LinkKind.MAGIC_LINK), kindOf(request(context, "GET", "/login", "code=x", "x")));
            assertFalse(kindOf(request(context, "GET", "/login", "token=x", "x")).isPresent());
        });
    }

    @Test
    void noMagicLinkWithoutBaseURL() {
        withSettings(NoBaseURL.class, context -> assertFalse(kindOf(request(context, "GET", "/login", "mode=link&token=x", "x")).isPresent()));
    }

    @Test
    void folderWhoseWelcomeFileIsServedIsLinkPage() {
        withSettings(FolderPages.class, context -> {
            assertEquals(Optional.of(LinkKind.MAGIC_LINK), kindOf(request(context, "GET", "/", "/index.xhtml", "token=x", "x")));
            assertEquals(Optional.of(LinkKind.PASSWORD_RESET), kindOf(request(context, "GET", "/reset/", "/reset/index.xhtml", "token=x", "x")));
            assertEquals(Optional.of(LinkKind.EMAIL_VERIFICATION), kindOf(request(context, "GET", "/verify/", "/verify/index.xhtml", "token=x", "x")));
            assertFalse(kindOf(request(context, "GET", "/other/", "/other/index.xhtml", "token=x", "x")).isPresent());
        });
    }

    @Test
    void encodedPageIsComparedDecoded() {
        withSettings(
            EncodedPage.class,
            context -> assertEquals(Optional.of(LinkKind.MAGIC_LINK), kindOf(request(context, "GET", "/log in.xhtml", "token=x", "x")))
        );
    }

    @Test
    void invalidPageFailsWithConfigurationMessage() {
        withSettings(UnencodedPage.class, context -> {
            var request = request(context, "GET", "/search", "q=50%25", null);
            var exception = assertThrows(IllegalStateException.class, () -> kindOf(request));
            assertTrue(exception.getMessage().startsWith("@SecurityConfig(magicLinkPage)"), exception::getMessage);
        });
    }

    @Test
    void linkOfPageOfAllKindsIsMagicLink() {
        withSettings(
            context -> assertEquals(
                Optional.of(LinkKind.MAGIC_LINK), kindOf(request(context, "GET", "/login", "token=x", "x"))
            )
        );
    }

    @Test
    void emailVerificationLinkIsGetOfItsPageWithToken() {
        withSettings(OwnEmailVerificationPage.class, context -> {
            assertEquals(Optional.of(LinkKind.EMAIL_VERIFICATION), kindOf(request(context, "GET", "/verify.xhtml", "token=x", "x")));
            assertEquals(Optional.of(LinkKind.MAGIC_LINK), kindOf(request(context, "GET", "/login", "token=x", "x")));
            assertFalse(kindOf(request(context, "POST", "/verify.xhtml", "token=x", "x")).isPresent());
        });
    }

    @Test
    void openedEmailVerificationPageIsNotStoredAndDoesNotLogInDirectly() {
        var headers = new HashMap<String, List<String>>();
        var response = stub(HttpServletResponse.class, (method, args) -> switch (method) {
            case "getHeaders" -> headers.getOrDefault((String) args[0], List.of());
            case "isCommitted" -> false;
            case "setHeader", "addHeader" -> headers.put((String) args[0], List.of((String) args[1]));
            default -> throw new UnsupportedOperationException(method);
        });

        withSettings(OwnEmailVerificationPage.class, context -> {
            try {
                assertFalse(LinkOpener.open(request(context, "GET", "/verify.xhtml", "token=x", "x"), response));
            }
            catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });

        assertEquals(List.of("no-store"), headers.get("Cache-Control"));
        assertEquals(List.of("strict-origin"), headers.get("Referrer-Policy"));
    }

    @Test
    void openedPageKeepsEarlierContentSecurityPolicyAndIsNotStored() {
        var headers = new HashMap<String, List<String>>();
        headers.put("Content-Security-Policy", new ArrayList<>(List.of("script-src 'self'")));
        var response = stub(HttpServletResponse.class, (method, args) -> switch (method) {
            case "getHeaders" -> headers.getOrDefault((String) args[0], List.of());
            case "isCommitted" -> false;
            case "setHeader" -> headers.put((String) args[0], new ArrayList<>(List.of((String) args[1])));
            case "addHeader" -> headers.computeIfAbsent((String) args[0], name -> new ArrayList<>()).add((String) args[1]);
            default -> throw new UnsupportedOperationException(method);
        });

        withSettings(context -> {
            try {
                assertFalse(LinkOpener.open(request(context, "GET", "/login", "mode=link&token=x", "x"), response));
            }
            catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });

        assertEquals(List.of("script-src 'self'", "frame-ancestors 'none'"), headers.get("Content-Security-Policy"));
        assertEquals(List.of("no-store"), headers.get("Cache-Control"));
    }

    private void requireSendable(Instance<SecurityMailer<?>> mailers, Executor executor) {
        requireSendable(this::userStore, mailers, executor);
    }

    private void requireSendable(Supplier<SecurityUserStore<SecurityUser>> userStore, Instance<SecurityMailer<?>> mailers, Executor executor) {
        var links = new TokenLinks();
        var userStores = new UserStores();
        Stubs.inject(userStores, "userStore", new FirstUse<>(userStore));
        Stubs.inject(links, "userStores", userStores);
        var tokenStores = new TokenStores();
        var backgroundExecutor = new BackgroundExecutor();
        Stubs.inject(tokenStores, "tokenStore", new FirstUse<>(() -> Optional.of(store(true))));
        Stubs.inject(backgroundExecutor, "executor", executor);
        Stubs.inject(links, "tokenStores", tokenStores);
        Stubs.inject(links, "mailers", mailers);
        Stubs.inject(links, "executor", backgroundExecutor);
        Stubs.inject(links, "rateLimits", new RateLimits() {

            @Override
            Predicate<String> linkSendOfUser(LinkKind kind, Optional<SecuritySettings.RateLimit> limit) {
                return email -> true;
            }

        });
        withSettings(context -> links.requireSendable(LinkKind.EMAIL_VERIFICATION));
    }

    private List<String> warningsOfSend(String email, Executor executor) {
        return warningsOf(UncommittableUserStore::new, executor, links -> assertTrue(links.send(LinkKind.PASSWORD_RESET, email)));
    }

    private List<String> warningsOfNotice(Instance<SecurityMailer<?>> mailers, Executor executor) {
        return warningsOf(this::userStore, executor, links -> {
            Stubs.inject(links, "mailers", mailers);
            links.sendChangeNotice(user, SecurityLoginChange.MFA_ENABLED);
        });
    }

    private List<String> warningsOf(Supplier<SecurityUserStore<SecurityUser>> userStore, Executor executor, Consumer<TokenLinks> action) {
        var links = new TokenLinks();
        var tokenStores = new TokenStores();
        var userStores = new UserStores();
        Stubs.inject(tokenStores, "tokenStore", new FirstUse<>(() -> Optional.of(store(true))));
        Stubs.inject(userStores, "userStore", new FirstUse<>(userStore));
        Stubs.inject(userStores, "tokenStores", tokenStores);
        Stubs.inject(links, "tokenStores", tokenStores);
        Stubs.inject(links, "userStores", userStores);
        Stubs.inject(links, "mailers", mailers());
        Stubs.inject(links, "rateLimits", new RateLimits() {

            @Override
            boolean allowsLinkSend(LinkKind kind, Optional<SecuritySettings.RateLimit> limit, String email) {
                return true;
            }

            @Override
            Predicate<String> linkSendOfUser(LinkKind kind, Optional<SecuritySettings.RateLimit> limit) {
                return email -> true;
            }

        });
        Stubs.inject(links, "executor", new BackgroundExecutor() {

            @Override
            public void execute(Runnable task) {
                executor.execute(task);
            }

        });
        return RecordedLog.of(TokenLinks.class, () -> withSettings(context -> action.accept(links)));
    }

    private Instance<SecurityMailer<?>> mailers() {
        return mailers(false, false);
    }

    @SuppressWarnings("unchecked")
    private Instance<SecurityMailer<?>> mailers(boolean unsatisfied, boolean ambiguous) {
        Bean<SecurityMailer<?>> bean = stub(Bean.class, (method, args) -> switch (method) {
            case "getScope" -> Dependent.class;
            default -> throw new UnsupportedOperationException(method);
        });
        SecurityMailer<SecurityUser> mailer = stub(SecurityMailer.class, (method, args) -> calls.add(method + " " + args[1]));
        Instance.Handle<SecurityMailer<?>> handle = stub(Instance.Handle.class, (method, args) -> switch (method) {
            case "getBean" -> bean;
            case "get" -> mailer;
            case "destroy" -> destroyedMailers++;
            default -> throw new UnsupportedOperationException(method);
        });
        return stub(Instance.class, (method, args) -> switch (method) {
            case "isUnsatisfied" -> unsatisfied;
            case "isAmbiguous" -> ambiguous;
            case "getHandle" -> handle;
            default -> throw new UnsupportedOperationException(method);
        });
    }

    @SuppressWarnings("unchecked")
    private SecurityUserStore<SecurityUser> userStore() {
        return stub(SecurityUserStore.class, (method, args) -> switch (method) {
            case "markEmailVerified" -> {
                calls.add(method);
                yield marksEmailVerified;
            }
            case "findByEmail" -> Optional.empty();
            case "findByCallerUniqueId" -> Optional.of(
                stub(SecurityUser.class, (getter, noArgs) -> getter.equals("getEmail") ? EMAIL : storedPasswordHash)
            );
            case "deleteUser" -> {
                calls.add(method);

                if (failingDeleteUser) {
                    throw new IllegalStateException(method);
                }

                yield null;
            }
            case "isEmailInUse" -> emailInUse;
            case "updateEmail" -> {
                calls.add(method + " " + args[1]);
                yield updatesEmail;
            }
            case "updatePasswordHash" -> {
                calls.add(method + " " + args[1]);
                yield null;
            }
            default -> throw new UnsupportedOperationException(method);
        });
    }

    private LinkKind.Use use(SecurityTokenStore<SecurityUser> tokenStore, SecurityUserStore<SecurityUser> userStore) {
        return new LinkKind.Use(userStore, tokenStore, () -> {
            calls.add("hash");
            return HASH;
        }, changed -> calls.add("onPasswordStored"), unblocked -> {
            calls.add("unblockPassword");

            if (failingUnblock) {
                throw new IllegalStateException("unblockPassword");
            }
        }, unlinked -> calls.add("unlinkProviders"), () -> new EmailChanges.Notice(Optional.empty(), (user, oldEmail, undoToken) -> {
        }));
    }

    @SuppressWarnings("unchecked")
    private SecurityTokenStore<SecurityUser> store(boolean deletes) {
        SecurityToken<SecurityUser> token = stub(SecurityToken.class, (method, args) -> switch (method) {
            case "getUser" -> user;
            case "getExpires" -> expires;
            case "getEmail" -> NEW_EMAIL;
            default -> throw new UnsupportedOperationException(method);
        });
        return stub(SecurityTokenStore.class, (method, args) -> switch (method) {
            case "find" -> {
                calls.add("find " + args[0] + " " + args[1]);
                yield args[1] == SecurityTokenType.EMAIL_CHANGE_LIMIT ? Optional.empty() : Optional.of(token);
            }
            case "delete" -> {
                calls.add("delete " + args[0]);
                yield deletes;
            }
            case "deleteStale" -> {
                calls.add("deleteStale " + args[1]);

                if (failingDeleteStale) {
                    throw new IllegalStateException(method);
                }

                yield null;
            }
            case "persist" -> {
                calls.add("persist " + args[1] + " " + args[2] + " " + args[3]);

                if (failingPersist) {
                    throw new IllegalStateException(method);
                }

                yield null;
            }
            default -> throw new UnsupportedOperationException(method);
        });
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static Optional<LinkKind> kindOf(HttpServletRequest request) {
        return TokenLinks.findOpened(request).map(TokenLinks.Opened::kind);
    }

    @SecurityConfig(baseURL = "https://example.com/app", tokenParameter = "code")
    private static final class OwnTokenParameter {
    }

    @SecurityConfig(baseURL = "https://example.com/app", magicLinkPage = "/login?mode=link")
    private static final class PageWithQuery {
    }

    @SecurityConfig(baseURL = "https://example.com/app", magicLinkAutoLogin = "true", emailVerificationPage = "/verify.xhtml")
    private static final class OwnEmailVerificationPage {
    }

    @SecurityConfig(magicLinkPage = "/login?mode=link")
    private static final class NoBaseURL {
    }

    @SecurityConfig(baseURL = "https://example.com", loginPage = "/", passwordResetPage = "/reset/", emailVerificationPage = "/verify")
    private static final class FolderPages {
    }

    @SecurityConfig(baseURL = "https://example.com/app", magicLinkPage = "/log%20in.xhtml")
    private static final class EncodedPage {
    }

    @SecurityConfig(baseURL = "https://example.com/app", magicLinkPage = "/log in.xhtml")
    private static final class UnencodedPage {
    }

    private static void withSettings(Consumer<ServletContext> test) {
        withSettings(PageWithQuery.class, test);
    }

    private static void withSettings(Class<?> type, Consumer<ServletContext> test) {
        var context = Stubs.servletContext();
        var settings = SecuritySettings.register(context, type.getAnnotation(SecurityConfig.class));

        try {
            test.accept(context);
        }
        finally {
            settings.unregister();
        }
    }

    private static HttpServletRequest request(ServletContext context, String method, String servletPath, String query, String token) {
        return request(context, method, servletPath.replace(" ", "%20"), servletPath, query, token);
    }

    private static HttpServletRequest request(
        ServletContext context, String method, String requestURI, String servletPath, String query, String token
    )
    {
        return stub(HttpServletRequest.class, (name, args) -> switch (name) {
            case "getMethod" -> method;
            case "getQueryString" -> query;
            case "getServletContext" -> context;
            case "getContextPath" -> "";
            case "getRequestURI" -> requestURI;
            case "getServletPath" -> servletPath;
            case "getPathInfo" -> null;
            case "getParameter" -> URLDecoder.decode(query, UTF_8).contains(args[0] + "=") ? token : null;
            default -> throw new UnsupportedOperationException(name);
        });
    }

}
