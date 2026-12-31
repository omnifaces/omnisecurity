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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.internal.Stubs.stub;

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;
import java.util.function.Supplier;

import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.security.enterprise.CallerPrincipal;
import jakarta.security.enterprise.authentication.mechanism.http.AuthenticationParameters;
import jakarta.security.enterprise.authentication.mechanism.http.HttpMessageContext;
import jakarta.security.enterprise.credential.Credential;
import jakarta.security.enterprise.credential.RememberMeCredential;
import jakarta.security.enterprise.identitystore.CredentialValidationResult;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityExternalLoginStore;
import org.omnifaces.security.SecurityLoginChange;
import org.omnifaces.security.SecurityOAuthUser;
import org.omnifaces.security.SecurityPasswordHasher;
import org.omnifaces.security.SecurityProviderStatus;
import org.omnifaces.security.SecurityToken;
import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

/**
 * A password which changes while another request logs in or changes it as well: no login by the old password or by an old remember me cookie outlives the
 * change, the change is never undone, and the session which makes the change stays logged in. Turning MFA on or off keeps that session logged in as well. A
 * login by remember me cookie keeps the expiry of its token unless it slides; a login by other means starts the max age again.
 */
class CredentialChangeTest {

    private static final String PAGE = "/page.xhtml";
    private static final String RESOURCE = "/jakarta.faces.resource/style.css.xhtml";
    private static final String CHECK = SessionLoginInterceptor.class.getName() + ".CHECK";
    private static final String EMAIL = "Alice@example.com";
    private static final String CALLER_UNIQUE_ID = "1";
    private static final String OLD = "old";
    private static final int MAX_LOGIN_FAILURES = 3;
    private static final String WRONG_CODE = "wrong";
    private static final String NEW = "new";
    private static final String TOKEN = "token";
    private static final String OWN_TOKEN = "own";
    private static final String PROVIDER = "acme";
    private static final String SUBJECT = "1";
    private static final String OUTDATED = "outdated:";
    private static final String CURRENT = "current:";
    private static final Duration MAX_AGE = Duration.ofDays(30);
    private static final Duration SESSION_MAX_AGE = Duration.ofDays(30);
    private static final Duration REMAINING = Duration.ofDays(1);
    private static final Duration TOLERANCE = Duration.ofMinutes(1);

    private final Map<String, Object> application = new HashMap<>();
    private final Map<String, Object> attributes = new HashMap<>();
    private final Map<String, Object> sessionAttributes = new HashMap<>();
    private final Users users = new Users();
    private final StoredTokens tokens = new StoredTokens();
    private final UserStores userStores = new UserStores();
    private final TokenStores tokenStores = new TokenStores();
    private final RememberMeStore rememberMeStore = new RememberMeStore();
    private final PasswordHashing passwordHashing = new PasswordHashing();
    private final RateLimits rateLimits = new RateLimits();
    private SecuritySettings settings;
    private Cookie rememberMeCookie;
    private Instant loggedInSince = Instant.now();
    private Instant loginEnd;
    private String servletPath = PAGE;
    private List<String> linkedProviders = List.of(PROVIDER);
    private final List<SecurityLoginChange> notices = new ArrayList<>();
    private boolean linked;
    private boolean loggedOut;
    private boolean linkLimited;
    private AuthenticationStatus loginStatus = AuthenticationStatus.SUCCESS;
    private Runnable duringLink = () -> {
    };
    private Runnable duringFind = () -> {
    };
    private Runnable duringSessionIdChange = () -> {
    };
    private Runnable duringVerification = () -> {
    };

    private final HttpSession session = stub(HttpSession.class, (method, args) -> switch (method) {
        case "getAttribute" -> sessionAttributes.get(args[0]);
        case "setAttribute" -> sessionAttributes.put((String) args[0], args[1]);
        case "removeAttribute" -> sessionAttributes.remove(args[0]);
        case "invalidate" -> {
            sessionAttributes.clear();
            yield null;
        }
        default -> throw new UnsupportedOperationException(method);
    });

    private final ServletContext context = stub(ServletContext.class, (method, args) -> switch (method) {
        case "getAttribute" -> application.get(args[0]);
        case "setAttribute" -> application.put((String) args[0], args[1]);
        default -> throw new UnsupportedOperationException(method);
    });

    private final HttpServletRequest request = request(attributes);

    private HttpServletRequest request(Map<String, Object> attributes) {
        return stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "getServletContext" -> context;
            case "getRemoteAddr" -> "203.0.113.7";
            case "getSession" -> session;
            case "getRequestedSessionId", "getPathInfo" -> null;
            case "getServletPath" -> servletPath;
            case "getCookies" -> rememberMeCookie == null ? null : new Cookie[] { rememberMeCookie };
            case "getRemoteUser", "logout" -> null;
            case "changeSessionId" -> {
                duringSessionIdChange.run();
                yield null;
            }
            case "getContextPath" -> "/app";
            case "isSecure" -> true;
            case "getAttribute" -> attributes.get(args[0]);
            case "setAttribute" -> attributes.put((String) args[0], args[1]);
            case "removeAttribute" -> attributes.remove(args[0]);
            default -> throw new UnsupportedOperationException(method);
        });
    }

    @SecurityConfig(totpSecretKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", totpIssuer = "test")
    private static class Config {
    }

    @SecurityConfig(refreshLoginOnUserChange = "false")
    private static class ConfigWithoutRefresh {
    }

    @SecurityConfig(staticResourcePaths = {})
    private static class ConfigWithoutStaticResourcePaths {
    }

    @SecurityConfig(refreshLoginOnUserChange = "false", sessionMaxAge = "0")
    private static class ConfigWithoutRefreshAndSessionMaxAge {
    }

    @SecurityConfig(rememberMeSliding = "true")
    private static class ConfigWithSlidingRememberMe {
    }

    @SecurityConfig(
        maxLoginFailures = MAX_LOGIN_FAILURES, mfaRateLimit = "0", totpSecretKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", totpIssuer = "test"
    )
    private static class ConfigWithMaxLoginFailures {
    }

    private record User(String email, String passwordHash, boolean emailVerified, String totpSecret, int loginFailures) implements SecurityUser {

        User(String email, String passwordHash, boolean emailVerified, String totpSecret) {
            this(email, passwordHash, emailVerified, totpSecret, 0);
        }

        @Override
        public int getLoginFailures() {
            return loginFailures;
        }

        @Override
        public String getCallerUniqueId() {
            return CALLER_UNIQUE_ID;
        }

        @Override
        public Set<String> getCallerGroups() {
            return Set.of();
        }

        @Override
        public String getEmail() {
            return email;
        }

        @Override
        public boolean isEmailVerified() {
            return emailVerified;
        }

        @Override
        public String getPasswordHash() {
            return passwordHash;
        }

        @Override
        public String getTotpSecret() {
            return totpSecret;
        }

    }

    /**
     * Keeps one user, whose email is stored in mixed case and found by its lower case.
     */
    private static class Users implements SecurityUserStore<SecurityUser> {

        private User user;
        private boolean hidden;
        private boolean failing;
        private Runnable afterChange = () -> {
        };
        private Runnable duringCode = () -> {
        };

        void reset(String passwordHash) {
            user = new User(user.email(), passwordHash, user.emailVerified(), user.totpSecret(), user.loginFailures());
        }

        @Override
        public Optional<SecurityUser> findByCallerUniqueId(String callerUniqueId) {
            if (failing) {
                throw new IllegalStateException("findByCallerUniqueId");
            }

            return CALLER_UNIQUE_ID.equals(callerUniqueId) && !hidden ? Optional.of(user) : Optional.empty();
        }

        @Override
        public Optional<SecurityUser> findByEmail(String email) {
            return "alice@example.com".equals(email) && !hidden ? Optional.of(user) : Optional.empty();
        }

        @Override
        public void updatePasswordHash(SecurityUser changed, String passwordHash) {
            reset(passwordHash);
            afterChange.run();
        }

        @Override
        public boolean replacePasswordHash(SecurityUser changed, String currentHash, String newHash) {
            if (!user.passwordHash().equals(currentHash)) {
                return false;
            }

            reset(newHash);
            afterChange.run();
            return true;
        }

        @Override
        public boolean markEmailVerified(SecurityUser changed) {
            if (!changed.getEmail().equals(user.email())) {
                return false;
            }

            user = new User(user.email(), user.passwordHash(), true, user.totpSecret(), user.loginFailures());
            return true;
        }

        @Override
        public boolean createTotpSecret(SecurityUser changed, String totpSecret, long timeStep) {
            setTotpSecret(totpSecret);
            return true;
        }

        @Override
        public boolean updateTotpTimeStep(SecurityUser changed, long timeStep) {
            duringCode.run();
            return true;
        }

        @Override
        public void deleteTotpSecret(SecurityUser changed) {
            setTotpSecret(null);
        }

        @Override
        public void addLoginFailure(SecurityUser changed) {
            setLoginFailures(user.loginFailures() + 1);
        }

        @Override
        public void resetLoginFailures(SecurityUser changed) {
            setLoginFailures(0);
        }

        private void setLoginFailures(int loginFailures) {
            user = new User(user.email(), user.passwordHash(), user.emailVerified(), user.totpSecret(), loginFailures);
        }

        private void setTotpSecret(String totpSecret) {
            user = new User(user.email(), user.passwordHash(), user.emailVerified(), totpSecret, user.loginFailures());
            afterChange.run();
        }

    }

    private record StoredToken(SecurityUser getUser, SecurityTokenType type, Instant getExpires) implements SecurityToken<SecurityUser> {
    }

    private static class StoredTokens implements SecurityTokenStore<SecurityUser> {

        private final Map<String, StoredToken> byHash = new HashMap<>();
        private Supplier<SecurityUser> currentUser;
        private boolean roundsUp;
        private boolean failing;
        private Runnable afterDeleteOthers = () -> {
        };
        private Runnable afterDeleteRotated = () -> {
        };
        private Runnable beforeDelete = () -> {
        };

        @Override
        public void persist(SecurityUser user, String hash, SecurityTokenType type, Instant expires) {
            byHash.put(hash, new StoredToken(user, type, expires));
        }

        @Override
        public Optional<StoredToken> find(String hash, SecurityTokenType type) {
            return Optional.ofNullable(byHash.get(hash)).filter(token -> token.type() == type)
                .filter(token -> token.getExpires().isAfter(Instant.now()))
                .map(token -> new StoredToken(currentUser.get(), type, token.getExpires()));
        }

        @Override
        public boolean update(String hash, SecurityTokenType type, Instant expires) {
            var token = byHash.get(hash);

            if (token == null || token.type() == type) {
                return false;
            }

            var stored = roundsUp ? expires.truncatedTo(ChronoUnit.SECONDS).plusSeconds(1) : expires;
            byHash.put(hash, new StoredToken(token.getUser(), type, stored));
            return true;
        }

        @Override
        public boolean delete(String hash) {
            beforeDelete.run();
            return byHash.remove(hash) != null;
        }

        @Override
        public void deleteStale(SecurityUser user, SecurityTokenType type) {
            failWhenFailing();
            byHash.values().removeIf(token -> token.type() == type);

            if (type == SecurityTokenType.REMEMBER_ME_ROTATED) {
                afterDeleteRotated.run();
            }
        }

        @Override
        public void deleteOthers(SecurityUser user, SecurityTokenType type, String hash) {
            failWhenFailing();
            byHash.entrySet().removeIf(entry -> entry.getValue().type() == type && !entry.getKey().equals(hash));
            var action = afterDeleteOthers;
            afterDeleteOthers = () -> {
            };
            action.run();
        }

        private void failWhenFailing() {
            if (failing) {
                throw new IllegalStateException("token store");
            }
        }

        Set<SecurityTokenType> types() {
            return Set.copyOf(byHash.values().stream().map(StoredToken::type).toList());
        }

    }

    /**
     * Hashes by a prefix, and runs {@link #duringVerification} once during a verification.
     */
    private class Hasher implements SecurityPasswordHasher {

        @Override
        public String hash(String password) {
            return CURRENT + password;
        }

        @Override
        public boolean verify(String password, String hash) {
            var action = duringVerification;
            duringVerification = () -> {
            };
            action.run();
            return hash.equals(CURRENT + password) || hash.equals(OUTDATED + password);
        }

        @Override
        public boolean needsRehash(String hash) {
            return hash.startsWith(OUTDATED);
        }

    }

    @BeforeEach
    void setUp() {
        configure(Config.class);
        tokens.currentUser = () -> users.user;
        passwordHashing.init(new Hasher(), List.of());
        users.user = new User(EMAIL, CURRENT + OLD, true, null);
        Stubs.inject(userStores, "tokenStores", tokenStores);
        Stubs.inject(userStores, "userStore", new FirstUse<>(() -> users));
        Stubs.inject(tokenStores, "tokenStore", new FirstUse<>(() -> Optional.of(tokens)));
        Stubs.inject(rateLimits, "rateLimiter", new FirstUse<>(() -> new MemoryRateLimiter(10)));
        Stubs.inject(rememberMeStore, "tokenStores", tokenStores);
        Stubs.inject(rememberMeStore, "userStores", userStores);
        Stubs.inject(rememberMeStore, "request", request);
    }

    @AfterEach
    void tearDown() {
        settings.unregister();
    }

    @Test
    void loginByOldPasswordIsRefusedWhenResetCommitsDuringVerification() {
        duringVerification = () -> users.reset(CURRENT + NEW);
        assertTrue(login(OLD).isEmpty());
    }

    @Test
    void loginSucceedsWhenPasswordIsOnlyHashedAgainDuringVerification() {
        users.reset(OUTDATED + OLD);
        duringVerification = () -> users.reset(CURRENT + OLD);
        assertEquals(CURRENT + OLD, login(OLD).orElseThrow().getPasswordHash());
    }

    @Test
    void outdatedHashIsReplacedOnLogin() {
        users.reset(OUTDATED + OLD);
        assertEquals(CURRENT + OLD, login(OLD).orElseThrow().getPasswordHash());
    }

    @Test
    void replacingOutdatedHashDoesNotUndoReset() {
        users.reset(OUTDATED + OLD);
        duringVerification = () -> users.reset(CURRENT + NEW);
        assertTrue(login(OLD).isEmpty());
        assertEquals(CURRENT + NEW, users.user.passwordHash());
    }

    @Test
    void passwordChangeDoesNotUndoReset() {
        duringVerification = () -> users.reset(CURRENT + NEW);
        assertFalse(changer().change(request, users.user, OLD, "thief", () -> notices.add(SecurityLoginChange.PASSWORD_CHANGED)));
        assertEquals(CURRENT + NEW, users.user.passwordHash());
        assertEquals(List.of(), notices);
    }

    @Test
    void rotatedRememberMeTokenIsReplacedByUsableToken() {
        rotate();
        assertEquals(Optional.of(users.user), validate(generate()));
    }

    @Test
    void rememberMeTokenStoredAfterResetIsDeleted() {
        rotate();
        users.reset(CURRENT + NEW);
        rememberMeStore.forget(users.user);
        assertTrue(validate(generate()).isEmpty());
        assertTrue(tokens.byHash.isEmpty(), tokens.byHash::toString);
    }

    @Test
    void rememberMeCookieUsedRightAfterResetStoredHashIsUnknown() {
        tokens.persist(users.user, Tokens.hash(TOKEN), SecurityTokenType.REMEMBER_ME, Instant.now().plus(MAX_AGE));
        users.afterChange = () -> assertTrue(validate(TOKEN).isEmpty());
        assertTrue(resetByLink(() -> CURRENT + NEW));
        assertEquals(CURRENT + NEW, users.user.passwordHash());
    }

    @Test
    void rememberMeCookieUsedRightAfterPasswordChangeOrMfaSetupIsUnknown() {
        tokens.persist(users.user, Tokens.hash(TOKEN), SecurityTokenType.REMEMBER_ME, Instant.now().plus(MAX_AGE));
        users.afterChange = () -> assertTrue(validate(TOKEN).isEmpty());
        assertTrue(changer().change(request, users.user, OLD, NEW, () -> notices.add(SecurityLoginChange.PASSWORD_CHANGED)));
        tokens.persist(users.user, Tokens.hash(TOKEN), SecurityTokenType.REMEMBER_ME, Instant.now().plus(MAX_AGE));
        enableMfa(NEW);
    }

    @Test
    void rememberMeTokenStoredAfterForgettingAllDevicesIsDeleted() {
        rotate();
        rememberMeStore.forget(users.user);
        assertTrue(validate(generate()).isEmpty());
    }

    @Test
    void newLoginAfterLogoutInRequestWhichRotatedKeepsItsRememberMeToken() {
        rotate();
        generate();
        rememberMeStore.removeLoginToken(TOKEN);
        assertTrue(validate(generate()).isPresent());
    }

    @Test
    void loginIsRefusedWhenResetCommitsBetweenVerificationAndLogin() {
        var verified = login(OLD);
        users.reset(CURRENT + NEW);
        assertTrue(verified.isPresent());
        assertTrue(mfa().holdBack(request, verified, true, false).isEmpty());
        assertTrue(mfa().holdBack(request, login(NEW), true, false).isPresent());
    }

    @Test
    void resetLinkOfEarlierEmailIsRefusedWhenEmailChangesWhileHashing() {
        assertFalse(resetByLink(() -> {
            users.user = new User("other@example.com", CURRENT + OLD, true, null);
            return CURRENT + NEW;
        }));
        assertEquals(CURRENT + OLD, users.user.passwordHash());
    }

    @Test
    void mfaSetupIsUndoneWhenResetCommitsDuringIt() {
        var user = Optional.<SecurityUser>of(users.user);
        var secret = mfa().getSetup(request, user).orElseThrow().getSecret();
        users.afterChange = () -> {
            users.afterChange = () -> {
            };
            users.reset(CURRENT + NEW);
        };
        assertTrue(mfa().enable(request, user, OLD, codeOf(secret)).isEmpty());
        assertNull(users.user.totpSecret());
        assertTrue(tokens.byHash.isEmpty(), tokens.byHash::toString);
    }

    @Test
    void failureOfUndoingMfaSetupIsSuppressedByItsCause() {
        var user = Optional.<SecurityUser>of(users.user);
        var secret = mfa().getSetup(request, user).orElseThrow().getSecret();
        users.afterChange = () -> {
            users.hidden = true;
            users.afterChange = () -> {
                throw new IllegalStateException("The database is down.");
            };
        };
        var exception = assertThrows(IllegalStateException.class, () -> mfa().enable(request, user, OLD, codeOf(secret)));
        assertEquals(List.of("The database is down."), Arrays.stream(exception.getSuppressed()).map(Throwable::getMessage).toList());
    }

    @Test
    void textOfOfferedMfaSecretHidesIt() {
        var secret = mfa().getSetup(request, Optional.of(users.user)).orElseThrow().getSecret();
        assertFalse(sessionAttributes.toString().contains(secret));
    }

    @Test
    void mfaNeedsVerifiedEmail() {
        users.user = new User(EMAIL, CURRENT + OLD, false, null);
        assertTrue(mfa().getSetup(request, Optional.of(users.user)).isEmpty());
    }

    @Test
    void linkMadeDuringResetIsUndone() {
        logInSession();
        assertTrue(providerLogins().linkWhileLoggedIn(request, users.user, PROVIDER, SUBJECT));
        assertTrue(linked);
        linked = false;
        duringLink = () -> users.reset(CURRENT + NEW);
        assertFalse(providerLogins().linkWhileLoggedIn(request, users.user, PROVIDER, SUBJECT));
        assertFalse(linked);
        assertFalse(providerLogins().linkWhileLoggedIn(request, users.user, PROVIDER, SUBJECT));
        assertEquals(List.of(SecurityLoginChange.PROVIDER_LINKED), notices);
    }

    @Test
    void noticeIsOnlyMailedWhenLinkIsNew() {
        logInSession();
        assertTrue(providerLogins().linkWhileLoggedIn(request, users.user, PROVIDER, SUBJECT));
        assertTrue(providerLogins().linkWhileLoggedIn(request, users.user, PROVIDER, SUBJECT));
        assertEquals(List.of(SecurityLoginChange.PROVIDER_LINKED), notices);
    }

    @Test
    void parallelRequestWhichLinksSameLoginFirstLeavesNoticeToThat() {
        logInSession();
        duringLink = () -> {
            throw new IllegalStateException("unique constraint");
        };
        assertTrue(providerLogins().linkWhileLoggedIn(request, users.user, PROVIDER, SUBJECT));
        assertEquals(List.of(), notices);
    }

    @Test
    void undoneLinkMailsNoNoticeWhenTokenStoreFailsAfterIt() {
        logInSession();
        duringLink = () -> {
            users.reset(CURRENT + NEW);
            tokens.failing = true;
        };
        assertThrows(IllegalStateException.class, () -> providerLogins().linkWhileLoggedIn(request, users.user, PROVIDER, SUBJECT));
        assertFalse(linked);
        assertEquals(List.of(), notices);
    }

    @Test
    void linkWhichResetRemovedMeanwhileIsNotLinkedAndMailsNoNotice() {
        logInSession();
        duringLink = () -> {
            users.reset(CURRENT + NEW);
            linked = false;
            linkedProviders = List.of();
        };
        assertFalse(providerLogins().linkWhileLoggedIn(request, users.user, PROVIDER, SUBJECT));
        assertEquals(List.of(), notices);
    }

    @Test
    void existingLinkStaysWhenSessionEndsDuringLinkingItAgain() {
        logInSession();
        linked = true;
        duringFind = sessionAttributes::clear;
        assertFalse(providerLogins().linkWhileLoggedIn(request, users.user, PROVIDER, SUBJECT));
        assertTrue(linked);
        assertEquals(List.of(), notices);
    }

    @Test
    void noticeOfMfaTurnedOffIsMailedWhenSessionKeepsItsId() {
        logInSession();
        var recoveryCode = enableMfa(OLD).get(0);
        duringSessionIdChange = () -> {
            throw new IllegalStateException("changeSessionId");
        };
        assertThrows(
            IllegalStateException.class,
            () -> mfa().disable(request, users.user, recoveryCode, () -> notices.add(SecurityLoginChange.MFA_DISABLED))
        );
        assertEquals(List.of(SecurityLoginChange.MFA_DISABLED), notices);
    }

    @Test
    void noticeOfPasswordChangeIsMailedWhenTokenStoreFailsAfterIt() {
        logInSession();
        users.afterChange = () -> tokens.failing = true;
        assertThrows(
            IllegalStateException.class,
            () -> changer().change(request, users.user, OLD, NEW, () -> notices.add(SecurityLoginChange.PASSWORD_CHANGED))
        );
        assertEquals(CURRENT + NEW, users.user.passwordHash());
        assertEquals(List.of(SecurityLoginChange.PASSWORD_CHANGED), notices);
    }

    @Test
    void noticeOfPasswordResetIsMailedWhenTokenStoreFailsAfterIt() {
        users.afterChange = () -> tokens.failing = true;
        assertThrows(IllegalStateException.class, () -> resetByLink(() -> CURRENT + NEW));
        assertEquals(CURRENT + NEW, users.user.passwordHash());
        assertEquals(List.of(SecurityLoginChange.PASSWORD_RESET), notices);
    }

    @Test
    void noticeOfMfaTurnedOffIsMailedWhenTokenStoreFailsAfterIt() {
        logInSession();
        var recoveryCode = enableMfa(OLD).get(0);
        users.afterChange = () -> tokens.failing = true;
        assertThrows(
            IllegalStateException.class,
            () -> mfa().disable(request, users.user, recoveryCode, () -> notices.add(SecurityLoginChange.MFA_DISABLED))
        );
        assertEquals(null, users.user.totpSecret());
        assertEquals(List.of(SecurityLoginChange.MFA_DISABLED), notices);
    }

    @Test
    void noticeOfUnlinkedProviderIsMailedWhenTokenStoreFailsAfterIt() {
        linked = true;
        tokens.failing = true;
        assertThrows(
            IllegalStateException.class,
            () -> externalLogins().unlink(users.user, PROVIDER, () -> notices.add(SecurityLoginChange.PROVIDER_UNLINKED))
        );
        assertFalse(linked);
        assertEquals(List.of(SecurityLoginChange.PROVIDER_UNLINKED), notices);
    }

    @Test
    void noticeOfLinkedProviderIsMailedWhenUserStoreFailsAfterIt() {
        logInSession();
        duringLink = () -> users.failing = true;
        assertThrows(IllegalStateException.class, () -> providerLogins().linkWhileLoggedIn(request, users.user, PROVIDER, SUBJECT));
        assertTrue(linked);
        assertEquals(List.of(SecurityLoginChange.PROVIDER_LINKED), notices);
    }

    @Test
    void callerLoggedInByMechanismOfApplicationCanLink() {
        assertTrue(providerLogins().linkWhileLoggedIn(request, users.user, PROVIDER, SUBJECT));
    }

    @Test
    void linkIsUndoneWhenParallelRequestEndsSessionDuringReset() {
        logInSession();
        duringLink = sessionAttributes::clear;
        assertFalse(providerLogins().linkWhileLoggedIn(request, users.user, PROVIDER, SUBJECT));
        assertFalse(linked);
    }

    @Test
    void providerLoginIsLoggedOutWhenItIsUnlinkedMeanwhile() throws IOException {
        linked = true;
        assertEquals(Optional.empty(), logInByProvider(() -> {
        }));
        assertFalse(loggedOut);
        assertEquals(Optional.of(SecurityProviderStatus.LOGIN_FAILED), logInByProvider(() -> linked = false));
        assertTrue(loggedOut);
    }

    @Test
    void providerLoginWhoseEmailIsNoLongerVerifiedMailsLinkWithinLimit() throws IOException {
        linked = true;
        loginStatus = AuthenticationStatus.SEND_FAILURE;
        assertEquals(Optional.of(SecurityProviderStatus.LOGIN_FAILED), logInByProvider(() -> {
        }));
        assertEquals(Optional.of(SecurityProviderStatus.EMAIL_VERIFICATION_SENT), logInByProvider(() -> UnverifiedLogin.mark(request)));
        linkLimited = true;
        assertEquals(Optional.of(SecurityProviderStatus.RATE_LIMITED), logInByProvider(() -> UnverifiedLogin.mark(request)));
    }

    @Test
    void parallelRequestOfSessionWhichTurnsMfaOnOrOffStaysLoggedIn() {
        logInSession();
        users.afterChange = () -> assertNotNull(findCurrent(users));
        var recoveryCode = enableMfa(OLD).get(0);
        assertNotNull(findCurrent(users));
        assertTrue(mfa().disable(request, users.user, recoveryCode, () -> notices.add(SecurityLoginChange.MFA_DISABLED)));
        assertNull(users.user.totpSecret());
        assertNotNull(findCurrent(users));
    }

    @Test
    void passwordChangeDeletesLinksExceptNeededEmailVerification() {
        persistLinks();
        assertTrue(changer().change(request, users.user, OLD, NEW, () -> notices.add(SecurityLoginChange.PASSWORD_CHANGED)));
        assertEquals(Set.of(), tokens.types());

        users.user = new User(EMAIL, CURRENT + OLD, false, null);
        persistLinks();
        assertTrue(changer().change(request, users.user, OLD, NEW, () -> notices.add(SecurityLoginChange.PASSWORD_CHANGED)));
        assertEquals(Set.of(SecurityTokenType.EMAIL_VERIFICATION), tokens.types());
    }

    @Test
    void parallelRequestOfSessionWhichChangesPasswordStaysLoggedIn() {
        logInSession();
        users.afterChange = () -> assertNotNull(findCurrent(users));
        assertTrue(changer().change(request, users.user, OLD, NEW, () -> notices.add(SecurityLoginChange.PASSWORD_CHANGED)));
        assertNotNull(findCurrent(users));
    }

    @Test
    void parallelRequestWhichFoundUserBeforePasswordChangeStaysLoggedIn() {
        logInSession();
        var found = new ArrayDeque<SecurityUser>(List.of(users.user));
        assertTrue(changer().change(request, users.user, OLD, NEW, () -> notices.add(SecurityLoginChange.PASSWORD_CHANGED)));
        found.add(users.user);
        assertEquals(users.user, findCurrent(storeOf(found::remove)));
    }

    @Test
    void sessionIsLoggedOutWhenAnotherRequestChangesPassword() {
        logInSession();
        users.reset(CURRENT + NEW);
        assertNull(findCurrent(users));
    }

    @Test
    void sessionGoesOnWhenEmailChanges() {
        logInSession();
        users.user = new User("other@example.com", users.user.passwordHash(), true, null);
        assertEquals(users.user, findCurrent(users));
    }

    @Test
    void ownRememberMeTokenSurvivesUnlinkingOfProvider() {
        logInSessionWithRememberMe();
        externalLogins().unlink(users.user, PROVIDER, () -> notices.add(SecurityLoginChange.PROVIDER_UNLINKED));
        assertTrue(validate(TOKEN).isPresent());
    }

    @Test
    void ownRememberMeTokenEndsWithOwnPasswordChange() {
        logInSessionWithRememberMe();
        assertTrue(changer().change(request, users.user, OLD, NEW, () -> notices.add(SecurityLoginChange.PASSWORD_CHANGED)));
        assertEquals(Set.of(), tokens.types());
        assertNotNull(findCurrent(users));
    }

    @Test
    void ownRememberMeTokenEndsWithOwnMfaSetup() {
        logInSessionWithRememberMe();
        enableMfa(OLD);
        assertEquals(Set.of(SecurityTokenType.RECOVERY_CODE), tokens.types());
        assertNotNull(findCurrent(users));
    }

    @Test
    void passwordChangeReplacesOfferedMfaSecret() {
        logInSession();
        var offered = mfa().getSetup(request, Optional.of(users.user)).orElseThrow().getSecret();
        assertEquals(offered, mfa().getSetup(request, Optional.of(users.user)).orElseThrow().getSecret());
        assertTrue(changer().change(request, users.user, OLD, NEW, () -> notices.add(SecurityLoginChange.PASSWORD_CHANGED)));
        assertNotEquals(offered, mfa().getSetup(request, Optional.of(users.user)).orElseThrow().getSecret());
    }

    @Test
    void passwordResetReplacesOfferedMfaSecret() {
        var offered = mfa().getSetup(request, Optional.of(users.user)).orElseThrow().getSecret();
        assertTrue(resetByLink(() -> CURRENT + NEW));
        assertNotEquals(offered, mfa().getSetup(request, Optional.of(users.user)).orElseThrow().getSecret());
    }

    @Test
    void requestWhichStartedBeforeResetNeitherTurnsMfaOffNorReplacesRecoveryCodes() {
        logInSession();
        var recoveryCodes = enableMfa(OLD);
        assertTrue(resetByLink(() -> CURRENT + NEW));
        var hashes = Set.copyOf(tokens.byHash.keySet());
        assertFalse(mfa().disable(request, users.user, recoveryCodes.get(0), () -> notices.add(SecurityLoginChange.MFA_DISABLED)));
        assertEquals(List.of(), mfa().replaceRecoveryCodes(request, users.user, recoveryCodes.get(0)));
        assertNotNull(users.user.totpSecret());
        assertNull(findCurrent(users));
        assertEquals(hashes, tokens.byHash.keySet());
    }

    @Test
    void requestWhichStartedBeforeMfaWasTurnedOnElsewhereDoesNotChangePassword() {
        logInSession();
        users.setTotpSecret("secret");
        assertFalse(changer().change(request, users.user, OLD, "thief", () -> notices.add(SecurityLoginChange.PASSWORD_CHANGED)));
        assertEquals(CURRENT + OLD, users.user.passwordHash());
        assertNull(findCurrent(users));
    }

    @Test
    void requestWhichStartedBeforeMfaWasTurnedOffElsewhereGetsNoSetup() {
        users.user = new User(EMAIL, CURRENT + OLD, true, "secret");
        logInSession();
        users.setTotpSecret(null);
        assertTrue(mfa().getSetup(request, Optional.of(users.user)).isEmpty());
    }

    @Test
    void requestWhichStartedBeforeSessionGotNewIdNeitherSetsUpMfaNorChangesPassword() {
        users.user = new User(EMAIL, CURRENT + OLD, true, null);
        logInSession();
        Sessions.rememberEpoch(request);
        var user = Optional.<SecurityUser>of(users.user);
        var secret = mfa().getSetup(request, user).orElseThrow().getSecret();
        Sessions.changeIdIfAny(request(new HashMap<>()));
        assertTrue(mfa().getSetup(request, user).isEmpty());
        assertTrue(mfa().enable(request, user, OLD, codeOf(secret)).isEmpty());
        assertNull(users.user.totpSecret());
        users.reset(CURRENT + OLD);
        logInSession();
        assertFalse(changer().change(request, users.user, OLD, NEW, () -> notices.add(SecurityLoginChange.PASSWORD_CHANGED)));
    }

    @Test
    void requestWhoseSessionWasLoggedOutMeanwhileChangesNothingWithoutRefreshEither() {
        settings.unregister();
        configure(ConfigWithoutRefresh.class);
        logInSession();
        sessionAttributes.clear();
        assertFalse(changer().change(request, users.user, OLD, NEW, () -> notices.add(SecurityLoginChange.PASSWORD_CHANGED)));
        assertEquals(CURRENT + OLD, users.user.passwordHash());
    }

    @Test
    void sessionInUseIsLoggedOutAfterItsMaxAgeAlsoWithoutRefresh() {
        loggedInSince = Instant.now().minus(SESSION_MAX_AGE).plus(TOLERANCE);
        assertTrue(isSessionRestored());
        loggedInSince = Instant.now().minus(SESSION_MAX_AGE).minus(TOLERANCE);
        assertFalse(isSessionRestored());
        assertEquals(Map.of(), sessionAttributes);

        settings.unregister();
        configure(ConfigWithoutRefresh.class);
        assertFalse(isSessionRestored());

        settings.unregister();
        configure(ConfigWithoutRefreshAndSessionMaxAge.class);
        assertTrue(isSessionRestored());
    }

    @Test
    void sessionIsLoggedOutAfterEndOfItsLogin() {
        loginEnd = Instant.now().plus(TOLERANCE);
        assertTrue(isSessionRestored());
        loginEnd = Instant.now().minus(TOLERANCE);
        assertFalse(isSessionRestored());
    }

    @Test
    void facesResourceUsesLastFoundUser() {
        assertTrue(isSessionRestoredFor(PAGE));
        users.hidden = true;
        assertTrue(isSessionRestoredFor(RESOURCE));
        assertFalse(isSessionRestoredFor(PAGE));
        assertFalse(isSessionRestoredFor(RESOURCE));
    }

    @Test
    void facesResourceFindsUserAgainWithoutStaticResourcePaths() {
        settings.unregister();
        configure(ConfigWithoutStaticResourcePaths.class);
        assertTrue(isSessionRestoredFor(PAGE));
        assertFalse(sessionAttributes.containsKey(CHECK));
        users.hidden = true;
        assertFalse(isSessionRestoredFor(RESOURCE));
    }

    @Test
    void facesResourceFindsUserAgainAfterMinuteOrForOtherUser() {
        users.hidden = true;
        sessionAttributes.put(CHECK, new SessionLoginInterceptor.Check(CALLER_UNIQUE_ID, Set.of(), Instant.now().minusSeconds(61)));
        assertFalse(isSessionRestoredFor(RESOURCE));
        sessionAttributes.put(CHECK, new SessionLoginInterceptor.Check("other", Set.of(), Instant.now()));
        assertFalse(isSessionRestoredFor(RESOURCE));
    }

    @Test
    void passwordChangeDoesNotStartMaxAgeOfSessionAgain() {
        loggedInSince = Instant.now().minus(REMAINING);
        logInSession();
        assertTrue(changer().change(request, users.user, OLD, NEW, () -> notices.add(SecurityLoginChange.PASSWORD_CHANGED)));
        assertEquals(loggedInSince, loginOfSession().since());
    }

    @Test
    void linkMadeDuringResetIsUndoneWithoutRefreshToo() {
        settings.unregister();
        configure(ConfigWithoutRefresh.class);
        logInSession();
        duringLink = () -> users.reset(CURRENT + NEW);
        assertFalse(providerLogins().linkWhileLoggedIn(request, users.user, PROVIDER, SUBJECT));
        assertFalse(linked);
    }

    @Test
    void linkStartedBeforeResetIsNotOfUserAfterIt() {
        var pending = PendingAuthorization.ofLink(PROVIDER, users.user, "/");
        assertTrue(pending.isStartedBy(users.user));
        users.reset(CURRENT + NEW);
        assertFalse(pending.isStartedBy(users.user));
    }

    @Test
    void loginOfUserWhomApplicationHidesDuringItIsRefused() {
        var verified = login(OLD);
        assertTrue(verified.isPresent());
        users.hidden = true;
        assertTrue(mfa().holdBack(request, verified, true, false).isEmpty());
    }

    @Test
    void revokingLoginsDeletesRememberMeAndLinksButNoRecoveryCodes() {
        enableMfa(OLD);
        persistLinks();
        useOwnRememberMeCookie();
        authenticator(Optional.of(tokens)).revokeLogins(users.user);
        assertEquals(Set.of(SecurityTokenType.RECOVERY_CODE), tokens.types());
    }

    @Test
    void revokingLoginsWithoutTokenStoreDoesNothing() {
        assertDoesNotThrow(() -> authenticator(Optional.empty()).revokeLogins(users.user));
    }

    @Test
    void sessionOfUnverifiedUserCannotTurnMfaOnDuringReset() {
        users.user = new User(EMAIL, CURRENT + OLD, false, null);
        tokens.afterDeleteRotated = () -> {
            var user = Optional.<SecurityUser>of(users.user);
            mfa().getSetup(request, user).ifPresent(setup -> assertTrue(mfa().enable(request, user, OLD, codeOf(setup.getSecret())).isEmpty()));
        };
        assertTrue(resetByLink(() -> CURRENT + NEW));
        assertTrue(users.user.emailVerified());
        assertNull(users.user.totpSecret());
    }

    @Test
    void logoutDeletesOnlyOwnRememberMeToken() {
        useOwnRememberMeCookie();
        tokens.persist(users.user, Tokens.hash(TOKEN), SecurityTokenType.REMEMBER_ME, Instant.now().plus(MAX_AGE));
        rememberMeStore.removeLoginToken(OWN_TOKEN);
        assertEquals(Set.of(Tokens.hash(TOKEN)), tokens.byHash.keySet());
    }

    @Test
    void logoutEndsLoginByItself() throws Exception {
        useOwnRememberMeCookie();
        logInSession();
        tokens.persist(users.user, Tokens.hash(TOKEN), SecurityTokenType.REMEMBER_ME, Instant.now().plus(MAX_AGE));
        var cookies = logout();
        assertEquals(Set.of(Tokens.hash(TOKEN)), tokens.byHash.keySet());
        assertEquals(List.of("OmniSecurity-Logout"), cookies);
        assertEquals(Map.of(), sessionAttributes);
    }

    @Test
    void sessionStaysLoggedInUntilRememberMeTokenIsDeletedByLogout() throws Exception {
        useOwnRememberMeCookie();
        logInSession();
        var loggedIn = new ArrayList<Boolean>();
        tokens.beforeDelete = () -> loggedIn.add(loginOfSession() != null);
        logout();
        assertEquals(List.of(true), loggedIn);
        assertEquals(Map.of(), sessionAttributes);
    }

    @Test
    void logoutEndsSessionWhenTokenStoreFails() {
        useOwnRememberMeCookie();
        logInSession();
        tokens.beforeDelete = () -> {
            throw new IllegalStateException();
        };
        assertThrows(IllegalStateException.class, this::logout);
        assertEquals(Map.of(), sessionAttributes);
    }

    /**
     * Logs out by a request whose own logout does nothing, and returns the names of the cookies which the response sets.
     */
    private List<String> logout() throws Exception {
        var logins = new Logins();
        Stubs.inject(logins, "rememberMeStore", rememberMeStore);
        var cookies = new ArrayList<String>();
        var response = stub(HttpServletResponse.class, (method, args) -> cookies.add(((Cookie) args[0]).getName()));
        new CurrentExchange(true).doFilter(request, response, (current, answer) -> logins.logout());
        return cookies;
    }

    @Test
    void parallelRequestDuringLogoutDoesNotRotateItsRememberMeToken() {
        useOwnRememberMeCookie();
        tokens.persist(users.user, Tokens.hash(TOKEN), SecurityTokenType.REMEMBER_ME, Instant.now().plus(MAX_AGE));
        tokens.beforeDelete = () -> rememberMeStore.validate(new RememberMeCredential(OWN_TOKEN));
        rememberMeStore.removeLoginToken(OWN_TOKEN);
        assertTrue(RememberMeStore.getRotating(request).isEmpty());
        assertEquals(Set.of(Tokens.hash(TOKEN)), tokens.byHash.keySet());
    }

    @Test
    void tokenEndedByLogoutIsNotTakenAsStolenWhenDatabaseRoundsItsExpiry() {
        useOwnRememberMeCookie();
        tokens.persist(users.user, Tokens.hash(TOKEN), SecurityTokenType.REMEMBER_ME, Instant.now().plus(MAX_AGE));
        tokens.roundsUp = true;
        tokens.beforeDelete = () -> assertTrue(validate(OWN_TOKEN).isEmpty());
        rememberMeStore.removeLoginToken(OWN_TOKEN);
        assertEquals(Set.of(Tokens.hash(TOKEN)), tokens.byHash.keySet());
    }

    @Test
    void rememberMeTokenStoredDuringMfaSetupIsDeleted() {
        users.afterChange = () -> tokens.persist(users.user, Tokens.hash(TOKEN), SecurityTokenType.REMEMBER_ME, Instant.now().plus(MAX_AGE));
        enableMfa(OLD);
        assertEquals(Set.of(SecurityTokenType.RECOVERY_CODE), tokens.types());
    }

    @Test
    void logoutWithTokenWhichOtherRequestRotatedDeletesAllRememberMeTokens() {
        tokens.persist(users.user, Tokens.hash(OWN_TOKEN), SecurityTokenType.REMEMBER_ME_ROTATED, Instant.now().plus(MAX_AGE));
        tokens.persist(users.user, Tokens.hash(TOKEN), SecurityTokenType.REMEMBER_ME, Instant.now().plus(MAX_AGE));
        rememberMeStore.removeLoginToken(OWN_TOKEN);
        assertEquals(Set.of(), tokens.types());
    }

    @Test
    void logoutInRequestWhichRotatedDeletesOnlyOwnRememberMeTokens() {
        useOwnRememberMeCookie();
        rotate();
        generate();
        rememberMeStore.removeLoginToken(TOKEN);
        assertEquals(Set.of(Tokens.hash(OWN_TOKEN)), tokens.byHash.keySet());
    }

    @Test
    void userWhomApplicationHidesGetsNoRememberMeToken() {
        users.hidden = true;
        assertThrows(IllegalStateException.class, this::generate);
        assertEquals(Set.of(), tokens.types());
    }

    @Test
    void rememberMeCookieOfUserWhomApplicationHidesIsInvalidAndItsTokenDeleted() {
        tokens.persist(users.user, Tokens.hash(TOKEN), SecurityTokenType.REMEMBER_ME, Instant.now().plus(MAX_AGE));
        users.hidden = true;
        assertEquals(CredentialValidationResult.Status.INVALID, rememberMeStore.validate(new RememberMeCredential(TOKEN)).getStatus());
        assertTrue(RememberMeStore.getRotating(request).isEmpty());
        assertEquals(Set.of(), tokens.types());
    }

    @Test
    void unlinkingDeletesRememberMeTokensOfOtherDevices() {
        tokens.persist(users.user, "other", SecurityTokenType.REMEMBER_ME, Instant.now().plus(MAX_AGE));
        tokens.persist(users.user, "rotated", SecurityTokenType.REMEMBER_ME_ROTATED, Instant.now().plus(MAX_AGE));
        logInSessionWithRememberMe();
        externalLogins().unlink(users.user, PROVIDER, () -> notices.add(SecurityLoginChange.PROVIDER_UNLINKED));
        assertEquals(Set.of(Tokens.hash(TOKEN)), tokens.byHash.keySet());
    }

    @Test
    void resetWhileUnlinkingDeletesOwnRememberMeToken() {
        logInSessionWithRememberMe();
        tokens.afterDeleteOthers = () -> assertTrue(resetByLink(() -> CURRENT + NEW));
        externalLogins().unlink(users.user, PROVIDER, () -> notices.add(SecurityLoginChange.PROVIDER_UNLINKED));
        assertEquals(Set.of(), tokens.types());
    }

    @Test
    void resetDuringOwnPasswordChangeIsNotUndone() {
        logInSessionWithRememberMe();
        users.afterChange = () -> {
            users.afterChange = () -> {
            };
            assertTrue(resetByLink(() -> CURRENT + NEW));
        };
        assertTrue(changer().change(request, users.user, OLD, "thief", () -> notices.add(SecurityLoginChange.PASSWORD_CHANGED)));
        assertEquals(CURRENT + NEW, users.user.passwordHash());
        assertEquals(Set.of(), tokens.types());
    }

    @Test
    void forgettingAllDevicesWhileUnlinkingDeletesOwnRememberMeToken() {
        logInSessionWithRememberMe();
        tokens.afterDeleteOthers = () -> rememberMeStore.forget(users.user);
        externalLogins().unlink(users.user, PROVIDER, () -> notices.add(SecurityLoginChange.PROVIDER_UNLINKED));
        assertEquals(Set.of(), tokens.types());
    }

    @Test
    void rememberMeTokenOfOtherDeviceStoredAfterUnlinkingIsDeleted() {
        rotate();
        useOwnRememberMeCookie();
        externalLogins().unlink(users.user, PROVIDER, () -> notices.add(SecurityLoginChange.PROVIDER_UNLINKED));
        assertTrue(validate(generate()).isEmpty());
        assertTrue(validate(OWN_TOKEN).isPresent());
    }

    @Test
    void rememberMeTokenOfOtherDeviceStoredWhileUnlinkingIsDeleted() {
        rotate();
        useOwnRememberMeCookie();
        tokens.afterDeleteOthers = this::generate;
        externalLogins().unlink(users.user, PROVIDER, () -> notices.add(SecurityLoginChange.PROVIDER_UNLINKED));
        assertEquals(Set.of(Tokens.hash(OWN_TOKEN)), tokens.byHash.keySet());
    }

    @Test
    void rememberMeTokenOfOtherDeviceIsNotRotatedOnceUnlinkingDeletedRotatedTokens() {
        tokens.persist(users.user, Tokens.hash(TOKEN), SecurityTokenType.REMEMBER_ME, Instant.now().plus(MAX_AGE));
        useOwnRememberMeCookie();
        tokens.afterDeleteRotated = () -> rememberMeStore.validate(new RememberMeCredential(TOKEN));
        externalLogins().unlink(users.user, PROVIDER, () -> notices.add(SecurityLoginChange.PROVIDER_UNLINKED));
        assertTrue(RememberMeStore.getRotating(request).isEmpty());
        assertEquals(Set.of(Tokens.hash(OWN_TOKEN)), tokens.byHash.keySet());
    }

    @Test
    void loginByCookieKeepsExpiryOfItsToken() {
        rotateExpiringAfter(REMAINING);
        authenticate(null);
        assertExpiresAfter(REMAINING, generate());
    }

    @Test
    void loginByCookieStartsMaxAgeAgainWhenSliding() {
        settings.unregister();
        configure(ConfigWithSlidingRememberMe.class);
        rotateExpiringAfter(REMAINING);
        authenticate(null);
        assertExpiresAfter(MAX_AGE, generate());
    }

    @Test
    void loginByOtherMeansInRequestWithCookieStartsMaxAgeAgain() {
        rotateExpiringAfter(REMAINING);
        authenticate(new VerifiedUserCredential(users.user));
        assertExpiresAfter(MAX_AGE, generate());
    }

    @Test
    void rightPasswordIsRefusedWhenItGetsBlockedDuringVerification() {
        reconfigure(ConfigWithMaxLoginFailures.class);
        duringVerification = () -> users.setLoginFailures(MAX_LOGIN_FAILURES);
        assertTrue(login(OLD).isEmpty());
        assertEquals(MAX_LOGIN_FAILURES, users.user.loginFailures());
        users.setLoginFailures(0);
        logInSession();
        duringVerification = () -> users.setLoginFailures(MAX_LOGIN_FAILURES);
        assertFalse(changer().change(request, users.user, OLD, NEW, () -> notices.add(SecurityLoginChange.PASSWORD_CHANGED)));
        assertEquals(MAX_LOGIN_FAILURES, users.user.loginFailures());
        assertEquals(CURRENT + OLD, users.user.passwordHash());
    }

    @Test
    void loginByPasswordWhichWaitsForCodeEndsWhenPasswordGetsBlocked() {
        reconfigure(ConfigWithMaxLoginFailures.class);
        logInSession();
        var recoveryCodes = enableMfa(OLD);
        assertTrue(mfa().holdBack(request, login(OLD), true, false).isEmpty());
        failCodes(MAX_LOGIN_FAILURES);
        assertTrue(mfa().verifyPending(request, recoveryCodes.get(0)).isEmpty());
        assertFalse(mfa().isPending(request));
    }

    @Test
    void rightCodeIsRefusedWhenPasswordGetsBlockedDuringVerification() {
        reconfigure(ConfigWithMaxLoginFailures.class);
        logInSession();
        var secret = enableMfaAndGetSecret(OLD);
        assertTrue(mfa().holdBack(request, login(OLD), true, false).isEmpty());
        assertRefusedWhenBlockedMeanwhile(() -> mfa().verifyPending(request, codeOf(secret)).isPresent());
        assertRefusedWhenBlockedMeanwhile(() -> mfa().isConfirmed(request, users.user, codeOf(secret)));
        assertRefusedWhenBlockedMeanwhile(() -> mfa().disable(request, users.user, codeOf(secret), () -> notices.add(SecurityLoginChange.MFA_DISABLED)));
        assertNotNull(users.user.totpSecret());
    }

    @Test
    void rightCodeOfOtherLoginGoesOnWhenPasswordGetsBlockedDuringVerification() {
        reconfigure(ConfigWithMaxLoginFailures.class);
        logInSession();
        var secret = enableMfaAndGetSecret(OLD);
        assertTrue(mfa().holdBack(request, Optional.of(users.user), false, false).isEmpty());
        users.setLoginFailures(1);
        users.duringCode = () -> users.setLoginFailures(MAX_LOGIN_FAILURES);
        assertTrue(mfa().verifyPending(request, codeOf(secret)).isPresent());
        assertEquals(MAX_LOGIN_FAILURES, users.user.loginFailures());
    }

    @Test
    void otherLoginWhichWaitsForCodeGoesOnWhenPasswordIsBlocked() {
        reconfigure(ConfigWithMaxLoginFailures.class);
        logInSession();
        var recoveryCodes = enableMfa(OLD);
        assertTrue(mfa().holdBack(request, Optional.of(users.user), false, false).isEmpty());
        failCodes(MAX_LOGIN_FAILURES);
        assertTrue(mfa().verifyPending(request, recoveryCodes.get(0)).isPresent());
        assertEquals(MAX_LOGIN_FAILURES, users.user.loginFailures());
    }

    @Test
    void failuresOfUserWithoutPasswordDoNotCount() {
        reconfigure(ConfigWithMaxLoginFailures.class);
        users.reset(null);

        for (var failure = 0; failure <= MAX_LOGIN_FAILURES; failure++) {
            assertTrue(login(OLD).isEmpty());
        }

        assertEquals(0, users.user.loginFailures());
    }

    @Test
    void sessionCannotChangeMfaWhenPasswordIsBlocked() {
        reconfigure(ConfigWithMaxLoginFailures.class);
        logInSession();
        var recoveryCodes = enableMfa(OLD);

        for (var failure = 0; failure < MAX_LOGIN_FAILURES; failure++) {
            assertFalse(mfa().disable(request, users.user, WRONG_CODE, () -> notices.add(SecurityLoginChange.MFA_DISABLED)));
        }

        assertFalse(mfa().disable(request, users.user, recoveryCodes.get(0), () -> notices.add(SecurityLoginChange.MFA_DISABLED)));
        assertEquals(List.of(), mfa().replaceRecoveryCodes(request, users.user, recoveryCodes.get(0)));
        assertNotNull(users.user.totpSecret());
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private void configure(Class<?> config) {
        settings = SecuritySettings.register(context, config.getAnnotation(SecurityConfig.class));
        settings.resolve();
    }

    private void reconfigure(Class<?> config) {
        settings.unregister();
        configure(config);
    }

    private void assertRefusedWhenBlockedMeanwhile(BooleanSupplier attempt) {
        users.setLoginFailures(0);
        users.duringCode = () -> users.setLoginFailures(MAX_LOGIN_FAILURES);
        assertFalse(attempt.getAsBoolean());
        assertEquals(MAX_LOGIN_FAILURES, users.user.loginFailures());
    }

    private void failCodes(int count) {
        for (var failure = 0; failure < count; failure++) {
            assertTrue(mfa().verifyPending(request, WRONG_CODE).isEmpty());
        }
    }

    private Optional<SecurityUser> login(String password) {
        var verifier = new PasswordVerifier();
        Stubs.inject(verifier, "userStores", userStores);
        Stubs.inject(verifier, "passwordHashing", passwordHashing);
        Stubs.inject(verifier, "rateLimits", rateLimits);
        return verifier.verify(request, EMAIL, password);
    }

    private static SecurityAuthenticator authenticator(Optional<SecurityTokenStore<SecurityUser>> tokenStore) {
        var tokenStores = new TokenStores();
        Stubs.inject(tokenStores, "tokenStore", new FirstUse<>(() -> tokenStore));
        var authenticator = new SecurityAuthenticator();
        Stubs.inject(authenticator, "tokenStores", tokenStores);
        return authenticator;
    }

    private PasswordChanger changer() {
        var changer = new PasswordChanger();
        Stubs.inject(changer, "userStores", userStores);
        Stubs.inject(changer, "tokenStores", tokenStores);
        Stubs.inject(changer, "passwordHashing", passwordHashing);
        Stubs.inject(changer, "rateLimits", rateLimits);
        return changer;
    }

    private Mfa mfa() {
        var mfa = new Mfa();
        Stubs.inject(mfa, "userStores", userStores);
        Stubs.inject(mfa, "tokenStores", tokenStores);
        Stubs.inject(mfa, "passwordChanger", changer());
        Stubs.inject(mfa, "rateLimits", rateLimits);
        return mfa;
    }

    private List<String> enableMfa(String password) {
        return enableMfa(password, offeredSecret());
    }

    private List<String> enableMfa(String password, String secret) {
        return mfa().enable(request, Optional.of(users.user), password, codeOf(secret)).orElseThrow().recoveryCodes();
    }

    private String enableMfaAndGetSecret(String password) {
        var secret = offeredSecret();
        enableMfa(password, secret);
        return secret;
    }

    private String offeredSecret() {
        return mfa().getSetup(request, Optional.of(users.user)).orElseThrow().getSecret();
    }

    private static String codeOf(String secret) {
        return Totp.code(secret, Totp.timeStep(Instant.now()));
    }

    @SuppressWarnings("unchecked")
    private ExternalLogins externalLogins() {
        SecurityExternalLoginStore<SecurityUser> store = stub(SecurityExternalLoginStore.class, (method, args) -> switch (method) {
            case "findByExternalLogin" -> {
                duringFind.run();
                yield linked ? Optional.of(users.user) : Optional.empty();
            }
            case "findProviders" -> linkedProviders;
            case "linkExternalLogin" -> {
                linked = true;
                duringLink.run();
                yield null;
            }
            case "unlinkExternalLogin" -> {
                linked = false;
                yield null;
            }
            default -> throw new UnsupportedOperationException(method);
        });
        var externalLogins = new ExternalLogins() {

            @Override
            public void requireProvider(String provider) {
                // Each provider is configured.
            }

        };
        Stubs.inject(externalLogins, "store", new FirstUse<>(() -> Optional.of(store)));
        Stubs.inject(externalLogins, "tokenStores", tokenStores);
        Stubs.inject(externalLogins, "rememberMeStore", rememberMeStore);
        return externalLogins;
    }

    private ProviderLogins providerLogins() {
        var providerLogins = new ProviderLogins();
        Stubs.inject(providerLogins, "externalLogins", externalLogins());
        Stubs.inject(providerLogins, "userStores", userStores);
        Stubs.inject(providerLogins, "tokenLinks", new TokenLinks() {

            @Override
            public void sendChangeNotice(SecurityUser user, SecurityLoginChange change) {
                notices.add(change);
            }

        });
        return providerLogins;
    }

    private Optional<SecurityProviderStatus> logInByProvider(Runnable duringLogin) throws IOException {
        var providerLogins = providerLogins();
        Stubs.inject(providerLogins, "logins", new Logins() {

            @Override
            public AuthenticationStatus login(Credential credential, boolean rememberMe) {
                duringLogin.run();
                return loginStatus;
            }

            @Override
            public boolean redirectAfter(AuthenticationStatus status) {
                return status == AuthenticationStatus.SUCCESS;
            }

            @Override
            public void logout() {
                loggedOut = true;
            }

        });
        Stubs.inject(providerLogins, "tokenLinks", new TokenLinks() {

            @Override
            boolean canSend() {
                return true;
            }

            @Override
            boolean send(LinkKind kind, String email, Predicate<SecurityUser> allowed) {
                return !linkLimited;
            }

        });
        return providerLogins.login(request, PendingAuthorization.ofLogin(request, PROVIDER, true), new SecurityOAuthUser(SUBJECT, EMAIL, true));
    }

    private boolean resetByLink(Supplier<String> passwordHash) {
        return LinkKind.PASSWORD_RESET.onVerify(
            new LinkKind.Use(users, tokens, passwordHash, user -> notices.add(SecurityLoginChange.PASSWORD_RESET), users::resetLoginFailures, user -> {
            }, () -> null), new StoredToken(users.user, SecurityTokenType.PASSWORD_RESET, Instant.MAX)
        );
    }

    /**
     * Gives the request a remember me cookie of its own, next to {@link #TOKEN} of another device.
     */
    private void useOwnRememberMeCookie() {
        tokens.persist(users.user, Tokens.hash(OWN_TOKEN), SecurityTokenType.REMEMBER_ME, Instant.now().plus(MAX_AGE));
        rememberMeCookie = new Cookie("__Secure-JREMEMBERMEID", OWN_TOKEN);
    }

    private void rotate() {
        rotateExpiringAfter(MAX_AGE);
    }

    private void rotateExpiringAfter(Duration remaining) {
        tokens.persist(users.user, Tokens.hash(TOKEN), SecurityTokenType.REMEMBER_ME, Instant.now().plus(remaining));
        rememberMeStore.validate(new RememberMeCredential(TOKEN));
        assertTrue(RememberMeStore.getRotating(request).isPresent());
    }

    /**
     * Lets the authentication mechanism log in by the given credential, or by the remember me cookie when it is {@code null}.
     */
    private void authenticate(Credential credential) {
        var message = stub(HttpMessageContext.class, (method, args) -> switch (method) {
            case "getAuthParameters" -> new AuthenticationParameters().credential(credential);
            case "getRequest" -> request;
            case "notifyContainerAboutLogin" -> AuthenticationStatus.SUCCESS;
            default -> throw new UnsupportedOperationException(method);
        });
        assertEquals(AuthenticationStatus.SUCCESS, new LocalAuthenticationMechanism().validateRequest(request, null, message));
    }

    private void assertExpiresAfter(Duration expected, String token) {
        var remaining = Duration.between(Instant.now(), tokens.byHash.get(Tokens.hash(token)).getExpires());
        assertTrue(remaining.minus(expected).abs().compareTo(TOLERANCE) < 0, remaining::toString);
    }

    private String generate() {
        return rememberMeStore.generateLoginToken(new CallerPrincipal(users.user.getCallerUniqueId()), Set.of());
    }

    private Optional<SecurityUser> validate(String token) {
        return RememberMeStore.validate(tokens, request, Tokens.hash(token), MAX_AGE);
    }

    private void persistLinks() {
        for (var type : List
            .of(
                SecurityTokenType.MAGIC_LINK, SecurityTokenType.PASSWORD_RESET, SecurityTokenType.EMAIL_CHANGE, SecurityTokenType.ACCOUNT_DELETION,
                SecurityTokenType.EMAIL_VERIFICATION
            )) {
            tokens.persist(users.user, type.name(), type, Instant.now().plus(MAX_AGE));
        }
    }

    private void logInSession() {
        SessionLoginInterceptor.markBySession(request);
        var stamp = SessionLoginInterceptor.stampOf(users.user);
        sessionAttributes.put(
            SessionLoginInterceptor.class.getName(),
            new SessionLoginInterceptor.Login(users.user.getCallerUniqueId(), Set.of(), stamp, null, false, loggedInSince, loginEnd)
        );
    }

    private boolean isSessionRestoredFor(String path) {
        servletPath = path;
        return isSessionRestored();
    }

    private SessionLoginInterceptor.Login loginOfSession() {
        return (SessionLoginInterceptor.Login) sessionAttributes.get(SessionLoginInterceptor.class.getName());
    }

    private boolean isSessionRestored() {
        logInSession();
        var interceptor = new SessionLoginInterceptor();
        Stubs.inject(interceptor, "userStores", userStores);
        return interceptor.restore(request, loginOfSession()) != null;
    }

    private void logInSessionWithRememberMe() {
        logInSession();
        var hash = Tokens.hash(TOKEN);
        tokens.persist(users.user, hash, SecurityTokenType.REMEMBER_ME, Instant.now().plus(MAX_AGE));
        rememberMeCookie = new Cookie("__Secure-JREMEMBERMEID", TOKEN);
    }

    private SecurityUser findCurrent(SecurityUserStore<SecurityUser> store) {
        return SessionLoginInterceptor.findCurrent(store, request, users.user.getCallerUniqueId());
    }

    @SuppressWarnings("unchecked")
    private static SecurityUserStore<SecurityUser> storeOf(Supplier<SecurityUser> user) {
        return stub(SecurityUserStore.class, (method, args) -> Optional.of(user.get()));
    }

}
