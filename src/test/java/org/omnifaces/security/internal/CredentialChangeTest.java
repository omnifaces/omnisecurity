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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.internal.Stubs.stub;

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.security.enterprise.CallerPrincipal;
import jakarta.security.enterprise.credential.Credential;
import jakarta.security.enterprise.credential.RememberMeCredential;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityExternalLoginStore;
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
 * change, the change is never undone, and the session which makes the change stays logged in. Turning MFA on or off keeps that session logged in as well.
 */
class CredentialChangeTest {

    private static final String EMAIL = "Alice@example.com";
    private static final String OLD = "old";
    private static final String NEW = "new";
    private static final String TOKEN = "token";
    private static final String PROVIDER = "acme";
    private static final String SUBJECT = "1";
    private static final String OUTDATED = "outdated:";
    private static final String CURRENT = "current:";
    private static final Duration MAX_AGE = Duration.ofDays(30);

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
    private boolean linked;
    private boolean loggedOut;
    private Runnable duringLink = () -> {
    };
    private Runnable duringVerification = () -> {
    };

    private final HttpSession session = stub(HttpSession.class, (method, args) -> switch (method) {
        case "getAttribute" -> sessionAttributes.get(args[0]);
        case "setAttribute" -> sessionAttributes.put((String) args[0], args[1]);
        case "removeAttribute" -> sessionAttributes.remove(args[0]);
        default -> throw new UnsupportedOperationException(method);
    });

    private final ServletContext context = stub(ServletContext.class, (method, args) -> switch (method) {
        case "getAttribute" -> application.get(args[0]);
        case "setAttribute" -> application.put((String) args[0], args[1]);
        default -> throw new UnsupportedOperationException(method);
    });

    private final HttpServletRequest request = stub(HttpServletRequest.class, (method, args) -> switch (method) {
        case "getServletContext" -> context;
        case "getRemoteAddr" -> "203.0.113.7";
        case "getSession" -> session;
        case "getCookies", "changeSessionId", "getRemoteUser" -> null;
        case "getAttribute" -> attributes.get(args[0]);
        case "setAttribute" -> attributes.put((String) args[0], args[1]);
        case "removeAttribute" -> attributes.remove(args[0]);
        default -> throw new UnsupportedOperationException(method);
    });

    @SecurityConfig(totpSecretKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", totpIssuer = "test")
    private static class Config {
    }

    private record User(String email, String passwordHash, boolean emailVerified, String totpSecret) implements SecurityUser {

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
        private Runnable afterChange = () -> {
        };

        void reset(String passwordHash) {
            user = new User(user.email(), passwordHash, user.emailVerified(), user.totpSecret());
        }

        @Override
        public Optional<SecurityUser> findByEmail(String email) {
            return "alice@example.com".equals(email) ? Optional.of(user) : Optional.empty();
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
            return changed.getEmail().equals(user.email());
        }

        @Override
        public boolean createTotpSecret(SecurityUser changed, String totpSecret, long timeStep) {
            setTotpSecret(totpSecret);
            return true;
        }

        @Override
        public boolean updateTotpTimeStep(SecurityUser changed, long timeStep) {
            return true;
        }

        @Override
        public void deleteTotpSecret(SecurityUser changed) {
            setTotpSecret(null);
        }

        private void setTotpSecret(String totpSecret) {
            user = new User(user.email(), user.passwordHash(), user.emailVerified(), totpSecret);
            afterChange.run();
        }

    }

    private record StoredToken(SecurityUser getUser, SecurityTokenType type, Instant getExpires) implements SecurityToken<SecurityUser> {
    }

    private static class StoredTokens implements SecurityTokenStore<SecurityUser> {

        private final Map<String, StoredToken> byHash = new HashMap<>();
        private Supplier<SecurityUser> currentUser;

        @Override
        public void persist(SecurityUser user, String hash, SecurityTokenType type, Instant expires) {
            byHash.put(hash, new StoredToken(user, type, expires));
        }

        @Override
        public Optional<StoredToken> find(String hash, SecurityTokenType type) {
            return Optional.ofNullable(byHash.get(hash)).filter(token -> token.type() == type)
                .map(token -> new StoredToken(currentUser.get(), type, token.getExpires()));
        }

        @Override
        public boolean update(String hash, SecurityTokenType type, Instant expires) {
            return byHash.computeIfPresent(hash, (key, token) -> new StoredToken(token.getUser(), type, expires)) != null;
        }

        @Override
        public boolean delete(String hash) {
            return byHash.remove(hash) != null;
        }

        @Override
        public void deleteStale(SecurityUser user, SecurityTokenType type) {
            byHash.values().removeIf(token -> token.type() == type);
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
        settings = SecuritySettings.register(context, Config.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        tokens.currentUser = () -> users.user;
        passwordHashing.init(new Hasher());
        users.user = new User(EMAIL, CURRENT + OLD, true, null);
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
    void userWhoseStoredEmailHasUpperCaseIsFoundByDefaultCallerName() {
        assertEquals(Optional.of(users.user), users.findByCallerName(users.user.getCallerName()));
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
        assertFalse(changer().change(request, users.user, OLD, "thief"));
        assertEquals(CURRENT + NEW, users.user.passwordHash());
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
        assertTrue(changer().change(request, users.user, OLD, NEW));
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
        assertTrue(mfa().holdBack(request, verified, false).isEmpty());
        assertTrue(mfa().holdBack(request, login(NEW), false).isPresent());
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
    void parallelRequestOfSessionWhichTurnsMfaOnOrOffStaysLoggedIn() {
        logInSession();
        users.afterChange = () -> assertNotNull(findCurrent(users));
        var recoveryCode = enableMfa(OLD).get(0);
        assertNotNull(findCurrent(users));
        assertTrue(mfa().disable(request, users.user, recoveryCode));
        assertNull(users.user.totpSecret());
        assertNotNull(findCurrent(users));
    }

    @Test
    void passwordChangeDeletesLinksExceptNeededEmailVerification() {
        persistLinks();
        assertTrue(changer().change(request, users.user, OLD, NEW));
        assertEquals(Set.of(), tokens.types());

        users.user = new User(EMAIL, CURRENT + OLD, false, null);
        persistLinks();
        assertTrue(changer().change(request, users.user, OLD, NEW));
        assertEquals(Set.of(SecurityTokenType.EMAIL_VERIFICATION), tokens.types());
    }

    @Test
    void parallelRequestOfSessionWhichChangesPasswordStaysLoggedIn() {
        logInSession();
        users.afterChange = () -> assertNotNull(findCurrent(users));
        assertTrue(changer().change(request, users.user, OLD, NEW));
        assertNotNull(findCurrent(users));
    }

    @Test
    void parallelRequestWhichFoundUserBeforePasswordChangeStaysLoggedIn() {
        logInSession();
        var found = new ArrayDeque<SecurityUser>(List.of(users.user));
        assertTrue(changer().change(request, users.user, OLD, NEW));
        found.add(users.user);
        assertEquals(users.user, findCurrent(storeOf(found::remove)));
    }

    @Test
    void sessionIsLoggedOutWhenAnotherRequestChangesPassword() {
        logInSession();
        users.reset(CURRENT + NEW);
        assertNull(findCurrent(users));
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private Optional<SecurityUser> login(String password) {
        var verifier = new PasswordVerifier();
        Stubs.inject(verifier, "userStores", userStores);
        Stubs.inject(verifier, "passwordHashing", passwordHashing);
        Stubs.inject(verifier, "rateLimits", rateLimits);
        return verifier.verify(request, EMAIL, password);
    }

    private PasswordChanger changer() {
        var changer = new PasswordChanger();
        Stubs.inject(changer, "userStores", userStores);
        Stubs.inject(changer, "tokenStores", tokenStores);
        Stubs.inject(changer, "passwordHashing", passwordHashing);
        Stubs.inject(changer, "rememberMeStore", rememberMeStore);
        Stubs.inject(changer, "rateLimits", rateLimits);
        return changer;
    }

    private Mfa mfa() {
        var mfa = new Mfa();
        Stubs.inject(mfa, "userStores", userStores);
        Stubs.inject(mfa, "tokenStores", tokenStores);
        Stubs.inject(mfa, "rememberMeStore", rememberMeStore);
        Stubs.inject(mfa, "passwordChanger", changer());
        Stubs.inject(mfa, "rateLimits", rateLimits);
        return mfa;
    }

    private List<String> enableMfa(String password) {
        var user = Optional.<SecurityUser>of(users.user);
        var secret = mfa().getSetup(request, user).orElseThrow().getSecret();
        return mfa().enable(request, user, password, codeOf(secret)).orElseThrow().recoveryCodes();
    }

    private static String codeOf(String secret) {
        return Totp.code(secret, Totp.timeStep(Instant.now()));
    }

    @SuppressWarnings("unchecked")
    private ProviderLogins providerLogins() {
        SecurityExternalLoginStore<SecurityUser> store = stub(SecurityExternalLoginStore.class, (method, args) -> switch (method) {
            case "findByExternalLogin" -> linked ? Optional.of(users.user) : Optional.empty();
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
        var externalLogins = new ExternalLogins();
        Stubs.inject(externalLogins, "store", new FirstUse<>(() -> Optional.of(store)));
        Stubs.inject(externalLogins, "tokenStores", tokenStores);
        Stubs.inject(externalLogins, "rememberMeStore", rememberMeStore);
        var providerLogins = new ProviderLogins();
        Stubs.inject(providerLogins, "externalLogins", externalLogins);
        Stubs.inject(providerLogins, "userStores", userStores);
        return providerLogins;
    }

    private Optional<SecurityProviderStatus> logInByProvider(Runnable duringLogin) throws IOException {
        var providerLogins = providerLogins();
        Stubs.inject(providerLogins, "logins", new Logins() {

            @Override
            public AuthenticationStatus login(Credential credential, boolean rememberMe) {
                duringLogin.run();
                return AuthenticationStatus.SUCCESS;
            }

            @Override
            public boolean redirectAfter(AuthenticationStatus status) {
                return true;
            }

            @Override
            public void logout() {
                loggedOut = true;
            }

        });
        return providerLogins.login(request, PendingAuthorization.ofLogin(PROVIDER, true), new SecurityOAuthUser(SUBJECT, EMAIL, true));
    }

    private boolean resetByLink(Supplier<String> passwordHash) {
        return LinkKind.PASSWORD_RESET.onVerify(new LinkKind.Use(users, tokens, passwordHash, user -> {
        }), users.user);
    }

    private void rotate() {
        tokens.persist(users.user, Tokens.hash(TOKEN), SecurityTokenType.REMEMBER_ME, Instant.now().plus(MAX_AGE));
        rememberMeStore.validate(new RememberMeCredential(TOKEN));
        assertTrue(RememberMeStore.getRotating(request).isPresent());
    }

    private String generate() {
        return rememberMeStore.generateLoginToken(new CallerPrincipal(users.user.getCallerName()), Set.of());
    }

    private Optional<SecurityUser> validate(String token) {
        return RememberMeStore.validate(tokens, request, Tokens.hash(token), MAX_AGE);
    }

    private void persistLinks() {
        for (var type : List.of(SecurityTokenType.MAGIC_LINK, SecurityTokenType.PASSWORD_RESET, SecurityTokenType.EMAIL_VERIFICATION)) {
            tokens.persist(users.user, type.name(), type, Instant.now().plus(MAX_AGE));
        }
    }

    private void logInSession() {
        SessionLoginInterceptor.markBySession(request);
        var stamp = SessionLoginInterceptor.stampOf(users.user);
        sessionAttributes.put(
            SessionLoginInterceptor.class.getName(), new SessionLoginInterceptor.Login(users.user.getCallerName(), Set.of(), stamp, null, false)
        );
    }

    private SecurityUser findCurrent(SecurityUserStore<SecurityUser> store) {
        return SessionLoginInterceptor.findCurrent(store, request, users.user.getCallerName());
    }

    @SuppressWarnings("unchecked")
    private static SecurityUserStore<SecurityUser> storeOf(Supplier<SecurityUser> user) {
        return stub(SecurityUserStore.class, (method, args) -> Optional.of(user.get()));
    }

}
