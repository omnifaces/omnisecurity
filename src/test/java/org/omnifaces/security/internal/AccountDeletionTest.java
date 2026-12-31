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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.internal.Stubs.inject;
import static org.omnifaces.security.internal.Stubs.stub;

import java.io.IOException;
import java.net.URI;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.enterprise.inject.spi.Bean;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityFacade;
import org.omnifaces.security.SecurityMailer;
import org.omnifaces.security.SecurityPasswordHasher;
import org.omnifaces.security.SecurityToken;
import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

/**
 * Only the logged-in user gets an account deletion link, by every check which the user has, and a deletion tells its real outcome when a store fails.
 */
@SuppressWarnings("unchecked")
class AccountDeletionTest {

    private static final String ID = "1";
    private static final String EMAIL = "alice@example.com";
    private static final String NEW_EMAIL = "new@example.com";
    private static final String PASSWORD = "password";
    private static final String CODE = "abcde-fghij";
    private static final String REMEMBER_ME = "remember me";
    private static final String CLIENT_RATE_LIMIT = "3/PT1M";
    private static final int ALLOWED_REQUESTS = 3;
    private static final int VALIDITY = 1000;

    @SecurityConfig(
        baseURL = "https://example.com", accountDeletionPage = "/user/delete", emailChangePage = "/user/email", emailChangeUndoPage = "/undo", linkRateLimit = "0", totpSecretKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    )
    private static final class Config {
    }

    @SecurityConfig(
        baseURL = "https://example.com", accountDeletionPage = "/user/delete", emailChangePage = "/user/email", emailChangeUndoGracePeriod = "0"
    )
    private static final class NoGracePeriod {
    }

    @SecurityConfig(baseURL = "https://example.com", accountDeletionPage = "/user/delete", clientRateLimit = CLIENT_RATE_LIMIT, linkRateLimit = "0")
    private static final class ClientRateLimit {
    }

    private record User(String getEmail, boolean isEmailVerified, String getPasswordHash, String getTotpSecret) implements SecurityUser {

        @Override
        public String getCallerUniqueId() {
            return ID;
        }

        @Override
        public Set<String> getCallerGroups() {
            return Set.of();
        }

    }

    private record Token(SecurityUser getUser, SecurityTokenType type, Instant getExpires, String getEmail) implements SecurityToken<SecurityUser> {
    }

    private final Map<String, Object> application = new HashMap<>();
    private final Map<String, Object> attributes = new HashMap<>();
    private final Map<String, Object> sessionAttributes = new HashMap<>();
    private final Map<String, Token> tokens = new HashMap<>();
    private final List<String> links = new ArrayList<>();
    private User user = new User(EMAIL, true, PASSWORD, null);
    private String remoteUser = ID;
    private Cookie rememberMeCookie;
    private boolean deleted;
    private boolean userStoreFailing;
    private boolean tokenStoreFailing;
    private SecuritySettings settings;
    private SecurityAuthenticator authenticator;

    private final ServletContext context = stub(ServletContext.class, (method, args) -> switch (method) {
        case "getAttribute" -> application.get(args[0]);
        case "setAttribute" -> application.put((String) args[0], args[1]);
        case "removeAttribute" -> application.remove(args[0]);
        case "getInitParameter" -> null;
        case "getContextPath" -> "";
        default -> throw new UnsupportedOperationException(method);
    });

    private final HttpSession session = stub(HttpSession.class, (method, args) -> switch (method) {
        case "getAttribute" -> sessionAttributes.get(args[0]);
        case "setAttribute" -> sessionAttributes.put((String) args[0], args[1]);
        case "removeAttribute" -> sessionAttributes.remove(args[0]);
        case "getId" -> "session";
        case "invalidate" -> {
            sessionAttributes.clear();
            yield null;
        }
        default -> throw new UnsupportedOperationException(method);
    });

    private final HttpServletRequest request = stub(HttpServletRequest.class, (method, args) -> switch (method) {
        case "getServletContext" -> context;
        case "getRemoteAddr" -> "203.0.113.7";
        case "getSession" -> session;
        case "getRequestedSessionId", "getPathInfo", "getQueryString", "changeSessionId" -> null;
        case "getServletPath" -> "/account";
        case "getContextPath" -> "";
        case "getMethod" -> "POST";
        case "getDispatcherType" -> DispatcherType.REQUEST;
        case "isSecure" -> true;
        case "getCookies" -> rememberMeCookie == null ? null : new Cookie[] { rememberMeCookie };
        case "getRemoteUser" -> remoteUser;
        case "logout" -> {
            remoteUser = null;
            yield null;
        }
        case "getAttribute" -> attributes.get(args[0]);
        case "setAttribute" -> attributes.put((String) args[0], args[1]);
        case "removeAttribute" -> attributes.remove(args[0]);
        default -> throw new UnsupportedOperationException(method);
    });

    private final HttpServletResponse response = stub(HttpServletResponse.class, (method, args) -> method.startsWith("is") ? false : null);

    private final SecurityUserStore<SecurityUser> userStore = stub(SecurityUserStore.class, (method, args) -> switch (method) {
        case "findByCallerUniqueId" -> deleted ? Optional.empty() : Optional.of(user);
        case "isEmailInUse" -> user.getEmail().equals(args[0]);
        case "updateEmail" -> {
            user = new User((String) args[1], true, user.getPasswordHash(), user.getTotpSecret());
            yield true;
        }
        case "deleteUser" -> {
            if (userStoreFailing) {
                throw new IllegalStateException(method);
            }

            deleted = true;
            tokens.clear();
            yield null;
        }
        default -> throw new UnsupportedOperationException(method);
    });

    private final SecurityTokenStore<SecurityUser> tokenStore = new SecurityTokenStore<>() {

        @Override
        public void persist(SecurityUser owner, String hash, SecurityTokenType type, Instant expires) {
            persist(owner, hash, type, expires, null);
        }

        @Override
        public void persist(SecurityUser owner, String hash, SecurityTokenType type, Instant expires, String email) {
            tokens.put(hash, new Token(owner, type, expires, email));
        }

        @Override
        public Optional<? extends SecurityToken<SecurityUser>> find(String hash, SecurityTokenType type) {
            return Optional.ofNullable(tokens.get(hash)).filter(token -> token.type() == type)
                .map(token -> new Token(user, type, token.getExpires(), token.getEmail()));
        }

        @Override
        public boolean update(String hash, SecurityTokenType type, Instant expires) {
            if (tokenStoreFailing) {
                throw new IllegalStateException("update");
            }

            return tokens.computeIfPresent(hash, (key, token) -> new Token(user, type, expires, token.getEmail())) != null;
        }

        @Override
        public boolean delete(String hash) {
            return tokens.remove(hash) != null;
        }

        @Override
        public void deleteStale(SecurityUser owner, SecurityTokenType type) {
            tokens.values().removeIf(token -> token.type() == type);
        }

        @Override
        public void deleteOthers(SecurityUser owner, SecurityTokenType type, String hash) {
            throw new UnsupportedOperationException();
        }

    };

    private final SecurityMailer<SecurityUser> mailer = stub(SecurityMailer.class, (method, args) -> {
        if (args[args.length - 1] instanceof URI link) {
            links.add(link.getQuery().substring("token=".length()));
        }

        return null;
    });

    @AfterEach
    void unregister() {
        settings.unregister();
    }

    @Test
    void userWithPasswordNeedsIt() {
        logIn(Config.class);
        assertFalse(request("wrong", null));
        assertFalse(request(null, null));
        assertEquals(List.of(), links);
        assertTrue(request(PASSWORD, null));
        assertEquals(1, links.size());
    }

    @Test
    void userWithoutPasswordNeedsCodeWithMfa() {
        user = new User(EMAIL, true, null, "secret");
        logIn(Config.class);
        tokens.put(Tokens.hash(MfaCodes.normalize(CODE)), new Token(user, SecurityTokenType.RECOVERY_CODE, expires(), null));
        assertFalse(request(null, null));
        assertFalse(request(null, "wrong"));
        assertEquals(List.of(), links);
        assertTrue(request(null, CODE));
        assertEquals(1, links.size());
    }

    @Test
    void userWithoutPasswordGetsNoLinkOnceSessionIsLoggedOut() {
        user = new User(EMAIL, true, null, null);
        logIn(Config.class);
        sessionAttributes.clear();
        assertFalse(request(null, null));
        assertEquals(List.of(), links);
    }

    @Test
    void clientRateLimitCountsUserWithoutPassword() {
        user = new User(EMAIL, true, null, null);
        logIn(ClientRateLimit.class);

        for (var i = 0; i < ALLOWED_REQUESTS; i++) {
            assertTrue(request(null, null));
        }

        assertTrue(handle(() -> !authenticator.sendAccountDeletion(null) && authenticator.isRateLimited()));
        assertEquals(ALLOWED_REQUESTS, links.size());
    }

    @Test
    void nobodyLoggedInGetsNoLink() {
        logIn(Config.class);
        remoteUser = null;
        assertThrows(IllegalStateException.class, () -> request(PASSWORD, null));
        assertEquals(List.of(), links);
    }

    @Test
    void emailChangeDelaysLink() {
        logIn(Config.class);
        changeEmail();
        assertFalse(request(PASSWORD, null));
        assertEquals(List.of(), links);
    }

    @Test
    void emailChangeWithoutUndoDoesNotDelayLink() {
        logIn(NoGracePeriod.class);
        changeEmail();
        assertTrue(request(PASSWORD, null));
        assertTrue(delete(links.get(0)));
        assertTrue(deleted);
    }

    @Test
    void changeOfUnverifiedEmailDoesNotDelayLink() {
        user = new User(EMAIL, false, PASSWORD, null);
        logIn(Config.class);
        changeEmail();
        assertTrue(request(PASSWORD, null));
        assertEquals(1, links.size());
    }

    @Test
    void failingDeletionKeepsUserLoggedInAndLinkUsable() {
        logIn(Config.class);
        assertTrue(request(PASSWORD, null));
        var token = links.get(0);
        userStoreFailing = true;
        assertThrows(IllegalStateException.class, () -> delete(token));
        assertEquals(ID, remoteUser);
        assertTrue(handle(() -> authenticator.isAccountDeletable(token)));
        userStoreFailing = false;
        assertTrue(delete(token));
        assertEquals(null, remoteUser);
    }

    @Test
    void failingLogoutStillTellsAccountIsDeleted() {
        logIn(Config.class);
        assertTrue(request(PASSWORD, null));
        rememberMeCookie = new Cookie("__Host-JREMEMBERMEID", REMEMBER_ME);
        tokenStoreFailing = true;
        assertEquals("Your account is deleted.", handle(() -> {
            assertTrue(authenticator.deleteAccount(links.get(0)));
            return authenticator.getLastMessage().orElseThrow().getText();
        }));
        assertTrue(deleted);
        assertEquals(null, remoteUser);
        assertEquals(Map.of(), sessionAttributes);
    }

    @Test
    void facadeLooksUpMissingTokenAfterAnotherOne() {
        logIn(Config.class);
        assertTrue(request(PASSWORD, null));
        var facade = new SecurityFacade();
        inject(facade, "authenticator", authenticator);
        assertEquals(
            List.of(true, false, false), handle(
                () -> List.of(
                    facade.isAccountDeletable(links.get(0)), facade.isAccountDeletable("unknown"), facade.isAccountDeletable(null)
                )
            )
        );
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static Instant expires() {
        return Instant.now().plusSeconds(VALIDITY);
    }

    private void logIn(Class<?> config) {
        settings = SecuritySettings.register(context, config.getAnnotation(SecurityConfig.class));
        authenticator = authenticator();
        sessionAttributes.put(
            SessionLoginInterceptor.class.getName(),
            new SessionLoginInterceptor.Login(ID, Set.of(), SessionLoginInterceptor.stampOf(user), null, false, Instant.now(), null)
        );
    }

    private boolean request(String password, String code) {
        return handle(() -> authenticator.sendAccountDeletion(password, code));
    }

    private boolean delete(String token) {
        return handle(() -> authenticator.deleteAccount(token));
    }

    private void changeEmail() {
        assertTrue(handle(() -> authenticator.sendEmailChange(PASSWORD, NEW_EMAIL)));
        assertTrue(handle(() -> authenticator.changeEmail(links.get(0))));
        assertEquals(NEW_EMAIL, user.getEmail());
        links.clear();
    }

    /**
     * Runs the given action in a new request of the session.
     */
    private <R> R handle(Supplier<R> action) {
        attributes.clear();
        SessionLoginInterceptor.markBySession(request);
        var results = new ArrayList<R>();

        try {
            new CurrentExchange(true).doFilter(request, response, (req, res) -> results.add(action.get()));
        }
        catch (IOException | ServletException e) {
            throw new IllegalStateException(e);
        }

        return results.get(0);
    }

    private SecurityAuthenticator authenticator() {
        var tokenStores = new TokenStores();
        inject(tokenStores, "tokenStore", new FirstUse<>(() -> Optional.of(tokenStore)));
        var userStores = new UserStores();
        inject(userStores, "tokenStores", tokenStores);
        inject(userStores, "userStore", new FirstUse<>(() -> userStore));
        var rateLimits = new RateLimits();
        var rateLimiter = new MemoryRateLimiter(100);
        inject(rateLimits, "rateLimiter", new FirstUse<>(() -> rateLimiter));
        var passwordHashing = new PasswordHashing();
        passwordHashing.init(new SecurityPasswordHasher() {

            @Override
            public String hash(String password) {
                return password;
            }

            @Override
            public boolean verify(String password, String hash) {
                return hash.equals(password);
            }

            @Override
            public boolean needsRehash(String hash) {
                return false;
            }

        }, List.of());
        var passwordChanger = new PasswordChanger();
        injectAll(passwordChanger, Map.of("userStores", userStores, "tokenStores", tokenStores, "passwordHashing", passwordHashing, "rateLimits", rateLimits));
        var mfa = new Mfa();
        injectAll(mfa, Map.of("userStores", userStores, "tokenStores", tokenStores, "passwordChanger", passwordChanger, "rateLimits", rateLimits));
        var rememberMeStore = new RememberMeStore();
        injectAll(rememberMeStore, Map.of("tokenStores", tokenStores, "userStores", userStores, "request", request));
        var logins = new Logins();
        injectAll(logins, Map.of("userStores", userStores, "rememberMeStore", rememberMeStore, "mfa", mfa));
        var created = new SecurityAuthenticator();
        injectAll(
            created, Map.of(
                "logins", logins, "userStores", userStores, "rememberMeStore", rememberMeStore, "tokenStores", tokenStores, "tokenLinks",
                tokenLinks(tokenStores, userStores, rateLimits, passwordHashing), "passwordChanger", passwordChanger, "rateLimits", rateLimits, "mfa", mfa
            )
        );
        return created;
    }

    private TokenLinks tokenLinks(TokenStores tokenStores, UserStores userStores, RateLimits rateLimits, PasswordHashing passwordHashing) {
        var bean = stub(Bean.class, (method, args) -> ApplicationScoped.class);
        var handle = stub(Instance.Handle.class, (method, args) -> "get".equals(method) ? mailer : bean);
        var tokenLinks = new TokenLinks();
        injectAll(
            tokenLinks, Map.of(
                "tokenStores", tokenStores, "userStores", userStores, "rateLimits", rateLimits, "passwordHashing", passwordHashing, "externalLogins",
                new ExternalLogins(), "mailers", stub(Instance.class, (method, args) -> "getHandle".equals(method) ? handle : false), "executor",
                new BackgroundExecutor() {

                    @Override
                    void requireAvailable() {
                        // The executor below is always there.
                    }

                    @Override
                    public void execute(Runnable task) {
                        task.run();
                    }

                }
            )
        );
        return tokenLinks;
    }

    private static void injectAll(Object bean, Map<String, Object> values) {
        values.forEach((field, value) -> inject(bean, field, value));
    }

}
