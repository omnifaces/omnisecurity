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
import static org.omnifaces.security.SecurityOAuthProviderType.GOOGLE;
import static org.omnifaces.security.internal.Stubs.stub;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeoutException;

import jakarta.faces.context.ExternalContext;
import jakarta.faces.context.ExternalContextWrapper;
import jakarta.faces.context.FacesContext;
import jakarta.faces.context.FacesContextWrapper;
import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.security.enterprise.credential.Credential;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityLoginChange;
import org.omnifaces.security.SecurityOAuthProvider;
import org.omnifaces.security.SecurityOAuthUser;
import org.omnifaces.security.SecurityProviderStatus;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

/**
 * A callback of a provider ends with a status, and redirects, also when a store or the user finder of the application fails by an undeclared checked exception.
 */
class ProviderLoginsTest {

    private static final String PROVIDER = "google";
    private static final String ALICE = "alice";
    private static final String ACCOUNT_PAGE = "/account.xhtml";
    private static final SecurityOAuthUser LOGIN = new SecurityOAuthUser("1", "alice@example.com", true);

    private final Map<String, Object> application = new HashMap<>();
    private final Map<String, Object> attributes = new HashMap<>();
    private final Map<String, Object> sessionAttributes = new HashMap<>();
    private final Map<String, String> parameters = new HashMap<>();
    private final ProviderLogins providerLogins = new ProviderLogins();
    private final UserStores userStores = new UserStores();
    private SecuritySettings settings;
    private boolean finderFails;
    private boolean created;
    private Optional<SecurityUser> linked = Optional.empty();
    private String redirect;

    private final ServletContext context = stub(ServletContext.class, (method, args) -> switch (method) {
        case "getAttribute" -> application.get(args[0]);
        case "setAttribute" -> application.put((String) args[0], args[1]);
        default -> throw new UnsupportedOperationException(method);
    });

    private final HttpSession session = stub(HttpSession.class, (method, args) -> switch (method) {
        case "getAttribute" -> sessionAttributes.get(args[0]);
        case "setAttribute" -> sessionAttributes.put((String) args[0], args[1]);
        case "removeAttribute" -> sessionAttributes.remove(args[0]);
        default -> throw new UnsupportedOperationException(method);
    });

    private final HttpServletRequest request = stub(HttpServletRequest.class, (method, args) -> switch (method) {
        case "getServletContext" -> context;
        case "getSession" -> session;
        case "getRequestedSessionId" -> null;
        case "getContextPath" -> "";
        case "getRemoteUser" -> ALICE;
        case "getParameter" -> parameters.get(args[0]);
        case "getAttribute" -> attributes.get(args[0]);
        case "setAttribute" -> attributes.put((String) args[0], args[1]);
        default -> throw new UnsupportedOperationException(method);
    });

    private final HttpServletResponse response = stub(HttpServletResponse.class);

    /**
     * The Faces context of the current thread: without one, the Faces API looks for an implementation, which the unit tests do not have.
     */
    private class Faces extends FacesContextWrapper {

        Faces() {
            super(null);
        }

        @Override
        public ExternalContext getExternalContext() {
            return new ExternalContextWrapper(null) {

                @Override
                public void redirect(String url) {
                    redirect = url;
                }

            };
        }

        static void setCurrent(FacesContext context) {
            setCurrentInstance(context);
        }

    }

    @SecurityConfig(
        baseURL = "https://example.com", loginPage = "/login.xhtml", oauthProviders = @SecurityOAuthProvider(
            type = GOOGLE, clientId = "id", clientSecret = "secret"
        )
    )
    private static final class Config {
    }

    @BeforeEach
    void setUp() {
        settings = SecuritySettings.register(context, Config.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        Faces.setCurrent(new Faces());
        var tokenStores = new TokenStores();
        Stubs.inject(tokenStores, "tokenStore", new FirstUse<>(Optional::empty));
        Stubs.inject(userStores, "tokenStores", tokenStores);
        Stubs.inject(userStores, "userStore", new FirstUse<>(UncommittableUserStore::new));
        Stubs.inject(providerLogins, "userStores", userStores);
        Stubs.inject(providerLogins, "client", new ProviderClient() {

            @Override
            SecurityOAuthUser findUser(Provider provider, String redirectURI, String code, String verifier) {
                if (finderFails) {
                    Stubs.<RuntimeException>throwUndeclared(new TimeoutException());
                }

                return LOGIN;
            }

        });
        Stubs.inject(providerLogins, "rateLimits", new RateLimits() {

            @Override
            public boolean allowsClient(HttpServletRequest request) {
                return true;
            }

        });
        Stubs.inject(providerLogins, "tokenLinks", new TokenLinks() {

            @Override
            public void sendChangeNotice(SecurityUser user, SecurityLoginChange change) {
                // Not under test here.
            }

        });
        Stubs.inject(providerLogins, "externalLogins", new ExternalLogins() {

            @Override
            Optional<SecurityUser> find(String provider, String subject) {
                return linked;
            }

            @Override
            Optional<SecurityUser> createUser(String provider, SecurityOAuthUser login) {
                created = true;
                return Optional.empty();
            }

            @Override
            Outcome link(SecurityUser user, String provider, String subject) {
                return Outcome.LINKED;
            }

        });
    }

    @AfterEach
    void tearDown() {
        Faces.setCurrent(null);
        settings.unregister();
    }

    @Test
    void failingStoreFailsLogin() throws Exception {
        finish(PendingAuthorization.ofLogin(request, PROVIDER, false));
        assertOutcome(SecurityProviderStatus.LOGIN_FAILED, "/login.xhtml");
    }

    @Test
    void failingUserFinderFailsLogin() throws Exception {
        finderFails = true;
        finish(PendingAuthorization.ofLogin(request, PROVIDER, false));
        assertOutcome(SecurityProviderStatus.LOGIN_FAILED, "/login.xhtml");
    }

    @Test
    void failingStoreFailsLink() throws Exception {
        finish(PendingAuthorization.ofLink(PROVIDER, alice(null), ACCOUNT_PAGE));
        assertOutcome(SecurityProviderStatus.LINK_FAILED, ACCOUNT_PAGE);
    }

    @Test
    @SuppressWarnings("unchecked")
    void linkFailsWhenPasswordChangedSinceItsStart() throws Exception {
        for (var passwordHash : List.of("old", "new")) {
            SecurityUserStore<SecurityUser> store = stub(SecurityUserStore.class, (method, args) -> Optional.of(alice(passwordHash)));
            Stubs.inject(userStores, "userStore", new FirstUse<>(() -> store));
            finish(PendingAuthorization.ofLink(PROVIDER, alice("old"), ACCOUNT_PAGE));
            assertOutcome("old".equals(passwordHash) ? SecurityProviderStatus.LINKED : SecurityProviderStatus.LINK_FAILED, ACCOUNT_PAGE);
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void onlyEmailWhichIsNotInUseSignsUp() throws Exception {
        for (var inUse : List.of(true, false)) {
            SecurityUserStore<SecurityUser> store = stub(SecurityUserStore.class, (method, args) -> switch (method) {
                case "findByEmail" -> Optional.empty();
                case "isEmailInUse" -> inUse;
                default -> throw new UnsupportedOperationException(method);
            });
            Stubs.inject(userStores, "userStore", new FirstUse<>(() -> store));
            finish(PendingAuthorization.ofLogin(request, PROVIDER, false));
            assertOutcome(SecurityProviderStatus.NOT_LINKED, "/login.xhtml");
            assertEquals(!inUse, created);
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void userWhomAnotherRequestSignsUpMeanwhileLogsIn() throws Exception {
        var alice = alice(null);
        var loggedIn = new ArrayList<Credential>();
        SecurityUserStore<SecurityUser> store = stub(SecurityUserStore.class, (method, args) -> switch (method) {
            case "findByEmail" -> Optional.empty();
            case "isEmailInUse" -> {
                linked = Optional.of(alice);
                yield true;
            }
            default -> throw new UnsupportedOperationException(method);
        });
        Stubs.inject(userStores, "userStore", new FirstUse<>(() -> store));
        Stubs.inject(providerLogins, "logins", new Logins() {

            @Override
            public AuthenticationStatus login(Credential credential, boolean rememberMe) {
                loggedIn.add(credential);
                return AuthenticationStatus.SEND_FAILURE;
            }

            @Override
            public boolean redirectAfter(AuthenticationStatus status) {
                return true;
            }

        });
        finish(PendingAuthorization.ofLogin(request, PROVIDER, false));
        assertEquals(1, loggedIn.size());
        assertFalse(created);
    }

    private static SecurityUser alice(String passwordHash) {
        return stub(SecurityUser.class, (method, args) -> switch (method) {
            case "getCallerUniqueId" -> ALICE;
            case "getPasswordHash" -> passwordHash;
            case "isEmailVerified" -> true;
            default -> null;
        });
    }

    private void finish(PendingAuthorization pending) throws Exception {
        sessionAttributes.put(PendingAuthorization.class.getName() + ".state", pending);
        parameters.putAll(Map.of("state", "state", "code", "code"));
        new CurrentExchange(true).doFilter(request, response, (current, answer) -> providerLogins.finish(request, response, PROVIDER));
    }

    private void assertOutcome(SecurityProviderStatus status, String url) {
        assertEquals(Optional.of(status), ProviderOutcome.consume(request));
        assertEquals(url, redirect);
    }

}
