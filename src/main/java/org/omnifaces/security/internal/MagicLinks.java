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

import static java.util.logging.Level.FINE;
import static java.util.logging.Level.WARNING;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.RejectedExecutionException;
import java.util.logging.Logger;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.context.Dependent;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.servlet.http.HttpServletRequest;

import org.omnifaces.security.SecurityMailer;
import org.omnifaces.security.SecurityToken;
import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.SecurityUser;

/**
 * Creates, sends and verifies magic links by the {@link SecurityTokenStore} of the application. The link holds the token; the store holds only its hash.
 */
@ApplicationScoped
public class MagicLinks {

    private static final Logger logger = Logger.getLogger(MagicLinks.class.getName());

    private static final String GET = "GET";
    private static final String MISSING_MAILER = "Sending magic links needs a CDI bean which implements SecurityMailer.";
    private static final String AMBIGUOUS_MAILER = "Sending magic links needs one CDI bean which implements SecurityMailer, not more.";
    private static final String SEND_FAILED = "Sending a magic link failed: ";
    private static final char ENCODED = '%';

    @Inject
    private TokenStores tokenStores;

    @Inject
    private UserStores userStores;

    @Inject
    private Instance<SecurityMailer<?>> mailers;

    @Inject
    private BackgroundExecutor executor;

    private record MagicLink(SecurityUser user, URI link) {
    }

    @SuppressWarnings({ "unchecked", "rawtypes" })
    private Instance.Handle<SecurityMailer<SecurityUser>> mailer() {
        if (mailers.isUnsatisfied()) {
            throw new IllegalStateException(MISSING_MAILER);
        }

        if (mailers.isAmbiguous()) {
            throw new IllegalStateException(AMBIGUOUS_MAILER);
        }

        return (Instance.Handle) mailers.getHandle();
    }

    private Optional<MagicLink> create(String prefix, Duration maxAge, SecurityTokenStore<SecurityUser> tokenStore, String email) {
        var user = email == null ? Optional.<SecurityUser>empty() : userStores.findByEmail(email);

        if (user.isEmpty()) {
            return Optional.empty();
        }

        var token = Tokens.generate();
        tokenStore.deleteStale(user.get(), SecurityTokenType.MAGIC_LINK);
        tokenStore.persist(user.get(), Tokens.hash(token), SecurityTokenType.MAGIC_LINK, Instant.now().plus(maxAge));
        return Optional.of(new MagicLink(user.get(), URI.create(prefix + token)));
    }

    /**
     * Creates a magic link for the user with the given email, and stores its token. It replaces the earlier magic link of the user.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @return The absolute link, or empty when no user has the given email.
     * @throws IllegalStateException When the magic link settings are invalid, or the current thread is no thread of the application.
     */
    public Optional<URI> create(String email) {
        var settings = SecuritySettings.current();
        return create(settings.getMagicLinkPrefix(), settings.getMagicLinkMaxAge(), tokenStores.get(), email).map(MagicLink::link);
    }

    /**
     * Sends a magic link to the user with the given email by the {@link SecurityMailer} of the application, in the background, see {@link #create(String)}. It
     * evaluates the settings and checks the beans on the current thread, and does nothing more there. In the background, it does nothing for an unknown email,
     * and logs a warning when creating or mailing fails, with only the type of the exception, which may name the email; the exception itself is logged at
     * {@code FINE}. The same goes when the executor rejects the task.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @throws IllegalStateException When the magic link settings are invalid, the application has not one {@link SecurityMailer}, the server offers no managed
     * executor, or the current thread is no thread of the application.
     */
    public void send(String email) {
        var settings = SecuritySettings.current();
        var prefix = settings.getMagicLinkPrefix();
        var maxAge = settings.getMagicLinkMaxAge();
        var tokenStore = tokenStores.get();
        var mailer = mailer();

        try {
            executor.execute(() -> {
                try {
                    create(prefix, maxAge, tokenStore, email).ifPresent(magicLink -> mailer.get().sendMagicLink(magicLink.user(), magicLink.link()));
                }
                catch (RuntimeException e) {
                    logSendFailure(e);
                }
                finally {
                    release(mailer);
                }
            });
        }
        catch (RejectedExecutionException e) {
            release(mailer);
            logSendFailure(e);
        }
        catch (RuntimeException e) {
            release(mailer);
            throw e;
        }
    }

    /**
     * Returns the user of the given magic link token, when it is valid, without using it up.
     *
     * @param token The token of the magic link.
     * @return The user, if the token is valid.
     */
    public Optional<SecurityUser> find(String token) {
        if (isEmpty(token)) {
            return Optional.empty();
        }

        return tokenStores.find().flatMap(tokenStore -> tokenStore.find(Tokens.hash(token), SecurityTokenType.MAGIC_LINK)).map(SecurityToken::getUser);
    }

    /**
     * Returns the user of the given magic link token by the {@link SecurityTokenStore} of the application, and deletes the token, when it is valid, see
     * {@link #verify(SecurityTokenStore, String)}.
     *
     * @param token The token of the magic link.
     * @return The user, if the token is valid.
     */
    Optional<SecurityUser> verify(String token) {
        return tokenStores.find().flatMap(tokenStore -> verify(tokenStore, token));
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns whether the given request opens a magic link: a GET request of the {@link SecuritySettings#getMagicLinkPage()} with a token, in an application
     * which {@link SecuritySettings#hasMagicLinks()}. It compares the decoded path, and reads the decoded parameter. It checks the method and the query string
     * first, so that another request does not evaluate the page, and only a request of that page has its parameters parsed.
     *
     * @param request The request.
     * @return Whether the given request opens a magic link.
     */
    static boolean isMagicLink(HttpServletRequest request) {
        var query = request.getQueryString();

        if (!GET.equals(request.getMethod()) || query == null) {
            return false;
        }

        var settings = SecuritySettings.of(request.getServletContext());

        if (!settings.hasMagicLinks()) {
            return false;
        }

        var parameter = settings.getMagicLinkParameter();

        if (!query.contains(parameter) && query.indexOf(ENCODED) < 0) {
            return false;
        }

        var path = request.getServletPath() + Objects.toString(request.getPathInfo(), "");
        return path.equals(settings.getMagicLinkPath()) && request.getParameter(parameter) != null;
    }

    /**
     * Returns the user of the given magic link token by the given store, and deletes the token, when it is valid. Only the call which deletes the token gets
     * the user, so a token which is used twice at the same time logs in once.
     */
    static Optional<SecurityUser> verify(SecurityTokenStore<SecurityUser> tokenStore, String token) {
        if (isEmpty(token)) {
            return Optional.empty();
        }

        var hash = Tokens.hash(token);
        return tokenStore.find(hash, SecurityTokenType.MAGIC_LINK).filter(found -> tokenStore.delete(hash)).map(SecurityToken::getUser);
    }

    private static void release(Instance.Handle<?> handle) {
        if (handle.getBean().getScope() == Dependent.class) {
            handle.destroy();
        }
    }

    private static boolean isEmpty(String token) {
        return token == null || token.isEmpty();
    }

    private static void logSendFailure(Exception e) {
        logger.log(WARNING, () -> SEND_FAILED + e.getClass().getName());
        logger.log(FINE, SEND_FAILED, e);
    }

}
