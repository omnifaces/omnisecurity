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
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Predicate;
import java.util.logging.Logger;
import java.util.stream.Stream;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.context.Dependent;
import jakarta.enterprise.inject.Instance;
import jakarta.enterprise.inject.UnsatisfiedResolutionException;
import jakarta.inject.Inject;
import jakarta.servlet.http.HttpServletRequest;

import org.omnifaces.security.SecurityMailer;
import org.omnifaces.security.SecurityToken;
import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

/**
 * Creates, sends and verifies links with a one-time token by the {@link SecurityTokenStore} of the application, of each {@link LinkKind}. The link holds the
 * token; the store holds only its hash.
 */
@ApplicationScoped
public class TokenLinks {

    private static final Logger logger = Logger.getLogger(TokenLinks.class.getName());

    private static final String GET = "GET";
    private static final String MISSING_MAILER = "Sending links needs a CDI bean which implements SecurityMailer.";
    private static final String AMBIGUOUS_MAILER = "Sending links needs one CDI bean which implements SecurityMailer, not more.";
    private static final String SEND_FAILED = "Sending a link failed: ";
    private static final char ENCODED = '%';
    private static final String FOLDER_END = "/";
    private static final List<LinkKind> MAGIC_LINK_FIRST = Stream
        .concat(Stream.of(LinkKind.MAGIC_LINK), Arrays.stream(LinkKind.values()).filter(kind -> kind != LinkKind.MAGIC_LINK))
        .toList();

    @Inject
    private TokenStores tokenStores;

    @Inject
    private UserStores userStores;

    @Inject
    private Instance<SecurityMailer<?>> mailers;

    @Inject
    private BackgroundExecutor executor;

    @Inject
    private PasswordHashing passwordHashing;

    @Inject
    private RateLimits rateLimits;

    @Inject
    private ExternalLogins externalLogins;

    private record Link(SecurityUser user, URI uri) {
    }

    /**
     * The link which a request opens.
     *
     * @param kind The kind of link.
     * @param token The token of the link, which may be used or expired.
     */
    record Opened(LinkKind kind, String token) {
    }

    /**
     * The settings of a link, evaluated on the thread which asks for it, which may differ from the thread which creates it.
     */
    private record Settings(String prefix, Duration maxAge, boolean emailVerificationRequired, Optional<SecuritySettings.RateLimit> rateLimit) {

        static Settings of(LinkKind kind) {
            var settings = SecuritySettings.current();
            return new Settings(
                settings.getLinkPrefix(kind), settings.getLinkMaxAge(kind), kind.needsVerifiedEmail() && settings.isEmailVerificationRequired(),
                settings.getLinkRateLimit()
            );
        }

    }

    @SuppressWarnings({ "unchecked", "rawtypes" })
    private Instance.Handle<SecurityMailer<SecurityUser>> mailer() {
        requireMailer();
        return (Instance.Handle) mailers.getHandle();
    }

    private void requireMailer() {
        if (mailers.isUnsatisfied()) {
            throw new IllegalStateException(MISSING_MAILER);
        }

        if (mailers.isAmbiguous()) {
            throw new IllegalStateException(AMBIGUOUS_MAILER);
        }
    }

    /**
     * Returns whether the application has a {@link SecurityMailer}, without which no link can be sent.
     */
    boolean canSend() {
        return !mailers.isUnsatisfied();
    }

    /**
     * Checks that links of the given kind can be sent, before the caller changes anything.
     *
     * @throws IllegalStateException When the link settings are invalid, the application has no {@link SecurityTokenStore} or not one {@link SecurityMailer},
     * the server offers no managed executor, or the current thread is no thread of the application.
     * @throws UnsatisfiedResolutionException When the application has no {@link SecurityUserStore}.
     */
    void requireSendable(LinkKind kind) {
        userStores.get();
        rateLimits.linkSendOfUser(Settings.of(kind).rateLimit());
        tokenStores.get();
        requireMailer();
        executor.requireAvailable();
    }

    /**
     * Counts the sending of a link to the given email, and returns whether the rate limits let it through, see
     * {@link RateLimits#allowsLinkSend(Optional, String)}. Follow it by {@link #sendCounted(LinkKind, String)}.
     */
    boolean allowsSend(String email) {
        return rateLimits.allowsLinkSend(SecuritySettings.current().getLinkRateLimit(), email);
    }

    private Optional<Link> create(
        LinkKind kind, Settings settings, SecurityTokenStore<SecurityUser> tokenStore, String email, Predicate<SecurityUser> allowed
    )
    {
        var user = email == null ? Optional.<SecurityUser>empty() : userStores.findByEmail(email);
        user = user.filter(found -> kind.isFor(found, settings.emailVerificationRequired())).filter(allowed);

        if (user.isEmpty()) {
            return Optional.empty();
        }

        var token = Tokens.generateFor(user.get().getEmail());
        tokenStore.deleteStale(user.get(), kind.tokenType());
        tokenStore.persist(user.get(), Tokens.hash(token), kind.tokenType(), Instant.now().plus(settings.maxAge()));
        return Optional.of(new Link(user.get(), URI.create(settings.prefix() + token)));
    }

    /**
     * Creates a link of the given kind for the user with the given email, and stores its token. It replaces the earlier link of that kind of the user. It is
     * created only for a user for whom {@link LinkKind#isFor(SecurityUser, boolean)} returns {@code true}.
     *
     * @param kind The kind of link.
     * @param email The email, in any case and with any surrounding whitespace.
     * @return The absolute link, or empty when no user has the given email, or the link is not for the user.
     * @throws IllegalStateException When the link settings are invalid, or the current thread is no thread of the application.
     */
    public Optional<URI> create(LinkKind kind, String email) {
        return create(kind, Settings.of(kind), tokenStores.get(), email, user -> true).map(Link::uri);
    }

    /**
     * Sends a link of the given kind to the user with the given email by the {@link SecurityMailer} of the application, in the background, see
     * {@link #create(LinkKind, String)}. It evaluates the settings and checks the beans on the current thread, and does nothing more there. In the background,
     * it does nothing when no link is created, and logs a warning when creating or mailing fails, with only the type of the exception, which may name the
     * email; the exception itself is logged at {@code FINE}. The same goes when the executor rejects the task. It does nothing when a rate limit refuses it,
     * see {@link RateLimits#allowsLinkSend(Optional, String)}, and in the background it creates no link when the limit per email of the found user refuses it,
     * see {@link RateLimits#linkSendOfUser(Optional)}.
     *
     * @param kind The kind of link.
     * @param email The email, in any case and with any surrounding whitespace.
     * @return {@code false} when a rate limit refuses it; else {@code true}, also when no link is created or mailing fails.
     * @throws IllegalStateException When the link settings are invalid, the application has not one {@link SecurityMailer}, the server offers no managed
     * executor, or the current thread is no thread of the application.
     */
    public boolean send(LinkKind kind, String email) {
        return send(kind, email, user -> true);
    }

    /**
     * Sends a link as {@link #send(LinkKind, String)} does, but only to a user whom the given predicate allows. It returns the same for any other user, so the
     * outcome does not tell whether the email is registered.
     */
    boolean send(LinkKind kind, String email, Predicate<SecurityUser> allowed) {
        var settings = Settings.of(kind);
        var tokenStore = tokenStores.get();

        if (!rateLimits.allowsLinkSend(settings.rateLimit(), email)) {
            return false;
        }

        sendCounted(kind, settings, tokenStore, email, allowed);
        return true;
    }

    /**
     * Sends a link as {@link #send(LinkKind, String)} does, after {@link #allowsSend(String)} counted it.
     */
    void sendCounted(LinkKind kind, String email) {
        sendCounted(kind, Settings.of(kind), tokenStores.get(), email, user -> true);
    }

    private void sendCounted(
        LinkKind kind, Settings settings, SecurityTokenStore<SecurityUser> tokenStore, String email, Predicate<SecurityUser> allowed
    )
    {
        var allowsUser = rateLimits.linkSendOfUser(settings.rateLimit());
        var mailer = mailer();

        try {
            executor.execute(() -> {
                try {
                    create(kind, settings, tokenStore, email, allowed.and(user -> allowsUser.test(user.getEmail())))
                        .ifPresent(link -> kind.mail(mailer.get(), link.user(), link.uri()));
                }
                catch (Exception e) { // An interceptor of the application may rethrow a checked exception without declaring it.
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
     * Returns the user of the given token of a link of the given kind, when it is valid, without using it up.
     *
     * @param kind The kind of link.
     * @param token The token of the link.
     * @return The user, if the token is valid.
     */
    public Optional<SecurityUser> find(LinkKind kind, String token) {
        if (isEmpty(token)) {
            return Optional.empty();
        }

        return tokenStores.find().flatMap(tokenStore -> find(tokenStore, kind, token));
    }

    /**
     * Returns whether the given token of a link of the given kind logs in now, without using it up: it is valid, and its user may log in, see
     * {@link UnverifiedLogin#refuses(HttpServletRequest, LinkKind, SecurityUser)}. A caller checks it before a login by the link, which logs out first.
     *
     * @param kind The kind of link.
     * @param token The token of the link.
     * @return Whether the given token logs in now.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public boolean canLogIn(LinkKind kind, String token) {
        var request = CurrentExchange.request();
        return find(kind, token).filter(user -> !UnverifiedLogin.refuses(request, kind, user)).isPresent();
    }

    /**
     * Returns whether the use of a link of the given kind logs in, see {@link SecuritySettings#isLinkAutoLogin(LinkKind)}, by the settings of the application
     * of the current thread.
     *
     * @param kind The kind of link.
     * @return Whether the use of a link of the given kind logs in.
     * @throws IllegalStateException When the setting is invalid, or the current thread is no thread of the application.
     */
    public boolean logsIn(LinkKind kind) {
        return SecuritySettings.current().isLinkAutoLogin(kind);
    }

    /**
     * Returns the user of the given token of a link of the given kind by the {@link SecurityTokenStore} of the application, and deletes the token, when it is
     * valid, see {@link #verify(LinkKind.Use, LinkKind, String)}.
     *
     * @param kind The kind of link.
     * @param token The token of the link.
     * @param password The new password as the user typed it, for {@link LinkKind#PASSWORD_RESET}; it is hashed only when the token is valid.
     * @return The user, if the token is valid; after a password reset, as stored now.
     */
    public Optional<SecurityUser> verify(LinkKind kind, String token, String password) {
        var verified = tokenStores.find()
            .flatMap(
                tokenStore -> verify(
                    new LinkKind.Use(userStores.get(), tokenStore, () -> passwordHashing.hash(password), externalLogins::unlinkAll), kind, token
                )
            );
        return kind == LinkKind.PASSWORD_RESET ? verified.map(user -> userStores.get().findByCallerUniqueId(user.getCallerUniqueId()).orElse(user)) : verified;
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns the link which the given request opens: a GET request of the page of a link kind with a token, in an application which
     * {@link SecuritySettings#hasLinks()}. When kinds have the same page, its kind is {@link LinkKind#MAGIC_LINK}, whose page may log in by itself, else the
     * first of the others. It compares the decoded path of the request, and also the requested one, for a page which is a folder with a welcome file, with or
     * without a slash at its end; and it reads the decoded parameter. It checks the method and the query string first, so that another request does not
     * evaluate the pages, and only a request of such a page has its parameters parsed.
     *
     * @param request The request.
     * @return The link which the given request opens, if any.
     */
    static Optional<Opened> findOpened(HttpServletRequest request) {
        var query = request.getQueryString();

        if (!GET.equals(request.getMethod()) || query == null) {
            return Optional.empty();
        }

        var settings = SecuritySettings.of(request.getServletContext());

        if (!settings.hasLinks()) {
            return Optional.empty();
        }

        var parameter = settings.getTokenParameter();

        if (!query.contains(parameter) && query.indexOf(ENCODED) < 0) {
            return Optional.empty();
        }

        var path = SavedRequest.pathOf(request);
        var requestedFolder = SavedRequest.requestedPathOf(request).map(TokenLinks::folderOf);

        for (var kind : MAGIC_LINK_FIRST) {
            var linkPath = settings.getLinkPath(kind);

            if (path.equals(linkPath) || requestedFolder.filter(folderOf(linkPath)::equals).isPresent()) {
                return Optional.ofNullable(request.getParameter(parameter)).map(token -> new Opened(kind, token));
            }
        }

        return Optional.empty();
    }

    /**
     * Returns the user of the given token of a link of the given kind by the given token store, and deletes the token, when it is valid. A token which was
     * generated for an earlier email of the user is invalid, also when the email changes meanwhile. Only the call which deletes the token uses it, so a token
     * which is used twice at the same time works once. Then {@link LinkKind#onVerify(LinkKind.Use, SecurityUser)} runs; when it throws, the token is stored
     * again, with its expiry, so that the link stays usable, and the exception propagates.
     */
    static Optional<SecurityUser> verify(LinkKind.Use use, LinkKind kind, String token) {
        if (isEmpty(token)) {
            return Optional.empty();
        }

        var tokenStore = use.tokenStore();
        var hash = Tokens.hash(token);
        var found = findToken(tokenStore, kind, token);

        if (found.isEmpty() || !tokenStore.delete(hash)) {
            return Optional.empty();
        }

        var user = found.get().getUser();

        try {
            return kind.onVerify(use, user) ? Optional.of(user) : Optional.empty();
        }
        catch (Exception e) { // An interceptor of the application may rethrow a checked exception without declaring it.
            restore(tokenStore, user, hash, kind, found.get().getExpires(), e);
            throw e;
        }
    }

    /**
     * Returns the user of the given token of a link of the given kind by the given token store, when it is valid: stored, and generated for the current email
     * of the user, see {@link Tokens#isFor(String, String)}.
     */
    private static Optional<SecurityUser> find(SecurityTokenStore<SecurityUser> tokenStore, LinkKind kind, String token) {
        return findToken(tokenStore, kind, token).map(SecurityToken::getUser);
    }

    private static Optional<? extends SecurityToken<SecurityUser>> findToken(SecurityTokenStore<SecurityUser> tokenStore, LinkKind kind, String token) {
        return tokenStore.find(Tokens.hash(token), kind.tokenType()).filter(found -> Tokens.isFor(token, found.getUser().getEmail()));
    }

    /**
     * Returns the given path with a slash at its end.
     */
    private static String folderOf(String path) {
        return path.endsWith(FOLDER_END) ? path : path + FOLDER_END;
    }

    /**
     * Stores the given token again after its use failed by the given exception, so that the link stays usable. When that fails too, it adds the failure to the
     * given exception as suppressed.
     */
    private static void restore(
        SecurityTokenStore<SecurityUser> tokenStore, SecurityUser user, String hash, LinkKind kind, Instant expires, Exception failure
    )
    {
        try {
            tokenStore.persist(user, hash, kind.tokenType(), expires);
        }
        catch (Exception e) {
            failure.addSuppressed(e);
        }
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
