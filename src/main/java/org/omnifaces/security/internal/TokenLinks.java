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
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.logging.Logger;
import java.util.stream.Stream;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.context.Dependent;
import jakarta.enterprise.inject.Instance;
import jakarta.enterprise.inject.UnsatisfiedResolutionException;
import jakarta.inject.Inject;
import jakarta.servlet.http.HttpServletRequest;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityLoginChange;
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
    private static final String MISSING_MAILER = "Mailing needs a CDI bean which implements SecurityMailer.";
    private static final String AMBIGUOUS_MAILER = "Mailing needs one CDI bean which implements SecurityMailer, not more.";
    private static final String SEND_FAILED = "Sending a link failed: ";
    private static final String NOTICE_FAILED = "Mailing the notice of a changed login failed: ";
    private static final String NEW_USER_NOT_FOUND = "The SecurityUserCreator returned true, but SecurityUserStore#isEmailInUse does not find the email which it"
        + " got, so no email verification link is sent. It must store the user with exactly that email, and commit it before it returns.";
    static final Runnable NOTHING = () -> {
    };
    private static final char ENCODED = '%';
    private static final String TOO_SOON_KEY = TokenLinks.class.getName() + ".TOO_SOON";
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

    private record Link(SecurityUser user, URI uri, String hash, String email) {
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
     * @param kind The kind of link.
     * @throws IllegalStateException When the link settings are invalid, the application has no {@link SecurityTokenStore} or not one {@link SecurityMailer},
     * the server offers no managed executor, or the current thread is no thread of the application.
     * @throws UnsatisfiedResolutionException When the application has no {@link SecurityUserStore}.
     */
    public void requireSendable(LinkKind kind) {
        if (kind == LinkKind.EMAIL_CHANGE) {
            SecuritySettings.current().requireEmailChangeUndo();
        }

        userStores.get();
        rateLimits.linkSendOfUser(kind, Settings.of(kind).rateLimit());
        tokenStores.get();
        requireMailer();
        executor.requireAvailable();
    }

    /**
     * Counts the sending of a link of the given kind to the given email, and returns whether the rate limits let it through, see
     * {@link RateLimits#allowsLinkSend(LinkKind, Optional, String)}. Follow it by {@link #sendCounted(LinkKind, String)}.
     */
    boolean allowsSend(LinkKind kind, String email) {
        return rateLimits.allowsLinkSend(kind, SecuritySettings.current().getLinkRateLimit(), email);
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

        return Optional.of(store(kind, settings, tokenStore, user.get(), null));
    }

    /**
     * Creates a link of the given kind for the given user, stores its token instead of its earlier one of that kind, and returns the link. The new email is
     * that of an {@link LinkKind#EMAIL_CHANGE} link, else {@code null}.
     */
    private static Link store(LinkKind kind, Settings settings, SecurityTokenStore<SecurityUser> tokenStore, SecurityUser user, String newEmail) {
        var token = Tokens.generateFor(user.getEmail());
        var hash = Tokens.hash(token);
        tokenStore.deleteStale(user, kind.tokenType());
        persist(tokenStore, user, hash, kind, Instant.now().plus(settings.maxAge()), newEmail);
        return new Link(user, URI.create(settings.prefix() + token), hash, newEmail);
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
     * see {@link RateLimits#allowsLinkSend(LinkKind, Optional, String)}, and in the background it creates no link when the limit per email of the found user
     * refuses it, see {@link RateLimits#linkSendOfUser(LinkKind, Optional)}.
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

        if (!rateLimits.allowsLinkSend(kind, settings.rateLimit(), email)) {
            return false;
        }

        sendCounted(kind, settings, tokenStore, email, allowed, NOTHING);
        return true;
    }

    /**
     * Sends a link as {@link #send(LinkKind, String)} does, after {@link #allowsSend(LinkKind, String)} counted it.
     */
    void sendCounted(LinkKind kind, String email) {
        sendCounted(kind, email, NOTHING);
    }

    /**
     * Sends an email verification link as {@link #sendCounted(LinkKind, String)} does, to the user whom the application just stored with the given normalized
     * email, and logs a warning when it did not.
     */
    void sendToNewUser(String email) {
        sendCounted(LinkKind.EMAIL_VERIFICATION, email, () -> {
            if (!userStores.isEmailInUse(email)) {
                logger.warning(NEW_USER_NOT_FOUND);
            }
        });
    }

    private void sendCounted(LinkKind kind, String email, Runnable onNoLink) {
        sendCounted(kind, Settings.of(kind), tokenStores.get(), email, user -> true, onNoLink);
    }

    private void sendCounted(
        LinkKind kind, Settings settings, SecurityTokenStore<SecurityUser> tokenStore, String email, Predicate<SecurityUser> allowed, Runnable onNoLink
    )
    {
        var allowsUser = rateLimits.linkSendOfUser(kind, settings.rateLimit());
        mail(
            mailer -> create(kind, settings, tokenStore, email, allowed.and(user -> allowsUser.test(user.getEmail())))
                .ifPresentOrElse(link -> kind.mail(mailer.get(), link.user(), link.uri(), link.email()), onNoLink)
        );
    }

    /**
     * Returns whether the given user can change the email now, see {@link SecurityConfig#emailChangeUndoGracePeriod()}.
     *
     * @param user The logged-in user.
     * @return Whether the given user can change the email now.
     */
    public boolean allowsChange(SecurityUser user) {
        return SecuritySettings.current().getEmailChangeUndoGracePeriod().isEmpty() || !emailChanges().isLimited(user);
    }

    /**
     * Returns whether the given user can change the email to the given normalized one now: also within the grace period, when it is the old one. When it
     * returns {@code false}, {@link #isTooSoon()} returns {@code true} in the given request.
     *
     * @param request The request of the logged-in user.
     * @param user The logged-in user.
     * @param newEmail The new email, normalized.
     * @return Whether the given user can change the email to the given one now.
     */
    public boolean allowsChange(HttpServletRequest request, SecurityUser user, String newEmail) {
        return markUnless(allowsChange(user) || emailChanges().isReservedFor(user, newEmail), request);
    }

    /**
     * Returns whether the given user can get an account deletion link now: not as long as the old email can undo an email change, because the link goes to the
     * new one. When it returns {@code false}, {@link #isTooSoon()} returns {@code true} in the given request.
     *
     * @param request The request of the logged-in user.
     * @param user The logged-in user.
     * @return Whether the given user can get an account deletion link now.
     */
    public boolean allowsDeletion(HttpServletRequest request, SecurityUser user) {
        return markUnless(allowsChange(user), request);
    }

    /**
     * Marks the given request for {@link #isTooSoon()} unless allowed, and returns whether it is.
     */
    private static boolean markUnless(boolean allowed, HttpServletRequest request) {
        if (!allowed) {
            request.setAttribute(TOO_SOON_KEY, Boolean.TRUE);
        }

        return allowed;
    }

    private EmailChanges emailChanges() {
        return new EmailChanges(userStores.get(), tokenStores.get());
    }

    /**
     * Mails a link to the given new email, by which the given user changes its email to that one, in the background as {@link #send(LinkKind, String)} does.
     * When another user has the new email, or the password or email of the user changed meanwhile, no link goes out, and the outcome does not tell so. The
     * token is stored before the mail goes out, so that a password reset meanwhile deletes it.
     *
     * @param request The request of the logged-in user.
     * @param user The logged-in user.
     * @param newEmail The new email, normalized and well-formed.
     * @return {@code false} when a rate limit refuses it, see {@link RateLimits#allowsEmailChange(HttpServletRequest, Optional, String, String)}; else
     * {@code true}, also when no link is created or mailing fails.
     * @throws IllegalStateException As {@link #send(LinkKind, String)} throws it, and when {@link SecurityConfig#emailChangePage()} is not set.
     */
    public boolean sendChange(HttpServletRequest request, SecurityUser user, String newEmail) {
        var kind = LinkKind.EMAIL_CHANGE;
        var settings = Settings.of(kind);
        var tokenStore = tokenStores.get();

        if (!rateLimits.allowsEmailChange(request, settings.rateLimit(), user.getEmail(), newEmail)) {
            return false;
        }

        mail(kind, () -> createChange(settings, tokenStore, user, newEmail));
        return true;
    }

    /**
     * Mails a link by which the given user deletes the own account, in the background as {@link #send(LinkKind, String)} does. When the password or email of
     * the user changed meanwhile, no link goes out, and the outcome does not tell so.
     *
     * @param request The request of the logged-in user.
     * @param user The logged-in user.
     * @return {@code false} when a rate limit refuses it, see {@link RateLimits#allowsAccountDeletion(HttpServletRequest, Optional, String)}; else
     * {@code true}, also when no link is created or mailing fails.
     * @throws IllegalStateException As {@link #send(LinkKind, String)} throws it, and when {@link SecurityConfig#accountDeletionPage()} is not set.
     */
    public boolean sendDeletion(HttpServletRequest request, SecurityUser user) {
        var kind = LinkKind.ACCOUNT_DELETION;
        var settings = Settings.of(kind);
        var tokenStore = tokenStores.get();

        if (!rateLimits.allowsAccountDeletion(request, settings.rateLimit(), user.getEmail())) {
            return false;
        }

        mail(kind, () -> createUnlessChanged(kind, settings, tokenStore, user, null));
        return true;
    }

    /**
     * Creates the link by which the given user changes its email to the given new one, see
     * {@link #createUnlessChanged(LinkKind, Settings, SecurityTokenStore, SecurityUser, String)}. It creates none when a user has the new email.
     */
    private Optional<Link> createChange(Settings settings, SecurityTokenStore<SecurityUser> tokenStore, SecurityUser user, String newEmail) {
        var kind = LinkKind.EMAIL_CHANGE;

        if (new EmailChanges(userStores.get(), tokenStore).isInUse(user, newEmail)) {
            tokenStore.deleteStale(user, kind.tokenType());
            return Optional.empty();
        }

        return createUnlessChanged(kind, settings, tokenStore, user, newEmail);
    }

    /**
     * Creates a link of the given kind for the given user, instead of its earlier one, and stores its token, with the given new email, if any. It creates none
     * when the email or password of the user changed since the request: what forgets the links of the user then may have run before the token was stored.
     */
    private Optional<Link> createUnlessChanged(
        LinkKind kind, Settings settings, SecurityTokenStore<SecurityUser> tokenStore, SecurityUser user, String newEmail
    )
    {
        var link = store(kind, settings, tokenStore, user, newEmail);

        if (!isUnchanged(userStores.get(), user)) {
            tokenStore.delete(link.hash());
            return Optional.empty();
        }

        return Optional.of(link);
    }

    /**
     * Creates a link of the given kind by the given supplier, and mails it, if any, in the background.
     */
    private void mail(LinkKind kind, Supplier<Optional<Link>> creator) {
        mail(mailer -> creator.get().ifPresent(link -> kind.mail(mailer.get(), link.user(), link.uri(), link.email())));
    }

    /**
     * Runs the given task with the {@link SecurityMailer} of the application in the background, and logs a warning when it fails or is rejected.
     */
    private void mail(Consumer<Supplier<SecurityMailer<SecurityUser>>> task) {
        mail(SEND_FAILED, task);
    }

    private void mail(String failed, Consumer<Supplier<SecurityMailer<SecurityUser>>> task) {
        var mailer = mailer();

        try {
            executor.execute(() -> {
                try {
                    task.accept(mailer::get);
                }
                catch (Exception e) { // An interceptor of the application may rethrow a checked exception without declaring it.
                    logFailure(failed, e);
                }
                finally {
                    release(mailer);
                }
            });
        }
        catch (RejectedExecutionException e) {
            release(mailer);
            logFailure(failed, e);
        }
        catch (RuntimeException e) {
            release(mailer);
            throw e;
        }
    }

    /**
     * Mails a notice of the given change, which is stored already, to the given user in the background, when the application has a {@link SecurityMailer}. It
     * never throws, because the change stays: a failure is only logged as a warning.
     *
     * @param user The user.
     * @param change What changed in how the user logs in.
     */
    public void sendChangeNotice(SecurityUser user, SecurityLoginChange change) {
        if (!canSend()) {
            return;
        }

        try {
            mail(NOTICE_FAILED, mailer -> mailer.get().sendLoginChangeNotice(user, change));
        }
        catch (RuntimeException e) {
            logger.log(WARNING, NOTICE_FAILED + e.getMessage(), e);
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
        return findToken(kind, token).map(SecurityToken::getUser);
    }

    /**
     * Returns the old email of the given token of a link which undoes an email change, when it is valid, without using it up.
     *
     * @param token The token of the link.
     * @return The old email, if the token is valid.
     */
    public Optional<String> findOldEmail(String token) {
        return findToken(LinkKind.EMAIL_CHANGE_UNDO, token).map(SecurityToken::getEmail);
    }

    /**
     * Returns the new email of the given token of an email change link, when it is valid and of a user whom the given predicate allows, without using it up.
     *
     * @param token The token of the link.
     * @param allowed Whether the user of the token may see and use it.
     * @return The new email, if the token is valid and of such a user.
     */
    public Optional<String> findNewEmail(String token, Predicate<SecurityUser> allowed) {
        return findToken(LinkKind.EMAIL_CHANGE, token).filter(found -> allowed.test(found.getUser())).map(SecurityToken::getEmail);
    }

    private Optional<? extends SecurityToken<SecurityUser>> findToken(LinkKind kind, String token) {
        return isEmpty(token) ? Optional.empty() : tokenStores.find().flatMap(tokenStore -> findToken(tokenStore, kind, token));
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
     * @param password The new password as the user typed it, for {@link LinkKind#PASSWORD_RESET} and {@link LinkKind#EMAIL_CHANGE_UNDO}; it is hashed only when
     * the token is valid.
     * @return The user, if the token is valid; after a password reset, as stored now.
     */
    public Optional<SecurityUser> verify(LinkKind kind, String token, String password) {
        var verified = tokenStores.find()
            .flatMap(
                tokenStore -> verify(
                    new LinkKind.Use(
                        userStores.get(), tokenStore, () -> passwordHashing.hash(password), user -> onPasswordStored(kind, user),
                        user -> LoginFailures.reset(userStores.get(), SecuritySettings.current(), user),
                        externalLogins::unlinkAll, this::notice
                    ), kind, token
                )
            );
        return kind == LinkKind.PASSWORD_RESET ? verified.map(user -> userStores.get().findByCallerUniqueId(user.getCallerUniqueId()).orElse(user)) : verified;
    }

    /**
     * Mails a notice to the given user whose new password is stored by a link of the given kind, unless the undo of an email change, which has its own notice.
     */
    private void onPasswordStored(LinkKind kind, SecurityUser user) {
        if (kind == LinkKind.PASSWORD_RESET) {
            sendChangeNotice(user, SecurityLoginChange.PASSWORD_RESET);
        }
    }

    /**
     * Returns how the old email is told about an email change, by the settings of the application of the current thread. The notice is mailed on the current
     * thread, so that a failure stops the change.
     */
    private EmailChanges.Notice notice() {
        var settings = SecuritySettings.current();
        var undoMaxAge = settings.getEmailChangeUndoGracePeriod();
        var undoPrefix = undoMaxAge.map(maxAge -> settings.getLinkPrefix(LinkKind.EMAIL_CHANGE_UNDO));
        return new EmailChanges.Notice(undoMaxAge, (user, oldEmail, undoToken) -> {
            var undoLink = undoToken == null ? null : URI.create(undoPrefix.orElseThrow() + undoToken);
            var mailer = mailer();

            try {
                LinkKind.EMAIL_CHANGE_UNDO.mail(mailer.get(), user, undoLink, oldEmail);
            }
            finally {
                release(mailer);
            }
        });
    }

    /**
     * Undoes an email change by the given token, see {@link LinkKind#EMAIL_CHANGE_UNDO}, and mails a notice to the email which the user had until now, in the
     * background as {@link #send(LinkKind, String)} does. When another user has the old email by now, it does nothing, so that the link stays usable.
     *
     * @param token The token of the link.
     * @param newPassword The new password as the user typed it.
     * @return The user, if the change is undone.
     */
    public Optional<SecurityUser> undoChange(String token, String newPassword) {
        var kind = LinkKind.EMAIL_CHANGE_UNDO;
        var found = findToken(kind, token).filter(stored -> !userStores.get().isEmailInUse(stored.getEmail()));

        if (found.isEmpty()) {
            return Optional.empty();
        }

        requireMailer();
        executor.requireAvailable();
        var undoneEmail = found.get().getUser().getEmail();
        var undone = verify(kind, token, newPassword);
        undone.ifPresent(user -> mail(mailer -> mailer.get().sendEmailChangeUndoNotice(user, undoneEmail)));
        return undone;
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns whether {@link #allowsChange(HttpServletRequest, SecurityUser, String)} or {@link #allowsDeletion(HttpServletRequest, SecurityUser)} refused an
     * attempt in the current request.
     *
     * @return Whether an attempt was refused because the last email change was too recent.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public static boolean isTooSoon() {
        return CurrentExchange.request().getAttribute(TOO_SOON_KEY) != null;
    }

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
            if (!settings.hasLinkPage(kind)) {
                continue;
            }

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
     * which is used twice at the same time works once. Then {@link LinkKind#onVerify(LinkKind.Use, SecurityToken)} runs; when it throws, the token is stored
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
            return kind.onVerify(use, found.get()) ? Optional.of(user) : Optional.empty();
        }
        catch (Exception e) { // An interceptor of the application may rethrow a checked exception without declaring it.
            restore(use, found.get(), hash, kind, e);
            throw e;
        }
    }

    /**
     * Returns the stored token of the given token of a link of the given kind, when it is valid: stored, not expired, and generated for the current email of
     * its user, see {@link Tokens#isActive(SecurityToken)} and {@link Tokens#isFor(String, String)}.
     */
    private static Optional<? extends SecurityToken<SecurityUser>> findToken(SecurityTokenStore<SecurityUser> tokenStore, LinkKind kind, String token) {
        return tokenStore.find(Tokens.hash(token), kind.tokenType())
            .filter(Tokens::isActive)
            .filter(found -> Tokens.isFor(token, found.getUser().getEmail()));
    }

    /**
     * Persists the given token hash, with the given email unless it is {@code null}: only an application which uses email changes stores one.
     */
    private static void persist(
        SecurityTokenStore<SecurityUser> tokenStore, SecurityUser user, String hash, LinkKind kind, Instant expires, String email
    )
    {
        if (email == null) {
            tokenStore.persist(user, hash, kind.tokenType(), expires);
        }
        else {
            tokenStore.persist(user, hash, kind.tokenType(), expires, email);
        }
    }

    /**
     * Returns the given path with a slash at its end.
     */
    private static String folderOf(String path) {
        return path.endsWith(FOLDER_END) ? path : path + FOLDER_END;
    }

    /**
     * Stores the given token again after its use failed by the given exception, so that the link stays usable, unless it {@link LinkKind#endsOnUserChange()}
     * and the password or email of its user changed meanwhile. When storing it fails too, it adds the failure to the given exception as suppressed.
     */
    private static void restore(LinkKind.Use use, SecurityToken<SecurityUser> token, String hash, LinkKind kind, Exception failure) {
        var user = token.getUser();

        try {
            persist(use.tokenStore(), user, hash, kind, token.getExpires(), kind.hasEmail() ? token.getEmail() : null);

            if (kind.endsOnUserChange() && !isUnchanged(use.userStore(), user)) {
                use.tokenStore().delete(hash);
            }
        }
        catch (Exception e) {
            failure.addSuppressed(e);
        }
    }

    /**
     * Returns whether the given user still has the same email and password hash in the given store.
     */
    private static boolean isUnchanged(SecurityUserStore<SecurityUser> userStore, SecurityUser user) {
        return userStore.findByCallerUniqueId(user.getCallerUniqueId())
            .filter(found -> found.getEmail().equals(user.getEmail()) && Objects.equals(found.getPasswordHash(), user.getPasswordHash()))
            .isPresent();
    }

    private static void release(Instance.Handle<?> handle) {
        if (handle.getBean().getScope() == Dependent.class) {
            handle.destroy();
        }
    }

    private static boolean isEmpty(String token) {
        return token == null || token.isEmpty();
    }

    /**
     * Logs the given failure without its message, which may name an email; only that of an {@link UnsupportedOperationException} is logged, as it tells which
     * method the application has to implement.
     */
    private static void logFailure(String failed, Exception e) {
        logger.log(WARNING, () -> failed + (e instanceof UnsupportedOperationException ? e : e.getClass().getName()));
        logger.log(FINE, failed, e);
    }

}
