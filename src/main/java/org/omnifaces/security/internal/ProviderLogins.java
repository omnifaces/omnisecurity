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
import static org.omnifaces.security.internal.ProviderClient.errorCode;

import java.io.IOException;
import java.net.URI;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Logger;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.spi.CDI;
import jakarta.inject.Inject;
import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityLoginChange;
import org.omnifaces.security.SecurityOAuthUser;
import org.omnifaces.security.SecurityProviderLink;
import org.omnifaces.security.SecurityProviderStatus;
import org.omnifaces.security.SecurityUser;

/**
 * Logs in by a provider: starts the authorization, handles the callback of the provider, finds, creates or links the user, and logs in. {@link CurrentExchange}
 * calls {@link #open(HttpServletRequest, HttpServletResponse)} on every request, before the declared filters, so the application needs no page for the
 * callback.
 */
@ApplicationScoped
public class ProviderLogins {

    private static final Logger logger = Logger.getLogger(ProviderLogins.class.getName());

    private static final String GET = "GET";
    private static final String STATE = "state";
    private static final String CODE = "code";
    private static final String ERROR = "error";
    private static final String CANCELED = "access_denied";
    private static final String FAILED = "Login by %s failed: %s";

    @Inject
    private ProviderClient client;

    @Inject
    private ExternalLogins externalLogins;

    @Inject
    private UserStores userStores;

    @Inject
    private TokenLinks tokenLinks;

    @Inject
    private RateLimits rateLimits;

    @Inject
    private Logins logins;

    /**
     * Starts a login by the given provider, and returns the URI where the user logs in at the provider.
     *
     * @param request The request.
     * @param provider The name of the provider.
     * @param rememberMe Whether the login lasts beyond the session.
     * @return The URI to redirect to.
     * @throws IllegalArgumentException When no such provider is configured.
     */
    public URI start(HttpServletRequest request, String provider, boolean rememberMe) {
        return start(request, PendingAuthorization.ofLogin(request, provider, rememberMe));
    }

    /**
     * Starts the linking of a login by the given provider to the logged-in user, and returns the URI where the user logs in at the provider.
     *
     * @param request The request of the logged-in user. The callback returns to the page of its {@code Referer}.
     * @param user The logged-in user.
     * @param provider The name of the provider.
     * @return The URI to redirect to.
     * @throws IllegalArgumentException When no such provider is configured.
     */
    public URI startLink(HttpServletRequest request, SecurityUser user, String provider) {
        return start(request, PendingAuthorization.ofLink(provider, user, SavedRequest.returnURL(request)));
    }

    private static URI start(HttpServletRequest request, PendingAuthorization pending) {
        var settings = SecuritySettings.of(request.getServletContext());
        var provider = settings.getProvider(pending.provider());
        return ProviderClient.authorizationURI(provider, settings.getProviderRedirectURI(provider.name()), pending.start(request), pending.verifier());
    }

    /**
     * Returns the login by a provider which waits for a confirmation by the logged-in user of the given request, if any.
     *
     * @param request The request.
     * @return The login, if any.
     */
    public Optional<SecurityProviderLink> findLink(HttpServletRequest request) {
        return PendingProviderLink.findOffered(request).map(pending -> new SecurityProviderLink(pending.provider(), pending.email()));
    }

    /**
     * Links the login of {@link #findLink(HttpServletRequest)} to the given logged-in user, and forgets it.
     *
     * @param request The request of the logged-in user.
     * @param user The logged-in user.
     * @return Whether it is linked; {@code false} when no login waits, or it is linked to another user meanwhile.
     */
    public boolean confirmLink(HttpServletRequest request, SecurityUser user) {
        var pending = PendingProviderLink.findOffered(request);

        if (pending.isEmpty()) {
            return false;
        }

        var linked = linkWhileLoggedIn(request, user, pending.get().provider(), pending.get().subject());
        PendingProviderLink.forget(request);
        return linked;
    }

    /**
     * Forgets the login of {@link #findLink(HttpServletRequest)}, if any, without linking it.
     *
     * @param request The request.
     */
    public void cancelLink(HttpServletRequest request) {
        PendingProviderLink.forget(request);
    }

    /**
     * Links the login with the given subject by the given provider to the given logged-in user, and returns whether it is linked now. A link which it makes
     * while the password or the MFA of the user changes, e.g. by a reset, is undone. The user gets a notice of a new link, unless it is known to be undone;
     * also when a check after it throws.
     */
    boolean linkWhileLoggedIn(HttpServletRequest request, SecurityUser user, String provider, String subject) {
        if (!SessionLoginInterceptor.isCurrent(userStores.get(), request, user)) {
            return false;
        }

        var outcome = externalLogins.link(user, provider, subject);

        if (outcome != ExternalLogins.Outcome.LINKED) {
            return outcome == ExternalLogins.Outcome.ALREADY_LINKED && isStillAllowed(request, user);
        }

        var undone = new AtomicBoolean();

        try {
            if (!isStillAllowed(request, user)) {
                externalLogins.unlink(user, provider, () -> undone.set(true));
                undone.set(true); // A reset meanwhile may have unlinked it already.
            }
        }
        finally {
            if (!undone.get()) {
                tokenLinks.sendChangeNotice(user, SecurityLoginChange.PROVIDER_LINKED);
            }
        }

        return !undone.get();
    }

    private boolean isStillAllowed(HttpServletRequest request, SecurityUser user) {
        return SessionLoginInterceptor.isCurrent(userStores.get(), request, user) && isUnchanged(user);
    }

    private boolean isUnchanged(SecurityUser user) {
        var stamp = SessionLoginInterceptor.stampOf(user);
        return userStores.get().findByCallerUniqueId(user.getCallerUniqueId()).map(SessionLoginInterceptor::stampOf).filter(stamp::equals).isPresent();
    }

    /**
     * Handles the given callback of the given provider, and redirects.
     */
    void finish(HttpServletRequest request, HttpServletResponse response, String provider) throws IOException {
        var pending = PendingAuthorization.consume(request, provider, request.getParameter(STATE));
        var login = pending.filter(found -> rateLimits.allowsClient(request)).flatMap(found -> findLogin(request, found));

        if (pending.filter(PendingAuthorization::isLink).isPresent()) {
            var linked = login.filter(found -> link(request, pending.get(), found)).isPresent();
            ProviderOutcome.save(request, linked ? SecurityProviderStatus.LINKED : failure(SecurityProviderStatus.LINK_FAILED));
            Redirects.redirect(request, response, pending.get().returnURL());
            return;
        }

        var status = login.isPresent() ? login(request, pending.get(), login.get()) : Optional.of(failure(SecurityProviderStatus.LOGIN_FAILED));

        if (status.isPresent()) {
            ProviderOutcome.save(request, status.get());
            Redirects.redirect(request, response, SecuritySettings.urlOf(request, SecuritySettings::getLoginPage));
        }
    }

    /**
     * Returns the user at the provider whom the given callback of the given authorization logs in, if any.
     */
    private Optional<SecurityOAuthUser> findLogin(HttpServletRequest request, PendingAuthorization pending) {
        var code = request.getParameter(CODE);
        var error = request.getParameter(ERROR);

        if (code == null || error != null) {
            logger.log(CANCELED.equals(error) ? FINE : WARNING, () -> String.format(FAILED, pending.provider(), "the callback has error " + errorCode(error)));
            return Optional.empty();
        }

        try {
            var settings = SecuritySettings.of(request.getServletContext());
            var provider = settings.getProvider(pending.provider());
            return Optional.of(client.findUser(provider, settings.getProviderRedirectURI(provider.name()), code, pending.verifier()));
        }
        catch (ProviderException e) {
            logFailure(pending.provider(), e.getMessage(), e);
        }
        catch (Exception e) { // An interceptor of the application may rethrow a checked exception without declaring it.
            logFailure(pending.provider(), e.getClass().getName(), e);
        }

        return Optional.empty();
    }

    /**
     * Links the given login to the user who started the given authorization, when still logged in, and returns whether it did.
     */
    private boolean link(HttpServletRequest request, PendingAuthorization pending, SecurityOAuthUser login) {
        try {
            return pending.linkTo().equals(request.getRemoteUser()) && userStores.get().findByCallerUniqueId(pending.linkTo())
                .filter(pending::isStartedBy)
                .filter(user -> linkWhileLoggedIn(request, user, pending.provider(), login.subject()))
                .isPresent();
        }
        catch (Exception e) { // An interceptor of the application may rethrow a checked exception without declaring it.
            logFailure(pending.provider(), e.getClass().getName(), e);
            return false;
        }
    }

    /**
     * Logs in the user of the given login, and returns why it did not, or empty when the response is handled. When the login is unlinked meanwhile, it logs out
     * again, which also deletes the remember me token of the login. It keeps a login which another user made after the authorization started.
     */
    Optional<SecurityProviderStatus> login(HttpServletRequest request, PendingAuthorization pending, SecurityOAuthUser login) throws IOException {
        Optional<SecurityUser> user;

        try {
            var linked = externalLogins.find(pending.provider(), login.subject());

            if (replacesLaterLogin(request, pending, linked)) {
                return Optional.of(SecurityProviderStatus.LOGIN_FAILED);
            }

            user = linked.isPresent() ? linked : findNewUser(request, pending.provider(), login);

            if (user.isEmpty() || UnverifiedLogin.refuses(request, user.get())) {
                return Optional.of(refuse(request, login, user));
            }
        }
        catch (Exception e) { // An interceptor of the application may rethrow a checked exception without declaring it.
            logFailure(pending.provider(), e.getClass().getName(), e);
            return Optional.of(SecurityProviderStatus.LOGIN_FAILED);
        }

        var status = logins.login(new ProviderCredential(user.get()), pending.rememberMe());

        if (status == AuthenticationStatus.SUCCESS && externalLogins.find(pending.provider(), login.subject()).isEmpty()) {
            logins.logout();
            return Optional.of(SecurityProviderStatus.LOGIN_FAILED);
        }

        if (logins.redirectAfter(status)) {
            return Optional.empty();
        }

        if (UnverifiedLogin.isMarked(request)) {
            return Optional.of(refuse(request, login, user));
        }

        return Optional.of(PendingLogin.isRefused(request) ? SecurityProviderStatus.MFA_SETUP_REFUSED : SecurityProviderStatus.LOGIN_FAILED);
    }

    /**
     * Returns whether the given authorization would replace a login which another user, than the given one to whom its login is linked, made in the session
     * after it started. Whoever knew the ID of the session before that login could have started it, to let that user work in an account which is not theirs.
     */
    private static boolean replacesLaterLogin(HttpServletRequest request, PendingAuthorization pending, Optional<SecurityUser> linked) {
        var callerUniqueId = request.getRemoteUser();
        return callerUniqueId != null && !pending.isStartedInEpochOf(request)
            && linked.filter(user -> user.getCallerUniqueId().equals(callerUniqueId)).isEmpty();
    }

    /**
     * Returns a new user for the given login, which is linked to no user yet, when the application lets it sign up. When a user has its email already, and the
     * provider verified that email, the login waits until that user logs in another way, see {@link PendingProviderLink}. It does not wait when the provider
     * did not verify the email: anybody can give an account there the email of another person. Nor does it in a session of that user, which may be stolen. When
     * the store of the application hides the user who has the email, e.g. a blocked one, nobody is signed up. When another request signed up the user of this
     * login meanwhile, it returns that user.
     */
    private Optional<SecurityUser> findNewUser(HttpServletRequest request, String provider, SecurityOAuthUser login) {
        if (login.email() == null) {
            return Optional.empty();
        }

        var existing = userStores.findByEmail(login.email());

        if (existing.isPresent()) {
            if (login.emailVerified() && !existing.get().getCallerUniqueId().equals(request.getRemoteUser())) {
                PendingProviderLink.start(request, provider, login, existing.get());
            }

            return Optional.empty();
        }

        return userStores.isEmailInUse(login.email()) ? externalLogins.find(provider, login.subject()) : externalLogins.createUser(provider, login);
    }

    /**
     * Returns why the given login does not log in the given user to whom it is linked, if any. When the email has to be verified, it returns the same whether
     * another user has the email or not, and mails a verification link only to the user of the login: a link for an account which somebody else made would
     * verify that account once the owner of the mailbox opens it.
     */
    private SecurityProviderStatus refuse(HttpServletRequest request, SecurityOAuthUser login, Optional<SecurityUser> user) {
        var needsVerification = user.isPresent()
            || login.email() != null && !login.emailVerified() && SecuritySettings.of(request.getServletContext()).isEmailVerificationRequired();

        if (!needsVerification) {
            return SecurityProviderStatus.NOT_LINKED;
        }

        if (!tokenLinks.canSend()) {
            return SecurityProviderStatus.EMAIL_NOT_VERIFIED;
        }

        var email = user.map(SecurityUser::getEmail).orElse(login.email());
        return tokenLinks
            .send(LinkKind.EMAIL_VERIFICATION, email, found -> user.filter(own -> own.getCallerUniqueId().equals(found.getCallerUniqueId())).isPresent())
                ? SecurityProviderStatus.EMAIL_VERIFICATION_SENT
                : SecurityProviderStatus.RATE_LIMITED;
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Handles the given request when it is the callback of a configured provider, and returns whether it was.
     *
     * @param request The request.
     * @param response The response.
     * @return Whether the response is handled.
     * @throws IOException When the redirect fails.
     */
    static boolean open(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (!GET.equals(request.getMethod())) {
            return false;
        }

        var settings = SecuritySettings.of(request.getServletContext());

        if (!settings.hasProviders()) {
            return false;
        }

        var provider = settings.findProviderOfCallback(SavedRequest.pathOf(request));

        if (provider.isEmpty()) {
            return false;
        }

        Caching.forbid(request, response);
        CDI.current().select(ProviderLogins.class).get().finish(request, response, provider.get());
        return true;
    }

    private static SecurityProviderStatus failure(SecurityProviderStatus status) {
        return RateLimits.isMarked() ? SecurityProviderStatus.RATE_LIMITED : status;
    }

    /**
     * Logs the given reason as a warning, and the exception, which may name the email, at {@code FINE}.
     */
    private static void logFailure(String provider, String reason, Exception failure) {
        logger.log(WARNING, () -> String.format(FAILED, provider, reason));
        logger.log(FINE, failure, () -> String.format(FAILED, provider, reason));
    }

}
