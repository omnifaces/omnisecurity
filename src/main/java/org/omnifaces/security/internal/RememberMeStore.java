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

import static jakarta.security.enterprise.identitystore.CredentialValidationResult.INVALID_RESULT;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.logging.Logger;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.security.enterprise.CallerPrincipal;
import jakarta.security.enterprise.authentication.mechanism.http.RememberMe;
import jakarta.security.enterprise.credential.RememberMeCredential;
import jakarta.security.enterprise.identitystore.CredentialValidationResult;
import jakarta.security.enterprise.identitystore.RememberMeIdentityStore;
import jakarta.servlet.http.HttpServletRequest;

import org.omnifaces.security.SecurityToken;
import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.SecurityUser;

/**
 * Vends and validates the remember me tokens of {@code jakarta.security.enterprise.authentication.mechanism.http.RememberMe} by the {@link SecurityTokenStore}
 * of the application. The cookie holds the token; the store holds only its hash.
 * <p>
 * Each login by cookie rotates the token: the old one becomes {@link SecurityTokenType#REMEMBER_ME_ROTATED}, and the request logs in again by
 * {@link LocalAuthenticationMechanism}, so that {@code RememberMe} sets the cookie of a new token as on login. The old one logs in for {@link #ROTATION_GRACE}
 * more, without rotating again, for requests which were sent with it at the same time. Used after that, it is taken as stolen, and all remember me tokens of
 * its user are deleted.
 */
@ApplicationScoped
public class RememberMeStore implements RememberMeIdentityStore {

    private static final Logger logger = Logger.getLogger(RememberMeStore.class.getName());

    private static final Duration ROTATION_GRACE = Duration.ofMinutes(1);
    private static final String ROTATING_KEY = RememberMeStore.class.getName() + ".ROTATING";
    private static final String ROTATED_HASH_KEY = RememberMeStore.class.getName() + ".ROTATED_HASH";
    private static final String ROTATED_EXPIRES_KEY = RememberMeStore.class.getName() + ".ROTATED_EXPIRES";
    private static final String SESSION_END_KEY = RememberMeStore.class.getName() + ".SESSION_END";
    private static final Duration ROTATED_SESSION_MAX_AGE = Duration.ofHours(8);
    private static final String GENERATED_KEY = RememberMeStore.class.getName() + ".GENERATED";
    private static final String COOKIE_NAME = LocalAuthenticationMechanism.class.getAnnotation(RememberMe.class).cookieName();
    private static final String ROTATED_TOKEN_USED = "A remember me token of caller %s was used again after it was rotated: deleted all its remember me tokens.";

    @Inject
    private TokenStores tokenStores;

    @Inject
    private UserStores userStores;

    @Inject
    private HttpServletRequest request;

    /**
     * Stores a new token of the user with the given caller unique ID, and returns it. It then deletes the token again when all tokens of the user were deleted
     * meanwhile, because that may have happened before this one was stored: when the password or the MFA of the user changed since the login was decided, or
     * when the token which this request rotated is gone. The cookie then holds a deleted token.
     * <p>
     * A token which replaces a rotated one expires no later than that one would, unless {@link SecuritySettings#isRememberMeSliding()}.
     */
    @Override
    public String generateLoginToken(CallerPrincipal callerPrincipal, Set<String> groups) {
        var tokenStore = tokenStores.get();
        var user = findUser(callerPrincipal).orElseThrow(() -> new IllegalStateException("No user by caller unique ID " + callerPrincipal.getName()));
        var token = Tokens.generate();
        var hash = Tokens.hash(token);
        var settings = SecuritySettings.current();
        var expires = takeExpires(request, settings.getRememberMeMaxAge(), settings.isRememberMeSliding());
        tokenStore.deleteStale(user, null);
        tokenStore.persist(user, hash, SecurityTokenType.REMEMBER_ME, expires);
        request.setAttribute(GENERATED_KEY, hash);

        if (
            isRotatedDeleted(tokenStore) || findUser(callerPrincipal).filter(current -> SessionLoginInterceptor.isDecidedBy(request, current, user)).isEmpty()
        ) {
            removeGeneratedLoginToken();
        }

        return token;
    }

    /**
     * Returns whether this request rotated a token which is deleted by now. It answers once per rotation: a later login of the same request, e.g. after a
     * logout, which deletes the rotated token, does not come from it.
     */
    private boolean isRotatedDeleted(SecurityTokenStore<SecurityUser> tokenStore) {
        var rotated = request.getAttribute(ROTATED_HASH_KEY) instanceof String hash ? hash : null;
        request.removeAttribute(ROTATED_HASH_KEY);
        return rotated != null && tokenStore.find(rotated, SecurityTokenType.REMEMBER_ME_ROTATED).isEmpty();
    }

    private Optional<SecurityUser> findUser(CallerPrincipal callerPrincipal) {
        return userStores.get().findByCallerUniqueId(callerPrincipal.getName());
    }

    /**
     * Validates the token of the cookie, and rotates it. The session ID changes on the login which follows, see {@link SessionLoginInterceptor}. A rotated
     * token is reported invalid, see {@link #getRotating(HttpServletRequest)}. A user whom the application no longer finds by the caller unique ID, whose email
     * is not verified, or who must have MFA and has none, is refused, and the token is deleted, see
     * {@link UnverifiedLogin#refuses(HttpServletRequest, SecurityUser)} and {@link PendingLogin#needsSetup(SecurityUser)}.
     */
    @Override
    public CredentialValidationResult validate(RememberMeCredential credential) {
        forgetRotation(request);
        var maxAge = SecuritySettings.current().getRememberMeMaxAge();
        var hash = Tokens.hash(credential.getToken());
        var user = tokenStores.find().flatMap(tokenStore -> validate(tokenStore, request, hash, maxAge));

        if (user.isEmpty()) {
            return INVALID_RESULT;
        }

        if (isGone(user.get()) || UnverifiedLogin.refuses(request, user.get()) || PendingLogin.needsSetup(user.get())) {
            forgetRotation(request);
            tokenStores.get().delete(hash);
            return INVALID_RESULT;
        }

        SessionLoginInterceptor.stampBy(request, user.get());

        if (getRotating(request).isPresent()) {
            return INVALID_RESULT;
        }

        return new CredentialValidationResult(new CallerPrincipal(user.get().getCallerUniqueId()), user.get().getCallerGroups());
    }

    private boolean isGone(SecurityUser user) {
        return userStores.get().findByCallerUniqueId(user.getCallerUniqueId()).isEmpty();
    }

    /**
     * Deletes the token which this request generated, if any. {@code RememberMe} removes a token on logout only when the request carries its cookie: a request
     * which logs in with remember me and logs out again carries none. The cookie which its response sets then holds a deleted token: {@code RememberMe} removes
     * that cookie on its next use.
     */
    private void removeGeneratedLoginToken() {
        if (request.getAttribute(GENERATED_KEY) instanceof String generated) {
            request.removeAttribute(GENERATED_KEY);
            tokenStores.find().ifPresent(tokenStore -> tokenStore.delete(generated));
        }
    }

    /**
     * Deletes the token of the cookie, and the token which this request generated, if any: the request still carries the cookie of the token it replaced, e.g.
     * when it logs out in the same request which rotated the token. When another request rotated the token of the cookie, the new token may be with a thief, so
     * it deletes all remember me tokens of the user.
     */
    @Override
    public void removeLoginToken(String token) {
        removeLoginTokenByHash(Tokens.hash(token));
    }

    /**
     * Deletes the token of the cookie of the current request, if any, and the token which it generated, if any, as {@link #removeLoginToken(String)} does. The
     * cookie then holds a deleted token: {@code RememberMe} removes it on logout or on its next use.
     */
    void removeOwnLoginTokens() {
        var hash = cookieHash();

        if (hash == null) {
            removeGeneratedLoginToken();
        }
        else {
            removeLoginTokenByHash(hash);
        }
    }

    private void removeLoginTokenByHash(String hash) {
        tokenStores.find().ifPresent(tokenStore -> end(tokenStore, hash));
        removeGeneratedLoginToken();
    }

    /**
     * Deletes the token with the given hash. It first makes it a rotated one which is expired, so that no parallel request rotates it: either this request
     * changes the token, or it finds it rotated by another.
     */
    private void end(SecurityTokenStore<SecurityUser> tokenStore, String hash) {
        var expired = Instant.now().minus(ROTATION_GRACE); // Also for a database which rounds it, and for the clock of another node.
        var ended = tokenStore.update(hash, SecurityTokenType.REMEMBER_ME_ROTATED, expired);

        if (!ended && request.getAttribute(GENERATED_KEY) == null) {
            tokenStore.find(hash, SecurityTokenType.REMEMBER_ME_ROTATED).ifPresent(rotated -> forget(tokenStore, rotated.getUser()));
        }

        tokenStore.delete(hash);
    }

    /**
     * Returns the hash of the remember me token of the current request, when it is a valid remember me token of the given user: the token which the request
     * generated, else the token of its cookie.
     *
     * @param tokenStore The token store.
     * @param user The user.
     * @return The hash of the remember me token of the current request, if any.
     */
    private Optional<String> findOwnHash(SecurityTokenStore<SecurityUser> tokenStore, SecurityUser user) {
        var hash = request.getAttribute(GENERATED_KEY) instanceof String generated ? generated : cookieHash();

        if (hash == null) {
            return Optional.empty();
        }

        return tokenStore.find(hash, SecurityTokenType.REMEMBER_ME)
            .filter(token -> user.getCallerUniqueId().equals(token.getUser().getCallerUniqueId()))
            .map(token -> hash);
    }

    private String cookieHash() {
        var cookies = request.getCookies();

        if (cookies != null) {
            for (var cookie : cookies) {
                if (COOKIE_NAME.equals(cookie.getName())) {
                    return Tokens.hash(cookie.getValue());
                }
            }
        }

        return null;
    }

    /**
     * Deletes all remember me tokens of the given user, the rotated ones included.
     *
     * @param user The user.
     * @throws IllegalStateException When the application has no {@link SecurityTokenStore}.
     */
    public void forget(SecurityUser user) {
        forget(tokenStores.get(), user);
    }

    /**
     * Deletes all remember me tokens of the given user, the rotated ones included, except the one of the current request. It never stores that one again, so
     * whoever deletes it at the same time, e.g. a password reset, wins. It deletes the rotated ones in between, as
     * {@link #forget(SecurityTokenStore, SecurityUser)} does.
     *
     * @param tokenStore The token store.
     * @param user The user.
     */
    void forgetOthers(SecurityTokenStore<SecurityUser> tokenStore, SecurityUser user) {
        findOwnHash(tokenStore, user).ifPresentOrElse(hash -> {
            tokenStore.deleteOthers(user, SecurityTokenType.REMEMBER_ME, hash);
            tokenStore.deleteStale(user, SecurityTokenType.REMEMBER_ME_ROTATED);
            tokenStore.deleteOthers(user, SecurityTokenType.REMEMBER_ME, hash);
        }, () -> forget(tokenStore, user));
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns the user whose remember me token the given request rotates. {@code RememberMe} takes the token as invalid, removes the cookie, and calls the
     * mechanism, which logs this user in; {@code RememberMe} then stores a new token by {@link #generateLoginToken(CallerPrincipal, Set)}, and sets its cookie,
     * with the path and the attributes of the implementation of {@code RememberMe}.
     *
     * @param request The request.
     * @return The user whose remember me token the given request rotates, if any.
     */
    static Optional<SecurityUser> getRotating(HttpServletRequest request) {
        return request.getAttribute(ROTATING_KEY) instanceof SecurityUser user ? Optional.of(user) : Optional.empty();
    }

    /**
     * Returns the user of the remember me token with the given hash, if it logs in, and rotates it. Only the request whose
     * {@link SecurityTokenStore#update(String, SecurityTokenType, Instant)} changed the token rotates it: it gets the user as attribute, see
     * {@link #getRotating(HttpServletRequest)}. Any other request takes it as rotated token, also when it was deleted meanwhile. A rotated token logs in within
     * {@link #ROTATION_GRACE}; after that, it deletes all remember me tokens of its user. See {@link #takeSessionEnd(HttpServletRequest)} for how long the
     * session of the login lasts.
     *
     * @param tokenStore The token store.
     * @param request The request.
     * @param hash The hash of the token of the cookie.
     * @param maxAge How long a login with remember me lasts.
     * @return The user of the remember me token with the given hash, if it logs in.
     */
    static Optional<SecurityUser> validate(SecurityTokenStore<SecurityUser> tokenStore, HttpServletRequest request, String hash, Duration maxAge) {
        var now = Instant.now();
        var token = tokenStore.find(hash, SecurityTokenType.REMEMBER_ME).filter(Tokens::isActive);
        var expires = token.map(SecurityToken::getExpires);

        if (token.isPresent() && tokenStore.update(hash, SecurityTokenType.REMEMBER_ME_ROTATED, now.plus(maxAge))) {
            var user = token.get().getUser();
            request.setAttribute(ROTATING_KEY, user);
            request.setAttribute(ROTATED_HASH_KEY, hash);
            request.setAttribute(ROTATED_EXPIRES_KEY, expires.get());
            request.setAttribute(SESSION_END_KEY, expires.get());
            return Optional.of(user);
        }

        var rotated = tokenStore.find(hash, SecurityTokenType.REMEMBER_ME_ROTATED);

        if (rotated.isPresent() && !isInGrace(rotated.get(), maxAge, now)) {
            var user = rotated.get().getUser();
            forget(tokenStore, user);
            logger.warning(() -> String.format(ROTATED_TOKEN_USED, user.getCallerUniqueId()));
            return Optional.empty();
        }

        request.setAttribute(SESSION_END_KEY, expires.orElseGet(() -> now.plus(ROTATED_SESSION_MAX_AGE)));
        return rotated.map(SecurityToken::getUser);
    }

    /**
     * Forgets every login with remember me of the given user by the given token store: deletes all its remember me tokens, also the rotated ones. It deletes
     * the rotated ones in between: a request which rotates a token at the same time then stores its new token either before the last deletion, or after its
     * rotated token is gone, see {@link #generateLoginToken(CallerPrincipal, Set)}.
     */
    static void forget(SecurityTokenStore<SecurityUser> tokenStore, SecurityUser user) {
        tokenStore.deleteStale(user, SecurityTokenType.REMEMBER_ME);
        tokenStore.deleteStale(user, SecurityTokenType.REMEMBER_ME_ROTATED);
        tokenStore.deleteStale(user, SecurityTokenType.REMEMBER_ME);
    }

    private static void forgetRotation(HttpServletRequest request) {
        request.removeAttribute(ROTATING_KEY);
        request.removeAttribute(ROTATED_HASH_KEY);
        forgetRotatedExpiry(request);
    }

    /**
     * Forgets when the token of the cookie of the given request would have expired, so that the next token which it generates and the session of its login last
     * the full max age. Call it for a login by other means than the cookie: such a login starts over.
     *
     * @param request The request.
     */
    static void forgetRotatedExpiry(HttpServletRequest request) {
        request.removeAttribute(ROTATED_EXPIRES_KEY);
        request.removeAttribute(SESSION_END_KEY);
    }

    /**
     * Returns when the session ends at the latest which the given request logs in by the remember me cookie: when the token of the cookie would have expired.
     * That is no longer known for a token which another request rotated already: such a session ends after {@link #ROTATED_SESSION_MAX_AGE}, and the cookie of
     * the new token then logs in again. It answers once: a later login of the same request starts over.
     *
     * @param request The request.
     * @return When the session ends at the latest; empty for a login by other means than the cookie.
     */
    static Optional<Instant> takeSessionEnd(HttpServletRequest request) {
        var end = request.getAttribute(SESSION_END_KEY) instanceof Instant instant ? Optional.of(instant) : Optional.<Instant>empty();
        request.removeAttribute(SESSION_END_KEY);
        return end;
    }

    /**
     * A rotated token expires {@code maxAge} after its rotation, so its rotation is that long before its expiry. The rotation may lie up to the grace in the
     * future: a parallel request reads the clock before the request which rotates, a clock of another node differs, a database rounds the expiry. A rotation
     * further in the future means that {@code maxAge} was lowered since, by more than the grace: the token is then out of grace.
     */
    private static boolean isInGrace(SecurityToken<?> rotated, Duration maxAge, Instant now) {
        var rotation = rotated.getExpires().minus(maxAge);
        return rotation.isBefore(now.plus(ROTATION_GRACE)) && rotation.plus(ROTATION_GRACE).isAfter(now);
    }

    /**
     * Returns when a new token of the given request expires. It takes over the expiry of a rotated token once: a later login of the same request starts over.
     *
     * @param request The request.
     * @param maxAge How long a login with remember me lasts.
     * @param sliding Whether a token which replaces a rotated one lasts the full max age as well.
     * @return When a new token of the given request expires.
     */
    static Instant takeExpires(HttpServletRequest request, Duration maxAge, boolean sliding) {
        var expires = Instant.now().plus(maxAge);
        var rotatedExpires = request.getAttribute(ROTATED_EXPIRES_KEY) instanceof Instant rotated ? rotated : expires;
        request.removeAttribute(ROTATED_EXPIRES_KEY);
        return rotatedExpires.isBefore(expires) && !sliding ? rotatedExpires : expires;
    }

}
