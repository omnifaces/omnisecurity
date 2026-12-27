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

import static java.util.logging.Level.WARNING;

import java.util.Optional;
import java.util.logging.Logger;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.servlet.http.HttpServletRequest;

import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

/**
 * Verifies an email and password against the {@link SecurityUserStore} of the application.
 */
@ApplicationScoped
class PasswordVerifier {

    private static final Logger logger = Logger.getLogger(PasswordVerifier.class.getName());

    @Inject
    private UserStores userStores;

    @Inject
    private PasswordHashing passwordHashing;

    @Inject
    private RateLimits rateLimits;

    /**
     * Returns the user with the given email when the given password matches, and the email is verified or need not be, see
     * {@link SecuritySettings#isEmailVerificationRequired()}. Whether the email is known does not show in the response time, see
     * {@link PasswordHashing#verify(String, String)}. An outdated hash of a matching password is replaced; when that fails, the login still succeeds. Hashing
     * takes a while, so it then finds the user again, and when its password changed meanwhile, the given one must match the new one too, and it is refused when
     * {@link LoginFailures} blocks it by then. When only the email is not verified, it marks the given request, see {@link UnverifiedLogin}. It checks no
     * password when the limit per client or the one per given email refuses the login, see {@link RateLimits#allowsClient(HttpServletRequest)} and
     * {@link RateLimits#allowsLogin(HttpServletRequest, Optional, String)}. When the limit per email of the found user refuses it, see
     * {@link RateLimits#allowsLoginOfUser(Optional, String)}, it goes on as for an unknown email, so that neither the response nor its time tells whether the
     * email is registered. The same goes for a password which {@link LoginFailures} blocks. A right password of a user with MFA does not set the count back,
     * else whoever knows the password could try codes without end. A counted failure costs a write to the {@link SecurityUserStore}, which an unknown email
     * does not.
     *
     * @param request The request which logs in.
     * @param email The email, in any case and with any surrounding whitespace.
     * @param password The password.
     * @return The user, if the rate limits let the login through, the email is known, the password matches, and the email is verified or need not be.
     */
    Optional<SecurityUser> verify(HttpServletRequest request, String email, String password) {
        var settings = SecuritySettings.of(request.getServletContext());
        var limit = rateLimits.loginRateLimit(request);

        if (!rateLimits.allowsClient(request) || !rateLimits.allowsLogin(request, limit, email)) {
            return Optional.empty();
        }

        var found = userStores.findByEmail(email);
        var allowed = rateLimits.allowsLoginOfUser(limit, found.map(SecurityUser::getEmail).orElse(email));
        var user = allowed ? found.filter(stored -> !LoginFailures.isBlocked(settings, stored)).orElse(null) : null;

        var hash = user == null ? null : user.getPasswordHash();

        var verification = passwordHashing.verify(password, hash);

        if (verification == PasswordHashing.Verification.MISMATCH) {
            if (user != null) {
                LoginFailures.countPassword(userStores.get(), settings, user, false);
            }

            return Optional.empty();
        }

        var verifiedHash = verification == PasswordHashing.Verification.MATCH_OUTDATED ? rehash(userStores.get(), user, password) : hash;
        var current = userStores.findByEmail(email)
            .filter(stored -> matches(stored, verifiedHash, password) && !LoginFailures.isBlocked(settings, stored));

        if (current.isPresent() && UnverifiedLogin.refuses(request, current.get())) {
            UnverifiedLogin.mark(request);
            return Optional.empty();
        }

        current.ifPresent(stored -> LoginFailures.countPassword(userStores.get(), settings, stored, true));
        return current;
    }

    /**
     * Replaces the outdated hash of the given user by a new one of the given password, and returns the hash which the user has after that, as far as known.
     */
    private String rehash(SecurityUserStore<SecurityUser> store, SecurityUser user, String password) {
        var outdated = user.getPasswordHash();

        try {
            var replacement = passwordHashing.hash(password);
            return store.replacePasswordHash(user, outdated, replacement) ? replacement : outdated;
        }
        catch (Exception e) { // An interceptor of the application may rethrow a checked exception without declaring it.
            logger.log(WARNING, "Replacing the outdated password hash failed; the next login tries again.", e);
            return outdated;
        }
    }

    private boolean matches(SecurityUser stored, String verifiedHash, String password) {
        return verifiedHash.equals(stored.getPasswordHash())
            || passwordHashing.verify(password, stored.getPasswordHash()) != PasswordHashing.Verification.MISMATCH;
    }

}
