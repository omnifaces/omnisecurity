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

import java.util.function.BooleanSupplier;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.servlet.http.HttpServletRequest;

import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

/**
 * Changes the password of a logged-in user, who stays logged in.
 */
@ApplicationScoped
public class PasswordChanger {

    @Inject
    private UserStores userStores;

    @Inject
    private TokenStores tokenStores;

    @Inject
    private PasswordHashing passwordHashing;

    @Inject
    private RateLimits rateLimits;

    /**
     * Returns whether the given password is the current one of the given user, who is logged in by the given request. It counts as a password login for the
     * rate limits, see {@link RateLimits#allowsClient(HttpServletRequest)} and {@link RateLimits#allowsLogin(HttpServletRequest, Optional, String)}.
     *
     * @param request The request of the logged-in user.
     * @param user The logged-in user.
     * @param password The password.
     * @return Whether the rate limits let the attempt through, the password is not blocked by {@link LoginFailures}, and the given one is the current one.
     */
    boolean isCurrent(HttpServletRequest request, SecurityUser user, String password) {
        var settings = SecuritySettings.of(request.getServletContext());

        if (
            !rateLimits.allowsClient(request) || !rateLimits.allowsLogin(request, rateLimits.loginRateLimit(request), user.getEmail())
                || LoginFailures.isBlocked(settings, user)
        ) {
            return false;
        }

        var current = passwordHashing.verify(password, user.getPasswordHash()) != PasswordHashing.Verification.MISMATCH;

        if (current && LoginFailures.isBlockedNow(userStores.get(), settings, user)) {
            return false;
        }

        LoginFailures.countPassword(userStores.get(), settings, user, current);
        return current;
    }

    /**
     * Returns whether the given logged-in user still is logged in by the session of the given request, see
     * {@link SessionLoginInterceptor#isCurrent(SecurityUserStore, HttpServletRequest, SecurityUser)}.
     *
     * @param request The request of the logged-in user.
     * @param user The logged-in user.
     * @return Whether the given user still is logged in.
     */
    public boolean isLoggedIn(HttpServletRequest request, SecurityUser user) {
        return SessionLoginInterceptor.isCurrent(userStores.get(), request, user);
    }

    /**
     * Returns whether the client may try, and the given password is the current one of the given logged-in user: so that a stolen session cannot change how the
     * user logs in. For a user without a password it is never {@code true}, because the session would be enough. Neither is it for a session which was logged
     * out since the request started, e.g. because the user turned MFA on: a thief can hold back the body of a request until after that.
     *
     * @param request The request of the logged-in user.
     * @param user The logged-in user.
     * @param password The password.
     * @return Whether the rate limits let the attempt through, and the user has a password, which is the given one.
     */
    public boolean isConfirmed(HttpServletRequest request, SecurityUser user, String password) {
        return user.getPasswordHash() != null && password != null && isLoggedIn(request, user) && isCurrent(request, user, password);
    }

    /**
     * Returns whether the client may try, and the given password is the current one of the given logged-in user, as
     * {@link #isConfirmed(HttpServletRequest, SecurityUser, String)} does; for a user without a password, whether the client may try and the user still is
     * logged in. Use it only for a mail to the user, which confirms the rest.
     *
     * @param request The request of the logged-in user.
     * @param user The logged-in user.
     * @param password The password; ignored for a user without one.
     * @return Whether the rate limits let the attempt through, and the given password is the one of the user, if any.
     */
    public boolean isConfirmedForMail(HttpServletRequest request, SecurityUser user, String password) {
        return user.getPasswordHash() == null
            ? isLoggedIn(request, user) && rateLimits.allowsClient(request)
            : isConfirmed(request, user, password);
    }

    /**
     * Changes the password of the given user, who is logged in by the given request, when the given current password matches. It stores the hash of the new
     * password, gives the login of the session the new password hash, so that only the other sessions of the user are logged out, changes the session ID, and
     * forgets every login with remember me of the user, also the one of the given request, because its cookie may be copied, and all its links, except the one
     * which undoes an email change, and an email verification link which it still needs. It counts as a password login for the rate limits, see
     * {@link RateLimits#allowsClient(HttpServletRequest)} and {@link RateLimits#allowsLogin(HttpServletRequest, Optional, String)}.
     *
     * @param request The request of the logged-in user.
     * @param user The logged-in user.
     * @param currentPassword The current password.
     * @param newPassword The new password, not empty.
     * @param onStored What to run once the new password is stored, also when a later step throws.
     * @return Whether the password is changed; {@code false} when a rate limit refuses it, the current password does not match, another request changed the
     * password at the same time, or the session was logged out or got a new ID since the request started.
     */
    public boolean change(HttpServletRequest request, SecurityUser user, String currentPassword, String newPassword, Runnable onStored) {
        if (!isLoggedIn(request, user) || !isCurrent(request, user, currentPassword)) {
            return false;
        }

        var passwordHash = passwordHashing.hash(newPassword);
        SessionLoginInterceptor.prepareStamp(request, passwordHash, user.getTotpSecret());
        var changed = changeAndForget(
            () -> {
                var replaced = userStores.get().replacePasswordHash(user, user.getPasswordHash(), passwordHash);

                if (replaced) {
                    onStored.run();
                }

                return replaced;
            },
            () -> tokenStores.find().ifPresent(tokenStore -> forgetLogins(tokenStore, user, user.isEmailVerified()))
        );

        if (changed) {
            SessionLoginInterceptor.restamp(request, passwordHash, user.getTotpSecret());
        }

        return changed;
    }

    /**
     * Runs the given change of the password or the MFA of a user, and what forgets its other logins, both before and after the change, and returns whether the
     * change was made. A login which uses one of them before the change gets the stamp of the old state, so its session and its remember me end with the
     * change. After the change, none is left to use, and the second time deletes what such a login stored meanwhile.
     */
    static boolean changeAndForget(BooleanSupplier change, Runnable forget) {
        forget.run();

        if (!change.getAsBoolean()) {
            return false;
        }

        forget.run();
        return true;
    }

    /**
     * Forgets every login with remember me of the given user and all its links, except the one which undoes an email change, and an email verification link
     * when the email is not verified yet.
     *
     * @param tokenStore The token store.
     * @param user The user.
     * @param emailVerified Whether the user no longer needs an email verification link.
     */
    public static void forgetLogins(SecurityTokenStore<SecurityUser> tokenStore, SecurityUser user, boolean emailVerified) {
        RememberMeStore.forget(tokenStore, user);
        tokenStore.deleteStale(user, SecurityTokenType.MAGIC_LINK);
        tokenStore.deleteStale(user, SecurityTokenType.PASSWORD_RESET);
        tokenStore.deleteStale(user, SecurityTokenType.EMAIL_CHANGE);
        tokenStore.deleteStale(user, SecurityTokenType.ACCOUNT_DELETION);

        if (emailVerified) {
            tokenStore.deleteStale(user, SecurityTokenType.EMAIL_VERIFICATION);
        }
    }

}
