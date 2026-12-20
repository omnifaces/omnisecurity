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

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.servlet.http.HttpServletRequest;

import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.SecurityUser;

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
    private RememberMeStore rememberMeStore;

    @Inject
    private RateLimits rateLimits;

    /**
     * Returns whether the given password is the current one of the given user, who is logged in by the given request. It counts as a password login for the
     * rate limits, see {@link RateLimits#allowsClient(HttpServletRequest)} and {@link RateLimits#allowsLogin(HttpServletRequest, Optional, String)}.
     *
     * @param request The request of the logged-in user.
     * @param user The logged-in user.
     * @param password The password.
     * @return Whether the rate limits let the attempt through, and the given password is the current one.
     */
    boolean isCurrent(HttpServletRequest request, SecurityUser user, String password) {
        return rateLimits.allowsClient(request) && rateLimits.allowsLogin(request, rateLimits.loginRateLimit(request), user.getEmail())
            && passwordHashing.verify(password, user.getPasswordHash()) != PasswordHashing.Verification.MISMATCH;
    }

    /**
     * Returns whether the client may try, and the given password is the current one of the given logged-in user, if the user has one: so that a stolen session
     * cannot change how the user logs in.
     *
     * @param request The request of the logged-in user.
     * @param user The logged-in user.
     * @param password The password, for a user who has one.
     * @return Whether the rate limits let the attempt through, and the given password is the current one, if the user has one.
     */
    public boolean isConfirmed(HttpServletRequest request, SecurityUser user, String password) {
        return user.getPasswordHash() == null ? rateLimits.allowsClient(request) : password != null && isCurrent(request, user, password);
    }

    /**
     * Changes the password of the given user, who is logged in by the given request, when the given current password matches. It stores the hash of the new
     * password, gives the login of the session the new password hash, so that only the other sessions of the user are logged out, changes the session ID, and
     * forgets every login with remember me of the user, except the one of the given request, and it also forgets all magic links of the user. It counts as a
     * password login for the rate limits, see {@link RateLimits#allowsClient(HttpServletRequest)} and
     * {@link RateLimits#allowsLogin(HttpServletRequest, Optional, String)}.
     *
     * @param request The request of the logged-in user.
     * @param user The logged-in user.
     * @param currentPassword The current password.
     * @param newPassword The new password, not empty.
     * @return Whether the password is changed; {@code false} when a rate limit refuses it, or the current password does not match.
     */
    public boolean change(HttpServletRequest request, SecurityUser user, String currentPassword, String newPassword) {
        if (!isCurrent(request, user, currentPassword)) {
            return false;
        }

        var passwordHash = passwordHashing.hash(newPassword);
        userStores.get().updatePasswordHash(user, passwordHash);
        SessionLoginInterceptor.restamp(request, passwordHash, user.getTotpSecret());
        tokenStores.find().ifPresent(tokenStore -> {
            rememberMeStore.forgetOthers(tokenStore, user);
            tokenStore.deleteStale(user, SecurityTokenType.MAGIC_LINK);
        });
        return true;
    }

    /**
     * Forgets every login with remember me of the given user and its magic links, after its password changed.
     */
    static void forgetLogins(SecurityTokenStore<SecurityUser> tokenStore, SecurityUser user) {
        RememberMeStore.forget(tokenStore, user);
        tokenStore.deleteStale(user, SecurityTokenType.MAGIC_LINK);
    }

}
