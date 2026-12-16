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
        if (
            !rateLimits.allowsClient(request) || !rateLimits.allowsLogin(request, rateLimits.loginRateLimit(request), user.getEmail())
                || passwordHashing.verify(currentPassword, user.getPasswordHash()) == PasswordHashing.Verification.MISMATCH
        ) {
            return false;
        }

        var passwordHash = passwordHashing.hash(newPassword);
        userStores.get().updatePasswordHash(user, passwordHash);
        SessionLoginInterceptor.restamp(request, passwordHash);
        Sessions.changeIdIfAny(request);
        tokenStores.find().ifPresent(tokenStore -> forgetOtherLogins(tokenStore, user));
        return true;
    }

    /**
     * Forgets the logins of the given user as {@link #forgetLogins(SecurityTokenStore, SecurityUser)} does, but keeps the remember me of the current request.
     */
    private void forgetOtherLogins(SecurityTokenStore<SecurityUser> tokenStore, SecurityUser user) {
        var own = rememberMeStore.findOwn(tokenStore, user);
        forgetLogins(tokenStore, user);
        own.ifPresent(token -> tokenStore.persist(user, token.hash(), SecurityTokenType.REMEMBER_ME, token.expires()));
    }

    /**
     * Forgets every login with remember me of the given user and its magic links, after its password changed.
     */
    static void forgetLogins(SecurityTokenStore<SecurityUser> tokenStore, SecurityUser user) {
        RememberMeStore.forget(tokenStore, user);
        tokenStore.deleteStale(user, SecurityTokenType.MAGIC_LINK);
    }

}
