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
import static java.nio.charset.StandardCharsets.US_ASCII;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Set;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.security.enterprise.CallerPrincipal;
import jakarta.security.enterprise.credential.RememberMeCredential;
import jakarta.security.enterprise.identitystore.CredentialValidationResult;
import jakarta.security.enterprise.identitystore.CredentialValidationResult.Status;
import jakarta.security.enterprise.identitystore.RememberMeIdentityStore;
import jakarta.servlet.http.HttpServletRequest;

import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityTokenType;

/**
 * Vends and validates the remember me tokens of {@code jakarta.security.enterprise.authentication.mechanism.http.RememberMe} by the {@link SecurityTokenStore}
 * of the application. The cookie holds the token; the store holds only its hash.
 */
@ApplicationScoped
class RememberMeStore implements RememberMeIdentityStore {

    private static final int TOKEN_BYTES = 32;
    private static final String HASH_ALGORITHM = "SHA-256";
    private static final SecureRandom RANDOM = new SecureRandom();

    @Inject
    private TokenStores tokenStores;

    @Inject
    private UserStores userStores;

    @Inject
    private HttpServletRequest request;

    @Override
    public String generateLoginToken(CallerPrincipal callerPrincipal, Set<String> groups) {
        var tokenStore = tokenStores.get();
        var user = userStores.get().findByCallerName(callerPrincipal.getName())
            .orElseThrow(() -> new IllegalStateException("No user by caller name " + callerPrincipal.getName()));
        var token = generateToken();
        tokenStore.deleteStale(user, null);
        tokenStore.persist(user, hash(token), SecurityTokenType.REMEMBER_ME, Instant.now().plus(SecuritySettings.current().getRememberMeMaxAge()));
        return token;
    }

    /**
     * Validates the token of the cookie. When valid, it changes the session ID, so that an ID which leaked before login is of no use: not every server does
     * that on a login by {@code RememberMe}.
     */
    @Override
    public CredentialValidationResult validate(RememberMeCredential credential) {
        var result = tokenStores.find()
            .flatMap(tokenStore -> tokenStore.find(hash(credential.getToken()), SecurityTokenType.REMEMBER_ME))
            .map(token -> new CredentialValidationResult(new CallerPrincipal(token.getUser().getCallerName()), token.getUser().getCallerGroups()))
            .orElse(INVALID_RESULT);

        if (result.getStatus() == Status.VALID && request.getSession(false) != null) {
            request.changeSessionId();
        }

        return result;
    }

    @Override
    public void removeLoginToken(String token) {
        tokenStores.find().ifPresent(tokenStore -> tokenStore.delete(hash(token)));
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static String generateToken() {
        var bytes = new byte[TOKEN_BYTES];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /**
     * Returns the Base64 of the SHA-256 of the given token: 44 characters.
     */
    private static String hash(String token) {
        try {
            return Base64.getEncoder().encodeToString(MessageDigest.getInstance(HASH_ALGORITHM).digest(token.getBytes(US_ASCII)));
        }
        catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

}
