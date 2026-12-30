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

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.Serializable;
import java.net.URI;
import java.net.URLEncoder;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.logging.Logger;

import javax.crypto.SecretKey;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.servlet.http.HttpServletRequest;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.SecurityTotpSetup;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

/**
 * The second step of a login, by a {@link Totp} code or a recovery code: holds a login back until it is done, verifies the codes, and turns MFA on and off.
 */
@ApplicationScoped
public class Mfa {

    private static final Logger logger = Logger.getLogger(Mfa.class.getName());

    private static final String USER_NOT_FOUND = "No user by caller unique ID %s, so its login is refused. " + SessionLoginInterceptor.CALLER_UNIQUE_ID_HINT;
    private static final String SETUP_KEY = Mfa.class.getName() + ".SETUP";
    private static final String WRONG_PASSWORD_KEY = Mfa.class.getName() + ".WRONG_PASSWORD";
    private static final String WRONG_CODE_KEY = Mfa.class.getName() + ".WRONG_CODE";
    private static final String URI_FORMAT = "otpauth://totp/%1$s:%2$s?secret=%3$s&issuer=%1$s&algorithm=SHA1&digits=" + Totp.DIGITS + "&period="
        + Totp.TIME_STEP_SECONDS;
    private static final String PLUS = "+";
    private static final String ENCODED_SPACE = "%20";
    private static final Duration RECOVERY_CODE_MAX_AGE = Duration.ofDays(36_500);
    private static final long BEFORE_ANY_TIME_STEP = 0;
    private static final String SECRET_NOT_RETURNED = "Right after SecurityUserStore#createTotpSecret, SecurityUserStore#findByCallerUniqueId must return a user"
        + " whose SecurityUser#getTotpSecret returns the secret as it was given, but it did not. User: %s.";

    @Inject
    private UserStores userStores;

    @Inject
    private TokenStores tokenStores;

    @Inject
    private PasswordChanger passwordChanger;

    @Inject
    private RateLimits rateLimits;

    /**
     * The secret which the session offers to the user with the given caller unique ID, until a code confirms it, or the password or the MFA of the user
     * changes: the given stamp is that of the user, see {@link SessionLoginInterceptor#stampOf(SecurityUser)}.
     */
    private record Setup(String callerUniqueId, String stamp, String secret) implements Serializable {

        /**
         * Returns the type and the caller unique ID, without the secret, so that a log of it does not leak the secret.
         */
        @Override
        public String toString() {
            return Setup.class.getSimpleName() + "[" + callerUniqueId + "]";
        }

    }

    /**
     * Returns the given user of the first step of a login, unless its login needs a second step: then it starts a {@link PendingLogin}, and returns empty. It
     * also returns empty when {@link PendingLogin#refuses(SecurityUser)} the user, and marks the request, see {@link #isSetupRefused(HttpServletRequest)}. It
     * decides by the user as stored now, and returns empty when it is gone, or when its password changed since the first step: that change ends every login
     * before it. A user who must set up MFA while its email is not verified is refused as well, and marks the request, see {@link UnverifiedLogin}.
     *
     * @param request The request which logs in.
     * @param user The user whom the first step verified, if any.
     * @param byPassword Whether the first step was the password.
     * @param rememberMe Whether the login lasts beyond the session.
     * @return The user to log in now, if any.
     */
    Optional<SecurityUser> holdBack(HttpServletRequest request, Optional<SecurityUser> user, boolean byPassword, boolean rememberMe) {
        if (user.isEmpty()) {
            return user;
        }

        var verified = user.get();
        var found = userStores.get().findByCallerUniqueId(verified.getCallerUniqueId());

        if (found.isEmpty()) {
            logger.warning(() -> String.format(USER_NOT_FOUND, verified.getCallerUniqueId()));
            return Optional.empty();
        }

        var current = found.get();

        if (!Objects.equals(current.getPasswordHash(), verified.getPasswordHash())) {
            return Optional.empty();
        }

        if (PendingLogin.refuses(current)) {
            PendingLogin.markRefused(request);
            return Optional.empty();
        }

        if (PendingLogin.needsSetup(current) && !current.isEmailVerified()) {
            UnverifiedLogin.mark(request);
            return Optional.empty();
        }

        if (PendingLogin.isNeeded(current)) {
            PendingLogin.start(request, current, byPassword, rememberMe, settingsOf(request).getMfaMaxAge());
            return Optional.empty();
        }

        SessionLoginInterceptor.stampBy(request, current);
        return Optional.of(current);
    }

    /**
     * Returns whether the login of the given request waits for a code.
     *
     * @param request The request.
     * @return Whether the login of the given request waits for a code.
     */
    public boolean isPending(HttpServletRequest request) {
        return PendingLogin.find(request).filter(pending -> !pending.setup()).isPresent();
    }

    /**
     * Returns whether the login of the given request waits for the setup of MFA.
     *
     * @param request The request.
     * @return Whether the login of the given request waits for the setup of MFA.
     */
    public boolean isSetupPending(HttpServletRequest request) {
        return PendingLogin.find(request).filter(PendingLogin::setup).isPresent();
    }

    /**
     * Returns whether a login in the given request failed only because its user must have MFA, has none, and may not set it up at login.
     *
     * @param request The request.
     * @return Whether a login in the given request failed only because of that.
     */
    public boolean isSetupRefused(HttpServletRequest request) {
        return PendingLogin.isRefused(request);
    }

    /**
     * Returns whether the given request did the first step of a login which now waits for its second step.
     *
     * @param request The request.
     * @return Whether the given request did the first step of a login which now waits for its second step.
     */
    public boolean isStarted(HttpServletRequest request) {
        return PendingLogin.isStarted(request);
    }

    /**
     * Forgets the login which waits in the session of the given request, if any.
     *
     * @param request The request.
     */
    public void forgetPending(HttpServletRequest request) {
        PendingLogin.forget(request);
    }

    /**
     * Returns the user of the given pending login. When the user is gone, changed the password or the secret, may no longer log in, or logs in by a password
     * which {@link LoginFailures} blocks meanwhile, it forgets the pending login, and returns empty.
     */
    private Optional<SecurityUser> findUser(HttpServletRequest request, PendingLogin pending) {
        var user = userStores.get().findByCallerUniqueId(pending.callerUniqueId())
            .filter(
                found -> pending.stamp().equals(SessionLoginInterceptor.stampOf(found)) && !UnverifiedLogin.refuses(request, found)
                    && !PendingLogin.refuses(found) && !(pending.byPassword() && LoginFailures.isBlocked(settingsOf(request), found))
            );

        if (user.isEmpty()) {
            PendingLogin.forget(request);
        }

        return user;
    }

    /**
     * Returns the credential which finishes the login which waits for a code in the session of the given request, when the given code is valid, and uses the
     * code up.
     *
     * @param request The request.
     * @param code The code, as the user typed it.
     * @return The credential, if a login waits for a code, the rate limits let the attempt through, and the code is valid.
     * @throws IllegalStateException When a code of an authenticator app is given while {@link SecurityConfig#totpSecretKey()} is missing, invalid or another
     * one than the secret was stored with.
     */
    public Optional<PendingLoginCredential> verifyPending(HttpServletRequest request, String code) {
        var pending = PendingLogin.find(request).filter(found -> !found.setup());

        if (pending.isEmpty() || !rateLimits.allowsClient(request)) {
            return Optional.empty();
        }

        return findUser(request, pending.get())
            .filter(user -> verify(request, user, code, pending.get().byPassword()))
            .map(user -> new PendingLoginCredential(user, pending.get().rememberMe()));
    }

    /**
     * Returns whether the given code of the given user, who has MFA, is valid, and uses it up. It counts for {@link LoginFailures}. When these block the
     * password by now, a valid code is refused as well when it is blockable: codes which are sent at the same time could else go past the maximum. A code is
     * blockable when the login waits for it after the password, or the user is logged in already, and not after a link or a provider.
     */
    private boolean verify(HttpServletRequest request, SecurityUser user, String code, boolean blockable) {
        if (code == null || !rateLimits.allowsMfa(request, user.getCallerUniqueId())) {
            return false;
        }

        var right = useUp(request, user, MfaCodes.normalize(code));

        if (right && LoginFailures.isBlockedNow(userStores.get(), settingsOf(request), user)) {
            return !blockable;
        }

        LoginFailures.count(userStores.get(), settingsOf(request), user, right);
        return right;
    }

    private boolean useUp(HttpServletRequest request, SecurityUser user, String normalized) {
        if (MfaCodes.isTotp(normalized)) {
            var secret = TotpSecrets.decrypt(secretKey(request), user.getTotpSecret());
            return Totp.verify(secret, normalized, Instant.now(), timeStep -> userStores.get().updateTotpTimeStep(user, timeStep)).isPresent();
        }

        var hash = Tokens.hash(normalized);
        return tokenStores.find().filter(tokenStore -> isRecoveryCodeOf(tokenStore, user, hash) && tokenStore.delete(hash)).isPresent();
    }

    /**
     * Returns whether the given logged-in user can turn MFA on: it has none, its email is verified, it has a password to confirm that by, and its session does
     * not end because it must have MFA.
     *
     * @param request The request of the logged-in user.
     * @param user The logged-in user.
     * @return Whether the given logged-in user can turn MFA on.
     */
    public boolean isSetupAvailable(HttpServletRequest request, SecurityUser user) {
        return isSetupPossible(user) && user.getPasswordHash() != null && !SessionLoginInterceptor.endsWithoutMfa(request, user);
    }

    /**
     * Returns whether the given user has no MFA yet, and a verified email: whoever signs up with the email of another person could else lock out that person,
     * as a password reset leaves MFA on.
     */
    private static boolean isSetupPossible(SecurityUser user) {
        return user.getTotpSecret() == null && user.isEmailVerified();
    }

    /**
     * Returns the user who can set up MFA in the given request: the given logged-in user, see {@link #isSetupAvailable(HttpServletRequest, SecurityUser)}, else
     * the one whose login waits for the setup.
     */
    private Optional<SecurityUser> findSetupUser(HttpServletRequest request, Optional<SecurityUser> loggedIn) {
        if (loggedIn.isPresent()) {
            return loggedIn.filter(user -> isSetupAvailable(request, user));
        }

        return PendingLogin.find(request)
            .filter(PendingLogin::setup)
            .flatMap(pending -> findUser(request, pending))
            .filter(Mfa::isSetupPossible);
    }

    /**
     * Returns the secret which the session of the given request offers to the user who can set up MFA in it, a new one when it offers none yet.
     *
     * @param request The request.
     * @param loggedIn The logged-in user, if any.
     * @return The secret and its URI, if a user can set up MFA in the given request.
     * @throws IllegalStateException When a user can set up MFA but the application has no {@link SecurityTokenStore}, or {@link SecurityConfig#totpSecretKey()}
     * is missing or invalid, or when {@link SecurityConfig#totpIssuer()} is empty and a configured {@link SecurityConfig#baseURL()} is invalid.
     */
    public Optional<SecurityTotpSetup> getSetup(HttpServletRequest request, Optional<SecurityUser> loggedIn) {
        if (loggedIn.isPresent() && !SessionLoginInterceptor.isCurrent(userStores.get(), request, loggedIn.get())) {
            return Optional.empty();
        }

        return findSetupUser(request, loggedIn).map(user -> {
            tokenStores.require(); // Nobody scans a secret with which MFA cannot be turned on.
            secretKey(request);
            var secret = findSecret(request, user).orElseGet(() -> {
                var generated = Totp.generateSecret();
                request.getSession().setAttribute(SETUP_KEY, new Setup(user.getCallerUniqueId(), SessionLoginInterceptor.stampOf(user), generated));
                return generated;
            });
            var issuer = encode(SecuritySettings.of(request.getServletContext()).getTotpIssuer(request));
            return new SecurityTotpSetup(secret, URI.create(String.format(URI_FORMAT, issuer, encode(user.getEmail()), secret)));
        });
    }

    /**
     * The outcome of turning MFA on.
     *
     * @param user The user, who has MFA now.
     * @param recoveryCodes The recovery codes.
     * @param login The credential which finishes the login which waited for the setup, if any.
     */
    public record Enabled(SecurityUser user, List<String> recoveryCodes, Optional<PendingLoginCredential> login) {

        /**
         * Returns the type, without the recovery codes, so that a log of it does not leak them.
         */
        @Override
        public String toString() {
            return Enabled.class.getSimpleName();
        }

    }

    /**
     * Turns MFA on for the user who can set it up in the given request, when the given code confirms the secret of {@link #getSetup}. A logged-in user must
     * give the current password, so one without a password cannot turn it on. It stores the secret encrypted, unless another request did so first, gives the
     * login of the session the new stamp, so that only the other sessions of the user are logged out, changes the session ID, stores new recovery codes, and
     * forgets every login with remember me of the user, also the one of the given request, because its cookie may be copied. When a store throws after the
     * secret is stored, or the user does not return it, it deletes the secret again, and the exception propagates. When the password of the user changed
     * meanwhile, e.g. by a reset, it deletes the secret again as well, and returns empty: else whoever knew the old password would keep the login, and lock out
     * the user.
     *
     * @param request The request.
     * @param loggedIn The logged-in user, if any.
     * @param currentPassword The current password, for a logged-in user.
     * @param code The code, as the user typed it.
     * @return The outcome, or empty when it is refused.
     * @throws IllegalStateException When the application has no {@link SecurityTokenStore}, when {@link SecurityConfig#totpSecretKey()} is missing or invalid,
     * or when {@link SecurityUser#getTotpSecret()} does not return the stored secret.
     * @throws UnsupportedOperationException When the {@link SecurityUserStore} does not support MFA.
     */
    public Optional<Enabled> enable(HttpServletRequest request, Optional<SecurityUser> loggedIn, String currentPassword, String code) {
        var tokenStore = tokenStores.get();
        var secretKey = secretKey(request);
        var found = findSetupUser(request, loggedIn);
        var secret = found.flatMap(user -> findSecret(request, user));

        if (secret.isEmpty() || code == null || !allowsEnable(request, loggedIn, currentPassword)) {
            return Optional.empty();
        }

        var user = found.get();
        var normalized = MfaCodes.normalize(code);

        if (!rateLimits.allowsMfa(request, user.getCallerUniqueId()) || !MfaCodes.isTotp(normalized)) {
            return Optional.empty();
        }

        var confirmed = Totp.verify(secret.get(), normalized, Instant.now(), timeStep -> true);

        if (confirmed.isEmpty()) {
            return Optional.empty();
        }

        var encrypted = TotpSecrets.encrypt(secretKey, secret.get());
        SessionLoginInterceptor.prepareStamp(request, user.getPasswordHash(), encrypted);

        RememberMeStore.forget(tokenStore, user); // Also below: see PasswordChanger#changeAndForget.

        if (!storeSecret(userStores.get(), user, encrypted, confirmed.getAsLong())) {
            return Optional.empty();
        }

        try {
            SessionLoginInterceptor.restamp(request, user.getPasswordHash(), encrypted);
            var stored = findStored(userStores.get(), user, encrypted);

            if (!Objects.equals(stored.getPasswordHash(), user.getPasswordHash())) {
                deleteSecret(request, user, TokenLinks.NOTHING);
                return Optional.empty();
            }

            var recoveryCodes = storeRecoveryCodes(tokenStore, user);
            RememberMeStore.forget(tokenStore, user);
            Sessions.remove(request, SETUP_KEY);
            return Optional.of(new Enabled(stored, recoveryCodes, findLogin(request, loggedIn, stored)));
        }
        catch (Exception e) { // An interceptor of the application may rethrow a checked exception without declaring it.
            undoEnable(request, user, e);
            throw e;
        }
    }

    /**
     * Returns the credential which finishes the login of the given user, who has MFA now, and whose login waits for the setup in the given request, unless a
     * user is logged in.
     */
    private static Optional<PendingLoginCredential> findLogin(HttpServletRequest request, Optional<SecurityUser> loggedIn, SecurityUser user) {
        return (loggedIn.isPresent() ? Optional.<PendingLogin>empty() : PendingLogin.find(request))
            .map(pending -> new PendingLoginCredential(user, pending.rememberMe()));
    }

    /**
     * Turns MFA off again for the given user after turning it on failed halfway by the given exception, so that nobody has MFA without having seen the recovery
     * codes. When that fails too, it adds the failure to the given exception as suppressed.
     */
    private void undoEnable(HttpServletRequest request, SecurityUser user, Exception failure) {
        try {
            deleteSecret(request, user, TokenLinks.NOTHING);
        }
        catch (Exception e) {
            failure.addSuppressed(e);
        }
    }

    /**
     * Deletes the secret of the given user, runs the given action once that is stored, and gives the login of the session of the given request the new stamp.
     */
    private void deleteSecret(HttpServletRequest request, SecurityUser user, Runnable onStored) {
        SessionLoginInterceptor.prepareStamp(request, user.getPasswordHash(), null);
        userStores.get().deleteTotpSecret(user);
        onStored.run();
        SessionLoginInterceptor.restamp(request, user.getPasswordHash(), null);
    }

    /**
     * Returns whether the client may try to turn MFA on, and the given password is the one of the logged-in user, if any. Marks the given request when the
     * password is wrong.
     */
    private boolean allowsEnable(HttpServletRequest request, Optional<SecurityUser> loggedIn, String currentPassword) {
        if (loggedIn.isEmpty()) {
            return rateLimits.allowsClient(request);
        }

        if (passwordChanger.isConfirmed(request, loggedIn.get(), currentPassword)) {
            return true;
        }

        request.setAttribute(WRONG_PASSWORD_KEY, Boolean.TRUE);
        return false;
    }

    /**
     * Turns MFA off for the given logged-in user, when the given code is valid: deletes the secret and the recovery codes, gives the login of the session the
     * new stamp, so that only the other sessions of the user are logged out, and changes the session ID.
     *
     * @param request The request of the logged-in user.
     * @param user The logged-in user.
     * @param code The code, as the user typed it.
     * @param onStored What to run once MFA is stored as turned off, also when a later step throws.
     * @return Whether MFA is turned off; {@code false} when it was not on, a rate limit refuses it, {@link LoginFailures} blocks the password, the code is not
     * valid, or the session was logged out or got a new ID since the request started.
     * @throws IllegalStateException When a code of an authenticator app is given while {@link SecurityConfig#totpSecretKey()} is missing, invalid or another
     * one than the secret was stored with.
     */
    public boolean disable(HttpServletRequest request, SecurityUser user, String code, Runnable onStored) {
        if (!verifyLoggedIn(request, user, code)) {
            return false;
        }

        deleteSecret(request, user, onStored);
        tokenStores.find().ifPresent(tokenStore -> tokenStore.deleteStale(user, SecurityTokenType.RECOVERY_CODE));
        return true;
    }

    /**
     * Replaces the recovery codes of the given logged-in user, when the given code is valid.
     *
     * @param request The request of the logged-in user.
     * @param user The logged-in user.
     * @param code The code, as the user typed it.
     * @return The new recovery codes; empty when MFA is not on, a rate limit refuses it, {@link LoginFailures} blocks the password, the code is not valid, or
     * the session was logged out or got a new ID since the request started.
     * @throws IllegalStateException When the application has no {@link SecurityTokenStore}, or when a code of an authenticator app is given while
     * {@link SecurityConfig#totpSecretKey()} is missing, invalid or another one than the secret was stored with.
     */
    public List<String> replaceRecoveryCodes(HttpServletRequest request, SecurityUser user, String code) {
        var tokenStore = tokenStores.get();
        return verifyLoggedIn(request, user, code) ? storeRecoveryCodes(tokenStore, user) : List.of();
    }

    /**
     * Returns whether the given code is valid for the given logged-in user, or the user does not have MFA on, so that the password alone does not change how
     * the user logs in. Call it after {@link PasswordChanger#isConfirmed(HttpServletRequest, SecurityUser, String)}, which counts the attempt of the client.
     * When it returns {@code false}, {@link #isWrongCode()} returns {@code true} in the given request.
     *
     * @param request The request of the logged-in user.
     * @param user The logged-in user.
     * @param code The code of the authenticator app, or a recovery code, as the user typed it, for a user who has MFA on.
     * @return Whether the given code is valid, or not needed.
     * @throws IllegalStateException When a code of an authenticator app is given while {@link SecurityConfig#totpSecretKey()} is missing, invalid or another
     * one than the secret was stored with.
     */
    public boolean isConfirmed(HttpServletRequest request, SecurityUser user, String code) {
        if (user.getTotpSecret() == null || verify(request, user, code, true)) {
            return true;
        }

        request.setAttribute(WRONG_CODE_KEY, Boolean.TRUE);
        return false;
    }

    /**
     * Returns whether the given code is valid for the given logged-in user, and its session was not logged out and got no new ID since the request started,
     * e.g. by a password reset: a thief can hold back the body of a request until after that. It is refused while {@link LoginFailures} blocks the password: a
     * stolen session could else try codes without end.
     */
    private boolean verifyLoggedIn(HttpServletRequest request, SecurityUser user, String code) {
        return user.getTotpSecret() != null && SessionLoginInterceptor.isCurrent(userStores.get(), request, user)
            && !LoginFailures.isBlocked(settingsOf(request), user)
            && rateLimits.allowsClient(request) && verify(request, user, code, true);
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns whether turning MFA on failed in the current request because the current password is wrong.
     *
     * @return Whether turning MFA on failed in the current request because the current password is wrong.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public static boolean isWrongPassword() {
        return CurrentExchange.request().getAttribute(WRONG_PASSWORD_KEY) != null;
    }

    /**
     * Returns whether {@link #isConfirmed(HttpServletRequest, SecurityUser, String)} refused the code in the current request.
     *
     * @return Whether the code was refused in the current request.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public static boolean isWrongCode() {
        return CurrentExchange.request().getAttribute(WRONG_CODE_KEY) != null;
    }

    private static SecretKey secretKey(HttpServletRequest request) {
        return settingsOf(request).getTotpSecretKey();
    }

    private static SecuritySettings settingsOf(HttpServletRequest request) {
        return SecuritySettings.of(request.getServletContext());
    }

    /**
     * Replaces the recovery codes of the given user by new ones, stores their hashes, and returns them.
     */
    private static List<String> storeRecoveryCodes(SecurityTokenStore<SecurityUser> tokenStore, SecurityUser user) {
        var recoveryCodes = MfaCodes.generateRecoveryCodes();
        var expires = Instant.now().plus(RECOVERY_CODE_MAX_AGE);
        var hashes = recoveryCodes.stream().map(MfaCodes::normalize).map(Tokens::hash).toList();
        tokenStore.replace(user, hashes, SecurityTokenType.RECOVERY_CODE, expires);
        return recoveryCodes;
    }

    /**
     * Stores the given encrypted secret, and returns whether it did. A store which does not implement the change of the time step throws before the secret is
     * stored, as no login by a code would work. It is asked for a change which applies to no user.
     */
    static boolean storeSecret(SecurityUserStore<SecurityUser> userStore, SecurityUser user, String encrypted, long timeStep) {
        userStore.updateTotpTimeStep(user, BEFORE_ANY_TIME_STEP);
        return userStore.createTotpSecret(user, encrypted, timeStep);
    }

    /**
     * Returns the given user as stored now, with the given encrypted secret.
     *
     * @throws IllegalStateException When the user as stored now does not return that secret.
     */
    static SecurityUser findStored(SecurityUserStore<SecurityUser> userStore, SecurityUser user, String encrypted) {
        return userStore.findByCallerUniqueId(user.getCallerUniqueId())
            .filter(stored -> encrypted.equals(stored.getTotpSecret()))
            .orElseThrow(() -> new IllegalStateException(String.format(SECRET_NOT_RETURNED, user.getClass().getName())));
    }

    private static boolean isRecoveryCodeOf(SecurityTokenStore<SecurityUser> tokenStore, SecurityUser user, String hash) {
        return tokenStore.find(hash, SecurityTokenType.RECOVERY_CODE)
            .filter(token -> user.getCallerUniqueId().equals(token.getUser().getCallerUniqueId()))
            .isPresent();
    }

    /**
     * Returns the secret which the session of the given request offers to the given user, if any. One which it offered to another user, or before the password
     * changed, is never used: whoever had the session then may know it.
     */
    private static Optional<String> findSecret(HttpServletRequest request, SecurityUser user) {
        return Sessions.find(request, SETUP_KEY, Setup.class)
            .filter(setup -> setup.callerUniqueId().equals(user.getCallerUniqueId()) && setup.stamp().equals(SessionLoginInterceptor.stampOf(user)))
            .map(Setup::secret);
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, UTF_8).replace(PLUS, ENCODED_SPACE);
    }

}
