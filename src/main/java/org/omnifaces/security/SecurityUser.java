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
package org.omnifaces.security;

import java.util.Set;

/**
 * A user of the application, as OmniSecurity needs to know it. Typically implemented by the user entity.
 * <p>
 * Recommended columns of the user table, next to those the application needs anyway:
 * <table>
 * <caption>Columns of the user table</caption>
 * <tr>
 * <th>Column</th>
 * <th>Type</th>
 * <th>Constraints</th>
 * <th>Purpose</th>
 * </tr>
 * <tr>
 * <td>{@code id}</td>
 * <td>any</td>
 * <td>primary key</td>
 * <td>{@link #getCallerUniqueId()}; never changed and never reused</td>
 * </tr>
 * <tr>
 * <td>{@code email}</td>
 * <td>{@code VARCHAR(254)}</td>
 * <td>not null, unique</td>
 * <td>{@link #getEmail()}, normalized by {@link SecurityUserStore#normalizeEmail(String)}; 254 is the longest address RFC 5321 allows</td>
 * </tr>
 * <tr>
 * <td>{@code email_verified}</td>
 * <td>{@code BOOLEAN}</td>
 * <td>not null, default false</td>
 * <td>{@link #isEmailVerified()}</td>
 * </tr>
 * </table>
 * <p>
 * Recommended columns of a separate table with the credentials of each user, with at most one row per user; a user without one has no password and no MFA:
 * <table>
 * <caption>Columns of the credentials table</caption>
 * <tr>
 * <th>Column</th>
 * <th>Type</th>
 * <th>Constraints</th>
 * <th>Purpose</th>
 * </tr>
 * <tr>
 * <td>{@code user_id}</td>
 * <td>as {@code id} of the user table</td>
 * <td>primary key, foreign key</td>
 * <td>the user</td>
 * </tr>
 * <tr>
 * <td>{@code password_hash}</td>
 * <td>{@code VARCHAR(255)}</td>
 * <td>nullable</td>
 * <td>{@link #getPasswordHash()}; leaves room for the format of any {@code PasswordHash}</td>
 * </tr>
 * <tr>
 * <td>{@code totp_secret}</td>
 * <td>{@code VARCHAR(255)}</td>
 * <td>nullable</td>
 * <td>{@link #getTotpSecret()}, encrypted; only for MFA</td>
 * </tr>
 * <tr>
 * <td>{@code totp_time_step}</td>
 * <td>{@code BIGINT}</td>
 * <td>not null, default 0</td>
 * <td>{@link SecurityUserStore#updateTotpTimeStep(SecurityUser, long)}; only for MFA</td>
 * </tr>
 * <tr>
 * <td>{@code login_failures}</td>
 * <td>{@code INTEGER}</td>
 * <td>not null, default 0</td>
 * <td>{@link #getLoginFailures()}; only for {@link SecurityConfig#maxLoginFailures()}</td>
 * </tr>
 * </table>
 * <p>
 * Why a separate table: when the application saves the user, e.g. with a new name, while the user changes the password, the save does not write the old
 * password hash back. It is not required. You can also add these columns, except {@code user_id}, to the user table. On Hibernate, the user entity then needs
 * {@code @DynamicUpdate} to prevent the same.
 * <p>
 * Keep {@code email_verified} in the user table, next to {@code email}: {@link SecurityUserStore#markEmailVerified(SecurityUser)} must compare the one and
 * change the other at once.
 * <p>
 * The groups of {@link #getCallerGroups()} typically come from a separate table with {@code user_id} and {@code group_name}, unique together. When
 * {@link #getCallerUniqueId()} returns another column than {@code id}, that column must be not null and unique as well.
 * <p>
 * The recommended Jakarta Persistence entity implementations:
 *
 * <pre>
 * &#64;Entity
 * &#64;Table(name = "users")
 * public class YourUser implements SecurityUser {
 *
 *     &#64;Id
 *     &#64;GeneratedValue
 *     private Long id;
 *
 *     &#64;Column(nullable = false, unique = true, length = 254)
 *     private String email;
 *
 *     &#64;Column(name = "email_verified", nullable = false)
 *     private boolean emailVerified;
 *
 *     &#64;OneToOne(mappedBy = "user", cascade = CascadeType.ALL)
 *     private YourCredentials credentials = new YourCredentials(this);
 *
 *     &#64;ElementCollection(fetch = FetchType.EAGER)
 *     &#64;CollectionTable(name = "user_groups", joinColumns = &#64;JoinColumn(name = "user_id"))
 *     &#64;Column(name = "group_name", nullable = false)
 *     private Set&lt;String&gt; callerGroups = new HashSet&lt;&gt;();
 *
 *     &#64;Override
 *     public String getCallerUniqueId() {
 *         return String.valueOf(id);
 *     }
 *
 *     &#64;Override
 *     public String getPasswordHash() {
 *         return credentials == null ? null : credentials.getPasswordHash(); // An existing user may lack a row.
 *     }
 *
 *     public void ensureCredentials() {
 *         if (credentials == null) {
 *             credentials = new YourCredentials(this);
 *         }
 *     }
 *
 *     public void setPasswordHash(String passwordHash) {
 *         ensureCredentials();
 *         credentials.setPasswordHash(passwordHash);
 *     }
 *
 *     &#64;Override
 *     public String getTotpSecret() { // Only for MFA.
 *         return credentials == null ? null : credentials.getTotpSecret();
 *     }
 *
 *     &#64;Override
 *     public int getLoginFailures() { // Only for maxLoginFailures.
 *         return credentials == null ? 0 : credentials.getLoginFailures();
 *     }
 *
 *     // Other getters and setters.
 * }
 *
 * &#64;Entity
 * &#64;Table(name = "credentials")
 * public class YourCredentials {
 *
 *     &#64;Id
 *     private Long userId;
 *
 *     &#64;MapsId
 *     &#64;OneToOne
 *     &#64;JoinColumn(name = "user_id")
 *     private YourUser user;
 *
 *     &#64;Column(name = "password_hash", length = 255)
 *     private String passwordHash;
 *
 *     // Only for MFA.
 *
 *     &#64;Column(name = "totp_secret", length = 255)
 *     private String totpSecret;
 *
 *     &#64;Column(name = "totp_time_step", nullable = false)
 *     private long totpTimeStep;
 *
 *     // Only for maxLoginFailures.
 *
 *     &#64;Column(name = "login_failures", nullable = false)
 *     private int loginFailures;
 *
 *     protected YourCredentials() {
 *         // Required by Jakarta Persistence.
 *     }
 *
 *     YourCredentials(YourUser user) {
 *         this.user = user;
 *     }
 *
 *     // Getters, and a setter of the password hash.
 * }
 * </pre>
 * <p>
 * On Hibernate, also annotate {@code YourUser} with {@code org.hibernate.annotations.DynamicUpdate}. Hibernate otherwise writes all columns of a changed
 * entity: when the application saves e.g. a new name while the user verifies the email, the save would make the email unverified again. When the credentials
 * are columns of the user table, the save would also write the old password hash and TOTP secret back.
 */
public interface SecurityUser {

    /**
     * Returns the unique ID of this user, e.g. the primary key. It never changes, and no other user ever gets it, also not after this user is deleted.
     * OmniSecurity finds the logged-in user again by it, see {@link SecurityUserStore#findByCallerUniqueId(String)}. It is also the name of the caller
     * principal, so {@code getRemoteUser()} returns it after login.
     * <p>
     * An email is unique as well, but it usually does not fit, because a user can change it, and another user can then get it:
     * <ul>
     * <li>When the ID of a user changes, every session of the user is logged out, with {@link SecurityConfig#refreshLoginOnUserChange()}.
     * <li>When another user gets the ID, a session of the earlier user can go on as that other user. Only a different password hash or TOTP secret prevents it,
     * and users who log in by a provider or a magic link may have neither.
     * </ul>
     * <p>
     * When your application never lets a user change the email, and never gives the email of a deleted user to a new one, you can return {@link #getEmail()}
     * here. Then let {@link SecurityUserStore#findByCallerUniqueId(String)} delegate to {@link SecurityUserStore#findByEmail(String)}.
     *
     * @return The unique ID of this user, never {@code null} for a stored user.
     */
    String getCallerUniqueId();

    /**
     * Returns the groups of this user, which the container maps to roles.
     *
     * @return The groups of this user, empty when it has none, never {@code null}.
     */
    Set<String> getCallerGroups();

    /**
     * Returns the email of this user, by which it logs in.
     *
     * @return The email of this user, never {@code null}.
     */
    String getEmail();

    /**
     * Returns whether this user proved to control its email, by an email verification link, see {@link SecurityAuthenticator#sendEmailVerification(String)} and
     * {@link SecurityUserStore#markEmailVerified(SecurityUser)}. Unless {@link SecurityConfig#emailVerificationRequired()} is {@code false}, a user whose email
     * is not verified cannot log in: not by password, not by magic link, not by a provider, not by a check of the application, and not by remember me. When
     * your application changes the email by itself, and not by {@link SecurityAuthenticator#sendEmailChange(String, String)}, return {@code false} again after
     * it, and send a new verification link: a link which was sent to the old email no longer works.
     *
     * @return Whether the email of this user is verified.
     */
    boolean isEmailVerified();

    /**
     * Returns the hash of the password of this user, as generated by {@link SecurityPasswords#hash(String)}.
     *
     * @return The hash of the password of this user, or {@code null} when this user has no password.
     */
    String getPasswordHash();

    /**
     * Returns the TOTP (time-based one-time password) secret, which this user shares with its authenticator app, as
     * {@link SecurityUserStore#createTotpSecret(SecurityUser, String, long)} got it. When it is not {@code null}, the user has MFA: a login by password, by
     * link, or by a provider also needs a code, see {@link SecurityAuthenticator#loginByCode(String)}. The default returns {@code null}.
     * <p>
     * The secret is encrypted with {@link SecurityConfig#totpSecretKey()}. Return it as it was stored.
     *
     * @return The encrypted secret, or {@code null} when this user has no MFA.
     */
    default String getTotpSecret() {
        return null;
    }

    /**
     * Returns how many wrong passwords and MFA codes were given for this user in a row, as counted by {@link SecurityUserStore#addLoginFailure(SecurityUser)}.
     * OmniSecurity calls it only when {@link SecurityConfig#maxLoginFailures()} is on. The default throws {@link UnsupportedOperationException}.
     *
     * @return How many wrong passwords and MFA codes were given for this user in a row.
     */
    default int getLoginFailures() {
        throw new UnsupportedOperationException("Please implement SecurityUser#getLoginFailures so that we can limit login failures.");
    }

    /**
     * Returns whether this user must have MFA, e.g. {@code true} for every user, or {@code getCallerGroups().contains("ADMIN")} for administrators only. Such a
     * user who has none yet is logged in by password, link or provider only after setting it up, see {@link SecurityAuthenticator#isMfaSetupPending()} and
     * {@link #isMfaSetupAllowedAtLogin()}, and only when its email is verified. Its remember me cookie no longer logs in, and with
     * {@link SecurityConfig#refreshLoginOnUserChange()}, its sessions are logged out on their next request, except a session of
     * {@link SecurityAuthenticator#loginVerifiedUser(SecurityUser, boolean)}. Do not return {@code false} because the application verifies this user by itself,
     * e.g. by a passkey: a login by password would then need no second step either. The default returns {@code false}.
     *
     * @return Whether this user must have MFA.
     */
    default boolean isMfaRequired() {
        return false;
    }

    /**
     * Returns whether this user, who must have MFA by {@link #isMfaRequired()} but has none yet, may set it up while logging in, with only the first step done:
     * the password, a link or a provider. The default returns {@code true}, because a new user must start somewhere. It has no effect on a user who has MFA
     * already, or who need not have it.
     * <p>
     * The risk of that setup is that whoever knows the password of such a user can link an authenticator app of their own. For most users, that ends once they
     * set up MFA. It never ends for a user who does not, because the application verifies the user by itself, e.g. by a passkey, see
     * {@link SecurityAuthenticator#loginVerifiedUser(SecurityUser, boolean)}. So return {@code false} for such a user, e.g. {@code passkeys.isEmpty()}. A login
     * by password, link or provider then fails, which {@link SecurityAuthenticator#isMfaSetupRefused()} tells apart from a wrong password, and only the check
     * of the application logs the user in. Once logged in, the user can still turn MFA on by {@link SecurityAuthenticator#enableMfa(String, String)}.
     * <p>
     * OmniSecurity calls it outside the transaction of the {@link SecurityUserStore}, so what it reads must be loaded already: with Jakarta Persistence, make
     * such a collection eager. It must also be up to date when the persistence provider caches the user across requests: whoever adds or removes a passkey must
     * do so in this collection too.
     *
     * @return Whether this user may set up MFA while logging in.
     */
    default boolean isMfaSetupAllowedAtLogin() {
        return true;
    }

}
