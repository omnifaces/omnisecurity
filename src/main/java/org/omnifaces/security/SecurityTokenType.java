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

/**
 * The type of a {@link SecurityToken}. A lookup names the type it accepts, so a token of another type is never accepted.
 */
public enum SecurityTokenType {

    /**
     * Logs in again after the session expired, see {@link SecurityConfig#rememberMeMaxAge()}. Lives long, and is replaced by a new one on each login by its
     * cookie, see {@link #REMEMBER_ME_ROTATED}. The new one expires when the old one would, unless {@link SecurityConfig#rememberMeSliding()}.
     */
    REMEMBER_ME,

    /**
     * A remember me token which a login by its cookie replaced by a new one. It logs in for a minute more, for requests which were sent with it at the same
     * time. Used after that, or by a logout, it is taken as stolen, and all remember me tokens of its user are deleted. That also happens when the response
     * with the new token did not reach the browser, e.g. because the user navigated away. It stays until it expires, {@link SecurityConfig#rememberMeMaxAge()}
     * after its rotation, for this detection: {@link SecurityTokenStore#deleteStale} must therefore delete it only by its expiry or by its type.
     */
    REMEMBER_ME_ROTATED,

    /**
     * Verifies once by a link that the user controls its email, see {@link SecurityAuthenticator#sendEmailVerification(String)}. Lives a day by default, and is
     * deleted on use.
     */
    EMAIL_VERIFICATION,

    /**
     * Sets a new password once by a link, see {@link SecurityAuthenticator#sendPasswordReset(String)}. Lives an hour by default, and is deleted on use.
     */
    PASSWORD_RESET,

    /**
     * Changes the email of a logged-in user once by a link, see {@link SecurityAuthenticator#sendEmailChange(String, String)}. Lives an hour by default, and is
     * deleted on use.
     */
    EMAIL_CHANGE,

    /**
     * Undoes an email change once by a link which is mailed to the old email, see {@link SecurityAuthenticator#undoEmailChange(String, String)}. Lives as long
     * as {@link SecurityConfig#emailChangeUndoGracePeriod()}, seven days by default, and is deleted on use, and when the user changes back to the old email. A
     * password change, a password reset and {@link SecurityAuthenticator#revokeLogins(SecurityUser)} leave it alone, because a thief can do these too. A
     * password reset by the new email which is used at the very moment of the undo can still win from its new password; the old email is then restored
     * nevertheless, so the user can reset the password by it.
     */
    EMAIL_CHANGE_UNDO,

    /**
     * Records an email change, for {@link SecurityConfig#emailChangeUndoGracePeriod()}, so that the user cannot change the email again, and nobody else gets
     * the old one. It is no token: its hash is a marker made of the ID of the user, of the old email, or of the old email without {@code +tag}, so each change
     * stores up to three. They are deleted when the change is undone, and when the user changes back to the old email.
     */
    EMAIL_CHANGE_LIMIT,

    /**
     * Deletes the account of a logged-in user once by a link, see {@link SecurityAuthenticator#sendAccountDeletion(String, String)}. Lives an hour by default,
     * and is deleted on use.
     */
    ACCOUNT_DELETION,

    /**
     * Stands in once for the code of an authenticator app, see {@link SecurityAuthenticator#enableMfa(String, String)}. Lives 100 years, so practically
     * forever, and is deleted on use, when the user gets new ones, and when MFA is turned off.
     */
    RECOVERY_CODE,

    /** Logs in once by a link, see {@link SecurityAuthenticator#sendMagicLink(String)}. Lives short and is deleted on use. */
    MAGIC_LINK;

}
