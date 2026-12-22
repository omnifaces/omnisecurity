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
 * Tells how a login by a {@link SecurityOAuthProvider}, or the linking of one, ended, see {@link SecurityAuthenticator#consumeProviderStatus()}. A login which
 * succeeds has none.
 */
public enum SecurityProviderStatus {

    /** The login failed: the user canceled it, it took too long, or the provider refused it. */
    LOGIN_FAILED,

    /** {@link SecurityConfig#clientRateLimit()} or {@link SecurityConfig#linkRateLimit()} refused it. */
    RATE_LIMITED,

    /**
     * No user is linked to the login. When a user has the email of the login, the provider verified that email, and the user logs in in another way within 10
     * minutes in the same session, then {@link SecurityAuthenticator#getProviderLink()} offers to link it.
     */
    NOT_LINKED,

    /**
     * As {@link #EMAIL_VERIFICATION_SENT}, but nothing is mailed, because the application has no {@link SecurityMailer}. When the email is of another user,
     * that user can link the login by {@link SecurityAuthenticator#linkProvider(String, String)}. It does not tell whether the email is registered.
     */
    EMAIL_NOT_VERIFIED,

    /**
     * The email is not verified yet, see {@link SecurityConfig#emailVerificationRequired()}, or the user must set up MFA, which needs a verified email. The
     * user of the login, also a new one, gets an email verification link. When the email is of another user, nothing is mailed, and that user can link the
     * login by {@link SecurityAuthenticator#linkProvider(String, String)}. Show the same message for both, so that it does not tell whether the email is
     * registered.
     */
    EMAIL_VERIFICATION_SENT,

    /** The user must have MFA, has none, and may not set it up at login, see {@link SecurityUser#isMfaSetupAllowedAtLogin()}. */
    MFA_SETUP_REFUSED,

    /** The login is linked to the logged-in user. */
    LINKED,

    /** The login is not linked to the logged-in user: the user canceled it, the provider refused it, or it is linked to another user. */
    LINK_FAILED

}
