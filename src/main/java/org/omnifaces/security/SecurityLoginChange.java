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
 * Tells what changed in how a user logs in, see {@link SecurityMailer#sendLoginChangeNotice(SecurityUser, SecurityLoginChange)}.
 */
public enum SecurityLoginChange {

    /** The user changed the password, by {@link SecurityAuthenticator#changePassword(String, String)}. */
    PASSWORD_CHANGED,

    /**
     * The user set a new password by a password reset link, by {@link SecurityAuthenticator#resetPassword(String, String)}, which also unlinks every login by a
     * provider.
     */
    PASSWORD_RESET,

    /** The user turned MFA on, by {@link SecurityAuthenticator#enableMfa(String, String)}. */
    MFA_ENABLED,

    /** The user turned MFA off, by {@link SecurityAuthenticator#disableMfa(String)}. */
    MFA_DISABLED,

    /** The user got new recovery codes instead of the old ones, by {@link SecurityAuthenticator#replaceRecoveryCodes(String)}. */
    RECOVERY_CODES_REPLACED,

    /**
     * The user linked a login by a provider, by {@link SecurityAuthenticator#linkProvider(String, String)} or
     * {@link SecurityAuthenticator#confirmProviderLink()}, so that it logs in from now on.
     */
    PROVIDER_LINKED,

    /** The user unlinked the logins by a provider, by {@link SecurityAuthenticator#unlinkProvider(String)}. */
    PROVIDER_UNLINKED

}
