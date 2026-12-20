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
 * The type of a {@link SecurityOAuthProvider}. OmniSecurity provides default URLs, scopes and claims for every type but {@link #CUSTOM}. Those with defaults
 * only need a client ID and a client secret, and any other attribute you set overrides its default.
 */
public enum SecurityOAuthProviderType {

    /**
     * Google. It offers a way to let the user pick an account. It tells whether an email is verified.
     */
    GOOGLE,

    /**
     * GitHub. It offers a way to let the user pick an account. It tells whether an email is verified.
     */
    GITHUB,

    /**
     * Microsoft. It offers a way to let the user pick an account. It does not tell whether an email is verified.
     */
    MICROSOFT,

    /**
     * Facebook. It offers no way to let the user pick an account: it may use the one with which the browser is logged in there. It does not tell whether an
     * email is verified.
     */
    FACEBOOK,

    /**
     * LinkedIn. It offers no way to let the user pick an account: it may use the one with which the browser is logged in there. It tells whether an email is
     * verified.
     */
    LINKEDIN,

    /**
     * Any other provider. It needs a {@link SecurityOAuthProvider#name()} and its URLs. Its scope and its claims default to those of OpenID Connect.
     */
    CUSTOM

}
