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

import org.omnifaces.security.SecurityOAuthProvider;
import org.omnifaces.security.SecurityOAuthProviderType;

/**
 * The evaluated attributes of a {@link SecurityOAuthProvider}, with the defaults of its type filled in.
 *
 * @param type The {@link SecurityOAuthProvider#type()}.
 * @param name The {@link SecurityOAuthProvider#name()}, or its default.
 * @param clientId The {@link SecurityOAuthProvider#clientId()}.
 * @param clientSecret The {@link SecurityOAuthProvider#clientSecret()}.
 * @param scope The {@link SecurityOAuthProvider#scope()}.
 * @param authorizationURL The {@link SecurityOAuthProvider#authorizationURL()}.
 * @param tokenURL The {@link SecurityOAuthProvider#tokenURL()}.
 * @param userInfoURL The {@link SecurityOAuthProvider#userInfoURL()}, or empty when there is none.
 * @param subjectClaim The {@link SecurityOAuthProvider#subjectClaim()}.
 * @param emailClaim The {@link SecurityOAuthProvider#emailClaim()}.
 * @param emailVerifiedClaim The {@link SecurityOAuthProvider#emailVerifiedClaim()}, or empty when there is none.
 */
record Provider(
    SecurityOAuthProviderType type, String name, String clientId, String clientSecret, String scope, String authorizationURL, String tokenURL,
    String userInfoURL, String subjectClaim,
    String emailClaim, String emailVerifiedClaim
) {

    /**
     * Returns the type and the name, without the client secret, so that a log of it does not leak the secret.
     */
    @Override
    public String toString() {
        return Provider.class.getSimpleName() + "[" + name + "]";
    }

}
