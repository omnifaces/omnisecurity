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
 * A login by a {@link SecurityOAuthProvider} which is not linked to the logged-in user yet, and waits for a confirmation, see
 * {@link SecurityAuthenticator#getProviderLink()}.
 */
public final class SecurityProviderLink {

    private final String provider;
    private final String email;

    /**
     * Creates the link.
     *
     * @param provider The {@link SecurityOAuthProvider#name()}.
     * @param email The email of the user at the provider.
     */
    public SecurityProviderLink(String provider, String email) {
        this.provider = provider;
        this.email = email;
    }

    /**
     * Returns the {@link SecurityOAuthProvider#name()}.
     *
     * @return The {@link SecurityOAuthProvider#name()}.
     */
    public String getProvider() {
        return provider;
    }

    /**
     * Returns the email of the user at the provider.
     *
     * @return The email of the user at the provider.
     */
    public String getEmail() {
        return email;
    }

}
