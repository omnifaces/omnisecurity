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

import java.util.Optional;

/**
 * Finds the user of an access token at a {@link SecurityOAuthProvider} whose {@link SecurityOAuthProvider#userInfoURL()} does not answer it as JSON with a
 * claim for each value, e.g. because it takes two calls. Optional. Must be a CDI bean, and the application may have one at most.
 */
public interface SecurityOAuthUserFinder {

    /**
     * Returns the user of the given access token at the given provider. Limit the time it takes, as the request of the user waits for it. When it throws, the
     * login fails, and a warning is logged.
     *
     * @param provider The {@link SecurityOAuthProvider#name()}.
     * @param accessToken The access token. Do not log it.
     * @return The user, or empty to let OmniSecurity ask the {@link SecurityOAuthProvider#userInfoURL()} of this provider.
     */
    Optional<SecurityOAuthUser> findUser(String provider, String accessToken);

}
