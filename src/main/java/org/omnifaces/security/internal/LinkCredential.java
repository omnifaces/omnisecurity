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

import jakarta.security.enterprise.credential.Credential;

/**
 * The token of a link which logs in, which {@code SecurityAuthenticator} passes to {@link LocalAuthenticationMechanism}.
 *
 * @param kind The kind of link.
 * @param token The token of the link.
 * @param password The new password as the user typed it, for {@link LinkKind#PASSWORD_RESET}, else {@code null}.
 */
public record LinkCredential(LinkKind kind, String token, String password) implements Credential {

    /**
     * Returns the type of this credential and the kind of link, without the token and the password, so that a log of it does not leak a login.
     */
    @Override
    public String toString() {
        return LinkCredential.class.getSimpleName() + "[" + kind + "]";
    }

}
