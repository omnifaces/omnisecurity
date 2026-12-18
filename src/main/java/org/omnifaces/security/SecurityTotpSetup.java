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

import java.net.URI;

/**
 * What a user needs to add the application to an authenticator app by TOTP, time-based one-time password (RFC 6238), see
 * {@link SecurityAuthenticator#getTotpSetup()}. It holds the secret: do not log it, and do not send it to another party, e.g. a web service which draws QR
 * codes.
 */
public final class SecurityTotpSetup {

    private final String secret;
    private final URI uri;

    /**
     * Creates the setup.
     *
     * @param secret The secret, as Base32.
     * @param uri The {@code otpauth://} URI.
     */
    public SecurityTotpSetup(String secret, URI uri) {
        this.secret = secret;
        this.uri = uri;
    }

    /**
     * Returns the secret as Base32, for a user who types it in the authenticator app.
     *
     * @return The secret as Base32.
     */
    public String getSecret() {
        return secret;
    }

    /**
     * Returns the {@code otpauth://} URI, for a user who scans it as QR code by the authenticator app.
     *
     * @return The {@code otpauth://} URI.
     */
    public URI getUri() {
        return uri;
    }

}
