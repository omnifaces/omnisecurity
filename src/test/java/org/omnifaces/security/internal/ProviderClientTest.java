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

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityOAuthProviderType;

class ProviderClientTest {

    private static final String REDIRECT_URI = "https://example.com/oauth/acme";

    /** The verifier and the challenge of RFC 7636 Appendix B. */
    private static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final String CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    @Test
    void authorizationURIHasChallengeOfVerifier() {
        assertEquals(
            "https://acme.example/authorize?response_type=code&client_id=a%26b&redirect_uri=https%3A%2F%2Fexample.com%2Foauth%2Facme&scope=openid+email&state=xyz"
                + "&code_challenge=" + CHALLENGE + "&code_challenge_method=S256",
            authorizationURI("https://acme.example/authorize")
        );
    }

    @Test
    void authorizationURIKeepsQueryOfURL() {
        assertEquals(
            "https://acme.example/authorize?prompt=select_account&response_type=code", authorizationURI("https://acme.example/authorize?prompt=select_account")
                .split("&client_id")[0]
        );
    }

    @Test
    void unreadableErrorCodeIsNotLogged() {
        assertEquals("invalid_grant", ProviderClient.errorCode("invalid_grant"));
        assertEquals("(none or unreadable)", ProviderClient.errorCode("x\ny"));
        assertEquals("(none or unreadable)", ProviderClient.errorCode(null));
    }

    private static String authorizationURI(String url) {
        var provider = new Provider(SecurityOAuthProviderType.CUSTOM, "acme", "a&b", "secret", "openid email", url, "", "", "sub", "email", "");
        return ProviderClient.authorizationURI(provider, REDIRECT_URI, "xyz", VERIFIER).toString();
    }

}
