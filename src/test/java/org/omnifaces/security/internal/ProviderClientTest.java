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

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;

import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityOAuthProviderType;
import org.omnifaces.security.SecurityOAuthUser;

import com.sun.net.httpserver.HttpServer;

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

    @Test
    void errorPageOfTokenRequestIsReportedByStatus() throws IOException {
        assertEquals("the token request got status 503 and error (none or unreadable)", tokenRequestFailure(503, "<html></html>"));
        assertEquals("the token request got status 401 and error (none or unreadable)", tokenRequestFailure(401, ""));
    }

    @Test
    void emailWhoseLowerCaseIsAnotherEmailIsDropped() throws ProviderException {
        assertEquals(new SecurityOAuthUser("1", "mike@example.com", true), ProviderClient.normalize(new SecurityOAuthUser("1", "Mike@example.com", true)));
        assertEquals(new SecurityOAuthUser("1", null, false), ProviderClient.normalize(new SecurityOAuthUser("1", "mi\u212Ae@example.com", true)));
    }

    private static String tokenRequestFailure(int status, String body) throws IOException {
        var server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            var bytes = body.getBytes(UTF_8);
            exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();

        try {
            var url = "http://" + server.getAddress().getHostString() + ":" + server.getAddress().getPort() + "/token";
            var provider = new Provider(SecurityOAuthProviderType.CUSTOM, "acme", "id", "secret", "openid", "", url, "", "sub", "email", "");
            return assertThrows(ProviderException.class, () -> new ProviderClient().findUser(provider, REDIRECT_URI, "code", VERIFIER)).getMessage();
        }
        finally {
            server.stop(0);
        }
    }

    private static String authorizationURI(String url) {
        var provider = new Provider(SecurityOAuthProviderType.CUSTOM, "acme", "a&b", "secret", "openid email", url, "", "", "sub", "email", "");
        return ProviderClient.authorizationURI(provider, REDIRECT_URI, "xyz", VERIFIER).toString();
    }

}
