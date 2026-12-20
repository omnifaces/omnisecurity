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
package org.omnifaces.security.test;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.stream.Collectors;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

/**
 * An OAuth 2.0 provider in the JVM of the test. Its token endpoint accepts a code once, with the client ID and secret, the redirect URI and the PKCE verifier
 * which belong to it. Its user info endpoint answers the access token with the claims which the test gave for the code.
 */
public final class ProviderMock implements AutoCloseable {

    private static final int PORT = 9180;
    public static final String URL = "http://localhost:" + PORT;
    public static final String AUTHORIZATION_URL = URL + "/authorize";
    public static final String TOKEN_URL = URL + "/token";
    public static final String USER_INFO_URL = URL + "/userinfo";
    public static final String CLIENT_ID = "client id";
    public static final String CLIENT_SECRET = "s&cret=";
    private static final String EMAILS_PATH = "/emails";
    private static final String BEARER = "Bearer ";
    private static final String BASE_PATH = "/app/";

    private final HttpServer server;
    private final ExecutorService executor = Executors.newCachedThreadPool();
    private final Map<String, Authorization> authorizations = new ConcurrentHashMap<>();
    private final Map<String, Authorization> accessTokens = new ConcurrentHashMap<>();
    private volatile Answer tokenAnswer;

    private record Authorization(Map<String, String> request, String claims, String emails) {
    }

    private record Answer(int status, String body) {
    }

    public ProviderMock() {
        try {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("localhost"), PORT), 0);
        }
        catch (IOException e) {
            throw new UncheckedIOException(e);
        }

        server.createContext("/token", this::answerToken);
        server.createContext("/userinfo", this::answerUserInfo);
        server.setExecutor(executor);
        server.start();
    }

    /**
     * Logs a user with the given claims, as JSON, in at the given authorization URL, and returns the path and query string of the callback, relative to the
     * {@code baseURL} of the application, whose path is {@code /app}.
     */
    public String logIn(String authorizationURL, String claims) {
        return logIn(authorizationURL, claims, "[]");
    }

    /**
     * Logs in as {@link #logIn(String, String)}, for a provider which gives the emails apart, as GitHub.
     */
    public String logIn(String authorizationURL, String claims, String emails) {
        var request = parse(URI.create(authorizationURL).getRawQuery());
        var code = UUID.randomUUID().toString();
        authorizations.put(code, new Authorization(request, claims, emails));
        return callback(authorizationURL) + "&code=" + code;
    }

    /**
     * Returns the path and query string of the callback of the given authorization URL, with only the state.
     */
    public static String callback(String authorizationURL) {
        var request = parse(URI.create(authorizationURL).getRawQuery());
        var redirectURI = request.get("redirect_uri");
        return redirectURI.substring(redirectURI.indexOf(BASE_PATH) + BASE_PATH.length()) + "?state=" + request.get("state");
    }

    /**
     * Returns the parameters of the given query string or form body.
     */
    public static Map<String, String> parse(String query) {
        return Arrays.stream(query.split("&")).map(parameter -> parameter.split("=", 2))
            .collect(Collectors.toMap(parameter -> parameter[0], parameter -> URLDecoder.decode(parameter[1], UTF_8)));
    }

    /**
     * Makes the token endpoint answer every request with the given status and body, until {@link #reset()}.
     */
    public void answerTokenWith(int status, String body) {
        tokenAnswer = new Answer(status, body);
    }

    public void reset() {
        tokenAnswer = null;
    }

    @Override
    public void close() {
        server.stop(0);
        executor.shutdownNow();
    }

    private void answerToken(HttpExchange exchange) throws IOException {
        var form = parse(new String(exchange.getRequestBody().readAllBytes(), UTF_8));
        var authorization = authorizations.remove(form.get("code"));
        var fixed = tokenAnswer;

        if (fixed != null) {
            answer(exchange, fixed.status(), fixed.body());
        }
        else if (authorization == null || !isValid(authorization.request(), form)) {
            answer(exchange, 400, "{\"error\":\"invalid_grant\"}");
        }
        else {
            var accessToken = UUID.randomUUID().toString();
            accessTokens.put(accessToken, authorization);
            answer(exchange, 200, "{\"access_token\":\"" + accessToken + "\",\"token_type\":\"bearer\",\"expires_in\":3600}");
        }
    }

    private static boolean isValid(Map<String, String> authorization, Map<String, String> form) {
        return "authorization_code".equals(form.get("grant_type")) && CLIENT_ID.equals(form.get("client_id")) && CLIENT_SECRET.equals(form.get("client_secret"))
            && authorization.get("redirect_uri").equals(form.get("redirect_uri"))
            && authorization.get("code_challenge").equals(challenge(form.get("code_verifier")));
    }

    private void answerUserInfo(HttpExchange exchange) throws IOException {
        var header = exchange.getRequestHeaders().getFirst("Authorization");
        var authorization = header != null && header.startsWith(BEARER) ? accessTokens.get(header.substring(BEARER.length())) : null;

        if (authorization == null) {
            answer(exchange, 401, "{}");
        }
        else {
            answer(exchange, 200, exchange.getRequestURI().getPath().endsWith(EMAILS_PATH) ? authorization.emails() : authorization.claims());
        }
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static void answer(HttpExchange exchange, int status, String body) throws IOException {
        try (exchange) {
            var bytes = body.getBytes(UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
        }
    }

    private static String challenge(String verifier) {
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(UTF_8)));
        }
        catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

}
