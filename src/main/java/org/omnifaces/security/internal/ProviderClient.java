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

import static java.net.http.HttpClient.Redirect.NEVER;
import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodySubscriber;
import java.net.http.HttpResponse.BodySubscribers;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow.Subscription;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;

import org.omnifaces.security.SecurityOAuthProviderType;
import org.omnifaces.security.SecurityOAuthUser;
import org.omnifaces.security.SecurityOAuthUserFinder;
import org.omnifaces.security.SecurityUserStore;

/**
 * The OAuth 2.0 client: the authorization code flow (RFC 6749) with PKCE (RFC 7636). It uses the access token once, to find the user, and forgets it.
 */
@ApplicationScoped
public class ProviderClient {

    private static final char KELVIN_SIGN = '\u212A';
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);
    private static final int MAX_RESPONSE_BYTES = 1 << 20;
    private static final int MAX_SUBJECT_LENGTH = 255;
    private static final int OK = 200;
    private static final Pattern ERROR_CODE = Pattern.compile("[A-Za-z0-9_.-]{1,64}");
    private static final String QUERY = "?";
    private static final String NEXT_PARAMETER = "&";
    private static final String BEARER = "Bearer";
    private static final String GITHUB_EMAILS = "/emails";
    private static final String NO_USER = "the SecurityOAuthUserFinder returned no user, and the provider has no userInfoURL";
    private static final String MISSING_USER_INFO_URL = "@SecurityOAuthProvider(name = \"%s\") needs userInfoURL, or a CDI bean which implements"
        + " SecurityOAuthUserFinder.";

    @Inject
    private Instance<SecurityOAuthUserFinder> userFinders;

    private final FirstUse<Optional<SecurityOAuthUserFinder>> userFinder = new FirstUse<>(
        () -> userFinders.isUnsatisfied() ? Optional.empty() : Optional.of(userFinders.get())
    );

    private final FirstUse<HttpClient> httpClient = new FirstUse<>(
        () -> HttpClient.newBuilder().connectTimeout(CONNECT_TIMEOUT).followRedirects(NEVER).build()
    );

    /**
     * Collects a response of at most {@link #MAX_RESPONSE_BYTES}, and fails beyond that.
     */
    private static final class LimitedBody implements BodySubscriber<byte[]> {

        private final BodySubscriber<byte[]> body = BodySubscribers.ofByteArray();
        private Subscription subscription;
        private long size;

        @Override
        public CompletionStage<byte[]> getBody() {
            return body.getBody();
        }

        @Override
        public void onSubscribe(Subscription subscription) {
            this.subscription = subscription;
            body.onSubscribe(subscription);
        }

        @Override
        public void onNext(List<ByteBuffer> buffers) {
            if (size > MAX_RESPONSE_BYTES) {
                return;
            }

            size += buffers.stream().mapToLong(ByteBuffer::remaining).sum();

            if (size > MAX_RESPONSE_BYTES) {
                subscription.cancel();
                body.onError(new IOException("The response is larger than " + MAX_RESPONSE_BYTES + " bytes."));
            }
            else {
                body.onNext(buffers);
            }
        }

        @Override
        public void onError(Throwable failure) {
            body.onError(failure);
        }

        @Override
        public void onComplete() {
            body.onComplete();
        }

    }

    /**
     * Checks that the user info of each given provider can be read.
     *
     * @throws IllegalStateException When a provider has no user info URL while the application has no {@link SecurityOAuthUserFinder}.
     */
    void require(List<ProviderSettings> providers) {
        if (userFinder.get().isEmpty()) {
            providers.stream().filter(provider -> !provider.hasUserInfoURL()).findFirst().ifPresent(provider -> {
                throw new IllegalStateException(String.format(MISSING_USER_INFO_URL, provider.getName()));
            });
        }
    }

    /**
     * Returns the user who logged in at the given provider, by the given code of its callback.
     *
     * @param provider The provider.
     * @param redirectURI The redirect URI which the authorization request had.
     * @param code The code of the callback.
     * @param verifier The PKCE verifier whose challenge the authorization request had.
     * @return The user, with a subject, and with an email unless the provider gave no mailable one, see {@link RateLimits#isMailable(String)}.
     * @throws ProviderException When the provider refuses it, cannot be reached, or does not answer as expected.
     */
    SecurityOAuthUser findUser(Provider provider, String redirectURI, String code, String verifier) throws ProviderException {
        var accessToken = requestAccessToken(provider, redirectURI, code, verifier);
        var found = userFinder.get().flatMap(finder -> finder.findUser(provider.name(), accessToken));
        return normalize(found.isPresent() ? found.get() : requestUser(provider, accessToken));
    }

    private String requestAccessToken(Provider provider, String redirectURI, String code, String verifier) throws ProviderException {
        var parameters = new LinkedHashMap<String, String>();
        parameters.put("grant_type", "authorization_code");
        parameters.put("code", code);
        parameters.put("redirect_uri", redirectURI);
        parameters.put("client_id", provider.clientId());
        parameters.put("client_secret", provider.clientSecret());
        parameters.put("code_verifier", verifier);
        var request = HttpRequest.newBuilder(URI.create(provider.tokenURL()))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(BodyPublishers.ofString(encode(parameters)));
        var response = send(request);
        var answer = response.statusCode() == OK ? ProviderJson.readObject(response.body()) : readError(response.body()); // GitHub answers an error with 200.
        var accessToken = answer.get("access_token");

        if (response.statusCode() != OK || accessToken == null || !BEARER.equalsIgnoreCase(answer.getOrDefault("token_type", BEARER))) {
            throw new ProviderException("the token request got status " + response.statusCode() + " and error " + errorCode(answer.get("error")));
        }

        return accessToken;
    }

    /**
     * Returns the given body of a response with an error status, or empty when it is no JSON object, e.g. the error page of a proxy.
     */
    private static Map<String, String> readError(byte[] body) {
        try {
            return ProviderJson.readObject(body);
        }
        catch (ProviderException e) {
            return Map.of();
        }
    }

    private SecurityOAuthUser requestUser(Provider provider, String accessToken) throws ProviderException {
        if (provider.userInfoURL().isEmpty()) {
            throw new ProviderException(NO_USER);
        }

        var claims = ProviderJson.readObject(requestUserInfo(provider.userInfoURL(), accessToken));
        var subject = claims.get(provider.subjectClaim());

        if (provider.type() == SecurityOAuthProviderType.GITHUB) {
            var emails = ProviderJson.readArray(requestUserInfo(provider.userInfoURL() + GITHUB_EMAILS, accessToken));
            var primary = emails.stream().filter(email -> Boolean.parseBoolean(email.get("primary"))).findFirst().orElse(Map.of());
            return new SecurityOAuthUser(subject, primary.get("email"), Boolean.parseBoolean(primary.get("verified")));
        }

        return new SecurityOAuthUser(subject, claims.get(provider.emailClaim()), Boolean.parseBoolean(claims.get(provider.emailVerifiedClaim())));
    }

    private byte[] requestUserInfo(String url, String accessToken) throws ProviderException {
        var request = HttpRequest.newBuilder(URI.create(url));

        try {
            request.header("Authorization", BEARER + " " + accessToken);
        }
        catch (IllegalArgumentException e) {
            throw new ProviderException("the access token does not fit in a header"); // Without the cause, whose message holds the token.
        }

        var response = send(request);

        if (response.statusCode() != OK) {
            throw new ProviderException("the user info request got status " + response.statusCode());
        }

        return response.body();
    }

    /**
     * Sends the given request, and returns the response. The timeout covers the entire exchange: the one of {@link HttpRequest} ends at the headers.
     */
    private HttpResponse<byte[]> send(HttpRequest.Builder request) throws ProviderException {
        var exchange = httpClient.get().sendAsync(request.header("Accept", "application/json").build(), info -> new LimitedBody());

        try {
            return exchange.get(REQUEST_TIMEOUT.toSeconds(), TimeUnit.SECONDS);
        }
        catch (InterruptedException e) {
            exchange.cancel(true);
            Thread.currentThread().interrupt();
            throw new ProviderException("the request was interrupted", e);
        }
        catch (TimeoutException e) {
            exchange.cancel(true);
            throw new ProviderException("the request took more than " + REQUEST_TIMEOUT.toSeconds() + " seconds", e);
        }
        catch (ExecutionException e) {
            throw new ProviderException("the request failed by " + e.getCause().getClass().getName(), e.getCause());
        }
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns the URI where the user logs in at the given provider.
     *
     * @param provider The provider.
     * @param redirectURI The redirect URI to which the provider sends the user back.
     * @param state The state which the callback must have.
     * @param verifier The PKCE verifier, of which only the challenge goes to the provider.
     * @return The URI where the user logs in at the given provider.
     */
    static URI authorizationURI(Provider provider, String redirectURI, String state, String verifier) {
        var parameters = new LinkedHashMap<String, String>();
        parameters.put("response_type", "code");
        parameters.put("client_id", provider.clientId());
        parameters.put("redirect_uri", redirectURI);
        parameters.put("scope", provider.scope());
        parameters.put("state", state);
        parameters.put("code_challenge", Tokens.challenge(verifier));
        parameters.put("code_challenge_method", "S256");
        var url = provider.authorizationURL();
        return URI.create(url + (url.contains(QUERY) ? NEXT_PARAMETER : QUERY) + encode(parameters));
    }

    /**
     * Returns the given error code of a provider when it can be logged, else a placeholder.
     */
    static String errorCode(String error) {
        return error != null && ERROR_CODE.matcher(error).matches() ? error : "(none or unreadable)";
    }

    /**
     * Returns the given user with a normalized email, without an email which is not mailable, see {@link RateLimits#isMailable(String)}, or which has a
     * {@link #KELVIN_SIGN}: the lower case of that is an ASCII {@code k}, so normalizing gives another email, which the provider did not verify.
     *
     * @throws ProviderException When the subject is missing or too long.
     */
    static SecurityOAuthUser normalize(SecurityOAuthUser user) throws ProviderException {
        if (user.subject() == null || user.subject().isBlank() || user.subject().length() > MAX_SUBJECT_LENGTH) {
            throw new ProviderException("the user info has no subject, or one of more than " + MAX_SUBJECT_LENGTH + " characters");
        }

        var email = Optional.ofNullable(user.email()).filter(found -> found.indexOf(KELVIN_SIGN) < 0).map(SecurityUserStore::normalizeEmail)
            .filter(RateLimits::isMailable);
        return new SecurityOAuthUser(user.subject(), email.orElse(null), email.isPresent() && user.emailVerified());
    }

    private static String encode(Map<String, String> parameters) {
        return parameters.entrySet().stream()
            .map(parameter -> parameter.getKey() + "=" + URLEncoder.encode(parameter.getValue(), UTF_8))
            .collect(Collectors.joining(NEXT_PARAMETER));
    }

}
