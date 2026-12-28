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
 * Finds the user of an access token at a {@link SecurityOAuthProvider} whose user info OmniSecurity cannot read by itself. That is only needed when the
 * {@link SecurityOAuthProvider#userInfoURL()} does not answer a JSON object with the ID, email and verified flag as top-level claims, e.g. because they are
 * nested, as in the example below, or because the email takes a second call. For claims with other names, {@link SecurityOAuthProvider#subjectClaim()},
 * {@link SecurityOAuthProvider#emailClaim()} and {@link SecurityOAuthProvider#emailVerifiedClaim()} are enough. Optional. Must be a CDI bean, and the
 * application may have one at most.
 * <p>
 * An example implementation, for a provider which answers <code>{"data":{"id":"42","email":{"address":"alice@example.com","verified":true}}}</code>:
 *
 * <pre>
 * &#64;ApplicationScoped
 * public class YourOAuthUserFinder implements SecurityOAuthUserFinder {
 *
 *     private static final URI ACME_USER_INFO = URI.create("https://acme.example/me");
 *     private static final int TIMEOUT_SECONDS = 5;
 *     private static final int OK = 200;
 *
 *     private final HttpClient httpClient = HttpClient.newHttpClient();
 *
 *     &#64;Override
 *     public Optional&lt;SecurityOAuthUser&gt; findUser(String provider, String accessToken) {
 *         return switch (provider) {
 *             case "acme" -&gt; Optional.of(findAcmeUser(accessToken));
 *             default -&gt; Optional.empty(); // OmniSecurity then asks the userInfoURL.
 *         };
 *     }
 *
 *     private SecurityOAuthUser findAcmeUser(String accessToken) {
 *         var request = HttpRequest.newBuilder(ACME_USER_INFO).header("Authorization", "Bearer " + accessToken).build();
 *         var exchange = httpClient.sendAsync(request, BodyHandlers.ofString());
 *
 *         try {
 *             return parseAcmeUser(exchange.copy().orTimeout(TIMEOUT_SECONDS, TimeUnit.SECONDS).join());
 *         }
 *         finally {
 *             exchange.cancel(true); // Closes the connection after a timeout.
 *         }
 *     }
 *
 *     private static SecurityOAuthUser parseAcmeUser(HttpResponse&lt;String&gt; response) {
 *         if (response.statusCode() != OK) {
 *             throw new IllegalStateException("acme answered status " + response.statusCode());
 *         }
 *
 *         try (var reader = Json.createReader(new StringReader(response.body()))) {
 *             var user = reader.readObject().getJsonObject("data");
 *             var email = user.getJsonObject("email");
 *             return new SecurityOAuthUser(user.getString("id"), email.getString("address"), email.getBoolean("verified"));
 *         }
 *     }
 *
 * }
 * </pre>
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
