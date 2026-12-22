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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.SecurityOAuthProviderType.CUSTOM;
import static org.omnifaces.security.SecurityOAuthProviderType.FACEBOOK;
import static org.omnifaces.security.SecurityOAuthProviderType.GITHUB;
import static org.omnifaces.security.SecurityOAuthProviderType.GOOGLE;
import static org.omnifaces.security.SecurityOAuthProviderType.LINKEDIN;
import static org.omnifaces.security.SecurityOAuthProviderType.MICROSOFT;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityOAuthProvider;

class ProviderSettingsTest {

    private static final String CALLBACK_PROPERTY = "omnisecurity.test.callback";
    private static final String AUTHORIZATION_URL = "https://example.com/authorize";
    private static final String TOKEN_URL = "https://example.com/token";
    private static final String MISSING = "omnisecurity.test.missing";

    @SecurityConfig(
        oauthProviders = { @SecurityOAuthProvider(type = GOOGLE, clientId = "id", clientSecret = "secret"),
            @SecurityOAuthProvider(type = GITHUB, clientId = "id", clientSecret = "secret"),
            @SecurityOAuthProvider(type = LINKEDIN, clientId = "id", clientSecret = "secret"),
            @SecurityOAuthProvider(type = MICROSOFT, clientId = "id", clientSecret = "secret"),
            @SecurityOAuthProvider(type = FACEBOOK, clientId = "id", clientSecret = "secret") }
    )
    private static final class Known {
    }

    @SecurityConfig(
        oauthProviders = @SecurityOAuthProvider(type = MICROSOFT, clientId = "id", clientSecret = "secret", scope = "openid", emailVerifiedClaim = "verified")
    )
    private static final class Overridden {
    }

    @SecurityConfig(
        oauthProviders = @SecurityOAuthProvider(
            type = CUSTOM, name = "acme-2", clientId = "id", clientSecret = "secret", authorizationURL = AUTHORIZATION_URL, tokenURL = TOKEN_URL
        )
    )
    private static final class Custom {
    }

    @SecurityConfig(
        oauthProviders = @SecurityOAuthProvider(type = CUSTOM, name = "acme", clientId = "id", clientSecret = "secret", authorizationURL = AUTHORIZATION_URL)
    )
    private static final class CustomWithoutTokenURL {
    }

    @SecurityConfig(oauthProviders = @SecurityOAuthProvider(type = GOOGLE, clientId = "id", clientSecret = "secret", tokenURL = "/token"))
    private static final class RelativeURL {
    }

    @SecurityConfig(
        oauthProviders = @SecurityOAuthProvider(type = GOOGLE, clientId = "id", clientSecret = "secret", authorizationURL = AUTHORIZATION_URL + "#x")
    )
    private static final class URLWithFragment {
    }

    @SecurityConfig(oauthProviders = @SecurityOAuthProvider(type = GOOGLE, clientId = "id", clientSecret = "secret", tokenURL = "https://exa mple.com/token"))
    private static final class MalformedURL {
    }

    @SecurityConfig(oauthProviders = @SecurityOAuthProvider(type = GOOGLE, clientId = "id", clientSecret = "secret", tokenURL = "https://a@example.com/token"))
    private static final class URLWithUserInfo {
    }

    @SecurityConfig(
        oauthProviders = @SecurityOAuthProvider(
            type = GOOGLE, clientId = "id", clientSecret = "secret", tokenURL = "http://example.com/token", userInfoURL = "http://localhost/user"
        )
    )
    private static final class HttpURLs {
    }

    @SecurityConfig(oauthProviders = @SecurityOAuthProvider(type = GOOGLE, clientId = "id", clientSecret = ""))
    private static final class NoSecret {
    }

    @SecurityConfig(oauthProviders = @SecurityOAuthProvider(type = GOOGLE, clientId = "id", clientSecret = "${sys:" + MISSING + "}"))
    private static final class UnresolvedSecret {
    }

    @SecurityConfig(oauthProviders = @SecurityOAuthProvider(type = GOOGLE, clientId = "#{bean.id}", clientSecret = "#{bean.secret}"))
    private static final class ELClient {
    }

    @SecurityConfig(oauthProviders = @SecurityOAuthProvider(type = CUSTOM, name = "Google", clientId = "id", clientSecret = "secret"))
    private static final class UpperCaseName {
    }

    @SecurityConfig(oauthProviders = @SecurityOAuthProvider(type = CUSTOM, name = "${sys:name}", clientId = "id", clientSecret = "secret"))
    private static final class ExpressionName {
    }

    @SecurityConfig(
        oauthProviders = @SecurityOAuthProvider(type = CUSTOM, name = "a23456789012345678901234567890123", clientId = "id", clientSecret = "secret")
    )
    private static final class TooLongName {
    }

    @SecurityConfig(
        oauthProviders = { @SecurityOAuthProvider(type = GOOGLE, clientId = "id", clientSecret = "secret"),
            @SecurityOAuthProvider(type = GOOGLE, clientId = "id2", clientSecret = "secret2") }
    )
    private static final class DuplicateName {
    }

    @SecurityConfig(
        oauthProviders = { @SecurityOAuthProvider(type = GOOGLE, clientId = "id", clientSecret = "secret"),
            @SecurityOAuthProvider(type = CUSTOM, name = "google", clientId = "id2", clientSecret = "secret2") }
    )
    private static final class DuplicateOfDefaultName {
    }

    @SecurityConfig(
        oauthProviders = @SecurityOAuthProvider(
            type = CUSTOM, clientId = "id", clientSecret = "secret", authorizationURL = AUTHORIZATION_URL, tokenURL = TOKEN_URL
        )
    )
    private static final class CustomWithoutName {
    }

    @SecurityConfig(
        oauthProviders = { @SecurityOAuthProvider(type = MICROSOFT, clientId = "id", clientSecret = "secret"),
            @SecurityOAuthProvider(type = MICROSOFT, name = "staff", clientId = "id2", clientSecret = "secret2", tokenURL = TOKEN_URL) }
    )
    private static final class TwoOfSameType {
    }

    @Test
    void knownProvidersNeedOnlyClient() {
        var providers = parse(Known.class);

        for (var settings : providers) {
            assertDoesNotThrow(settings::check);
            var provider = settings.evaluate();
            assertTrue(provider.authorizationURL().startsWith("https://"), provider::toString);
            assertTrue(provider.tokenURL().startsWith("https://"), provider::toString);
            assertTrue(provider.userInfoURL().startsWith("https://"), provider::toString);
            assertTrue(provider.scope().contains("email"), provider::toString);
            assertEquals("email", provider.emailClaim());
        }

        assertEquals(List.of("sub", "id", "sub", "sub", "id"), providers.stream().map(provider -> provider.evaluate().subjectClaim()).toList());
    }

    @Test
    void microsoftAndFacebookDoNotTellWhetherEmailIsVerified() {
        assertEquals(
            List.of("microsoft", "facebook"),
            parse(Known.class).stream().filter(provider -> provider.evaluate().emailVerifiedClaim().isEmpty()).map(ProviderSettings::getName).toList()
        );
    }

    @Test
    void knownProvidersWhichSupportItLetUserPickAccount() {
        assertEquals(
            List.of("google", "github", "microsoft"),
            parse(Known.class).stream().filter(provider -> provider.evaluate().authorizationURL().endsWith("?prompt=select_account"))
                .map(ProviderSettings::getName).toList()
        );
    }

    @Test
    void attributesOverrideKnownProvider() {
        var provider = parse(Overridden.class).get(0).evaluate();
        assertEquals("openid", provider.scope());
        assertEquals("verified", provider.emailVerifiedClaim());
    }

    @Test
    void customProviderHasDefaultsOfOpenIDConnect() {
        var settings = parse(Custom.class).get(0);
        assertDoesNotThrow(settings::check);
        assertFalse(settings.hasUserInfoURL());
        var provider = settings.evaluate();
        assertEquals(
            new Provider(CUSTOM, "acme-2", "id", "secret", "openid email", AUTHORIZATION_URL, TOKEN_URL, "", "sub", "email", "email_verified"), provider
        );
    }

    @Test
    void missingAndInvalidAttributesAreRejected() {
        for (var config : List
            .of(CustomWithoutTokenURL.class, RelativeURL.class, URLWithFragment.class, MalformedURL.class, URLWithUserInfo.class, NoSecret.class)) {
            var settings = parse(config).get(0);
            assertThrows(IllegalStateException.class, settings::check, config::getSimpleName);
            assertThrows(IllegalStateException.class, settings::evaluate, config::getSimpleName);
        }

        assertThrows(IllegalStateException.class, () -> parse(UnresolvedSecret.class));
    }

    @Test
    void httpURLOfOtherHostThanLocalLogsWarning() {
        var warnings = RecordedLog.of(ProviderSettings.class, () -> parse(HttpURLs.class).get(0).check());
        assertEquals(1, warnings.size(), warnings::toString);
        assertTrue(warnings.get(0).contains("tokenURL"), warnings::toString);
    }

    @Test
    void deferredExpressionsAreNotCheckedAtStartup() {
        assertDoesNotThrow(() -> parse(ELClient.class).get(0).check());
    }

    @Test
    void invalidAndDuplicateNamesAreRejected() {
        for (var config : List.of(UpperCaseName.class, ExpressionName.class, TooLongName.class, DuplicateName.class, DuplicateOfDefaultName.class)) {
            assertThrows(IllegalStateException.class, () -> parse(config), config::getSimpleName);
        }
    }

    @Test
    void nameDefaultsToType() {
        assertEquals(List.of("google", "github", "linkedin", "microsoft", "facebook"), parse(Known.class).stream().map(ProviderSettings::getName).toList());
    }

    @Test
    void customProviderWithoutNameIsRejected() {
        var exception = assertThrows(IllegalStateException.class, () -> parse(CustomWithoutName.class));
        assertEquals("@SecurityOAuthProvider(type = CUSTOM) needs name.", exception.getMessage());
    }

    @Test
    void twoProvidersOfSameTypeDifferByName() {
        var staff = parse(TwoOfSameType.class).get(1);
        assertEquals("/oauth/staff", staff.getCallbackPath());
        assertEquals(TOKEN_URL, staff.evaluate().tokenURL());
        assertEquals(parse(TwoOfSameType.class).get(0).evaluate().authorizationURL(), staff.evaluate().authorizationURL());
    }

    @Test
    void callbackPathHasNameOfProvider() {
        assertEquals("/oauth/acme-2", parse(Custom.class).get(0).getCallbackPath());
        assertEquals("/login/acme-2/callback", parse(Custom.class, "/login/{name}/callback").get(0).getCallbackPath());
        assertEquals("/accounts/acme-2/", parse(Custom.class, "/accounts/{name}/").get(0).getCallbackPath());
    }

    @Test
    void callbackPathResolvesExpressionsAtStartup() {
        System.setProperty(CALLBACK_PROPERTY, "/login/{name}");

        try {
            assertEquals("/login/acme-2", parse(Custom.class, "${sys:" + CALLBACK_PROPERTY + "}").get(0).getCallbackPath());
            System.setProperty(CALLBACK_PROPERTY, "/login");
            assertThrows(IllegalStateException.class, () -> parse(Custom.class, "${sys:" + CALLBACK_PROPERTY + "}"));
        }
        finally {
            System.clearProperty(CALLBACK_PROPERTY);
        }

        assertThrows(IllegalStateException.class, () -> parse(Custom.class, "${sys:" + CALLBACK_PROPERTY + "}"));
    }

    @Test
    void callbackPathTakesPropertyOfBean() {
        var providers = Custom.class.getAnnotation(SecurityConfig.class).oauthProviders();
        assertEquals("/login/acme-2", ProviderSettings.parse(providers, "${paths.callback}", expression -> "/login/{name}").get(0).getCallbackPath());
    }

    @Test
    void callbackPathWithoutNameAndInvalidOneAreRejected() {
        for (var path : List.of(
            "", "/", "/oauth", "/oauth/name", "/oauth/{NAME}", "oauth/{name}", "//oauth/{name}", "/oauth//{name}", "/../{name}", "/./{name}", "/{name}/..",
            "/oauth/{name}?a=b", "/oauth/{name}#a", "/oauth/{name};a", "/o auth/{name}", "/%6Fauth/{name}", "/#{path}/{name}"
        )) {
            assertThrows(IllegalStateException.class, () -> parse(Custom.class, path), path);
        }
    }

    @Test
    void textOfProviderHidesSecret() {
        assertEquals("Provider[google]", parse(Known.class).get(0).evaluate().toString());
    }

    private static List<ProviderSettings> parse(Class<?> config) {
        return parse(config, config.getAnnotation(SecurityConfig.class).oauthCallbackPath());
    }

    private static List<ProviderSettings> parse(Class<?> config, String callbackPath) {
        return ProviderSettings.parse(config.getAnnotation(SecurityConfig.class).oauthProviders(), callbackPath, expression -> {
            throw new AssertionError(expression);
        });
    }

}
