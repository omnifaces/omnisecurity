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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.internal.Stubs.servletContext;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Stream;

import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityMessages;
import org.omnifaces.security.SecurityOAuthProvider;
import org.omnifaces.security.SecurityOAuthProviderType;
import org.omnifaces.security.test.OmniSecurityIT;

class SecuritySettingsTest {

    private static final String LOGIN_PAGE = "omnisecurity.test.login";
    private static final String JAVA_VERSION = "java.specification.version";

    @SecurityConfig(landingPage = "${sys:omnisecurity.test.missing}")
    private static final class MissingValue {
    }

    @SecurityConfig(loginPage = "${sys:" + LOGIN_PAGE + "}")
    private static final class PropertyValue {
    }

    @SecurityConfig(landingPage = "${pages.landing}")
    private static final class BeanValue {
    }

    @SecurityConfig(landingPage = "#{undefined.bean}", messages = @SecurityMessages(loginFailed = "#{i18n.loginFailed} (${sys:" + JAVA_VERSION + "})"))
    private static final class ELValue {
    }

    @SecurityConfig(messages = @SecurityMessages(emailVerified = "#{i18n.done}", emailChanged = "#{i18n.done}", passwordReset = "Done."))
    private static final class SharedMessage {
    }

    @SecurityConfig(sessionMaxAge = "0")
    private static final class NoSessionMaxAge {
    }

    @SecurityConfig(sessionMaxAge = "PT59S")
    private static final class TooShortSessionMaxAge {
    }

    @SecurityConfig(sessionMaxAge = "P366D")
    private static final class TooLongSessionMaxAge {
    }

    @SecurityConfig(rememberMeMaxAge = "30D")
    private static final class UnparseableMaxAge {
    }

    @SecurityConfig(rememberMeMaxAge = "-P1D")
    private static final class NegativeMaxAge {
    }

    @SecurityConfig(rememberMeMaxAge = "P0D")
    private static final class ZeroMaxAge {
    }

    @SecurityConfig(rememberMeMaxAge = "PT23H59M59S")
    private static final class SubDayMaxAge {
    }

    @SecurityConfig(rememberMeMaxAge = "P365DT1S")
    private static final class TooLargeMaxAge {
    }

    @SecurityConfig(rememberMeMaxAge = "P365D")
    private static final class LargestMaxAge {
    }

    @SecurityConfig(rememberMeMaxAge = "#{config.rememberMeMaxAge}")
    private static final class ELMaxAge {
    }

    @SecurityConfig(rememberMeSliding = "true")
    private static final class SlidingRememberMe {
    }

    @SecurityConfig(rememberMeSliding = "yes")
    private static final class InvalidRememberMeSliding {
    }

    @SecurityConfig(baseURL = "/app")
    private static final class RelativeBaseURL {
    }

    @SecurityConfig(baseURL = "https://example.com/app/")
    private static final class BaseURLWithTrailingSlash {
    }

    @SecurityConfig(baseURL = "#{config.baseURL}")
    private static final class ELBaseURL {
    }

    @SecurityConfig(loginPage = "/signin.xhtml")
    private static final class OwnLoginPage {
    }

    @SecurityConfig(magicLinkMaxAge = "P0D")
    private static final class ZeroMagicLinkMaxAge {
    }

    @SecurityConfig(magicLinkMaxAge = "PT24H1S")
    private static final class TooLargeMagicLinkMaxAge {
    }

    @SecurityConfig(magicLinkMaxAge = "P1D")
    private static final class LargestMagicLinkMaxAge {
    }

    @SecurityConfig(emailVerificationMaxAge = "PT59S")
    private static final class TooSmallEmailVerificationMaxAge {
    }

    @SecurityConfig(emailVerificationMaxAge = "P7DT1S")
    private static final class TooLargeEmailVerificationMaxAge {
    }

    @SecurityConfig(emailVerificationMaxAge = "P7D")
    private static final class LargestEmailVerificationMaxAge {
    }

    @SecurityConfig(baseURL = "https://example.com", emailVerificationPage = "/verify email.xhtml")
    private static final class InvalidEmailVerificationPage {
    }

    @SecurityConfig(baseURL = "https://example.com/app", emailVerificationPage = "/verify.xhtml")
    private static final class OwnEmailVerificationPage {
    }

    @SecurityConfig(emailVerificationRequired = "ture")
    private static final class InvalidEmailVerificationRequired {
    }

    @SecurityConfig(passwordResetMaxAge = "PT59S")
    private static final class TooSmallPasswordResetMaxAge {
    }

    @SecurityConfig(passwordResetMaxAge = "P1DT1S")
    private static final class TooLargePasswordResetMaxAge {
    }

    @SecurityConfig(baseURL = "https://example.com/app", passwordResetPage = "/reset.xhtml")
    private static final class OwnPasswordResetPage {
    }

    @SecurityConfig(emailVerificationAutoLogin = "true", passwordResetAutoLogin = "true")
    private static final class LinkAutoLogin {
    }

    @SecurityConfig(emailVerificationAutoLogin = "ture")
    private static final class InvalidEmailVerificationAutoLogin {
    }

    @SecurityConfig(passwordResetAutoLogin = "ture")
    private static final class InvalidPasswordResetAutoLogin {
    }

    @SecurityConfig(refreshLoginOnUserChange = "false")
    private static final class NoRefreshLoginOnUserChange {
    }

    @SecurityConfig(preventPrivatePageCaching = "yes")
    private static class InvalidPreventPrivatePageCaching {
    }

    @SecurityConfig(baseURL = "https://example.com", emailChangePage = "/email", emailChangeUndoPage = "/undo")
    private static class FixedEmailChangePages {
    }

    @SecurityConfig(emailChangePage = "/email", emailChangeUndoPage = "/undo")
    private static class EmailChangePagesWithoutBaseURL {
    }

    @SecurityConfig(baseURL = "https://example.com", emailChangePage = "#{pages.email}", emailChangeUndoPage = "/undo")
    private static class EmailChangePageByEL {
    }

    @SecurityConfig(baseURL = "https://example.com", emailChangePage = "/email", emailChangeUndoPage = "#{pages.undo}")
    private static class EmailChangeUndoPageByEL {
    }

    @SecurityConfig(baseURL = "https://example.com", emailChangePage = "/email", emailChangeUndoGracePeriod = "0")
    private static class NoUndoOfEmailChange {
    }

    @SecurityConfig(refreshLoginOnUserChange = "yes")
    private static final class InvalidRefreshLoginOnUserChange {
    }

    @SecurityConfig(clientRateLimit = "0", loginRateLimit = "1/PT1S", linkRateLimit = "1000/P1D")
    private static final class OwnRateLimits {
    }

    @SecurityConfig(clientRateLimit = "20")
    private static final class RateLimitWithoutWindow {
    }

    @SecurityConfig(loginRateLimit = "0/PT1M")
    private static final class ZeroAttemptsRateLimit {
    }

    @SecurityConfig(clientRateLimit = "1001/PT1M")
    private static final class TooManyAttemptsRateLimit {
    }

    @SecurityConfig(passwordHashIterations = 1_024, rateLimitMaxCounters = 1_000)
    private static final class LowestPasswordHashIterationsAndRateLimitMaxCounters {
    }

    @SecurityConfig(passwordHashIterations = 1_023)
    private static final class TooFewPasswordHashIterations {
    }

    @SecurityConfig(linkRateLimit = "3/PT0.5S")
    private static final class TooSmallRateLimitWindow {
    }

    @SecurityConfig(clientRateLimit = "3/P2D")
    private static final class TooLargeRateLimitWindow {
    }

    @SecurityConfig(loginRateLimit = "3/minute")
    private static final class UnparseableRateLimitWindow {
    }

    @SecurityConfig(linkRateLimit = "#{limits.link}")
    private static final class ELRateLimit {
    }

    @SecurityConfig(maxLoginFailures = -1)
    private static final class NegativeMaxLoginFailures {
    }

    @SecurityConfig(maxLoginFailures = 1_001)
    private static final class TooManyMaxLoginFailures {
    }

    @SecurityConfig(rateLimitMaxCounters = 999)
    private static final class TooFewRateLimitMaxCounters {
    }

    @SecurityConfig(emailVerificationRequired = "false")
    private static final class EmailVerificationNotRequired {
    }

    @SecurityConfig(magicLinkAutoLogin = "true")
    private static final class DirectMagicLink {
    }

    @SecurityConfig(baseURL = "https://example.com/app?a=b")
    private static final class BaseURLWithQuery {
    }

    @SecurityConfig(baseURL = "https://example.com/app#a")
    private static final class BaseURLWithFragment {
    }

    @SecurityConfig(baseURL = "https://user@example.com/app")
    private static final class BaseURLWithUserInfo {
    }

    @SecurityConfig(baseURL = "https://example.com//")
    private static final class BaseURLWithTrailingSlashes {
    }

    @SecurityConfig(baseURL = "https://example.com", magicLinkPage = "/magic link.xhtml")
    private static final class InvalidMagicLinkPage {
    }

    @SecurityConfig(magicLinkAutoLogin = "ture")
    private static final class InvalidMagicLinkAutoLogin {
    }

    @SecurityConfig(baseURL = "http://example.com")
    private static final class PublicHttpBaseURL {
    }

    @SecurityConfig(baseURL = "http://localhost:8080/app")
    private static final class LocalHttpBaseURL {
    }

    @SecurityConfig(baseURL = "https://example.com", passwordHashIterations = 599_999)
    private static final class FewPasswordHashIterations {
    }

    @SecurityConfig(baseURL = "example.com", loginPage = "#{pages.login}")
    private static final class InvalidBaseURLWithELPage {
    }

    @SecurityConfig(loginPage = "login.xhtml")
    private static final class LoginPageWithoutSlash {
    }

    @SecurityConfig(loginPage = "")
    private static final class EmptyLoginPage {
    }

    @SecurityConfig(landingPage = "")
    private static final class EmptyLandingPage {
    }

    @SecurityConfig(logoutPage = "")
    private static final class EmptyLogoutPage {
    }

    @SecurityConfig(landingPage = "//user/")
    private static final class LandingPageWithTwoSlashes {
    }

    @SecurityConfig(logoutPage = "/\\bye")
    private static final class LogoutPageWithBackslash {
    }

    @SecurityConfig(providerLinkPage = "link.xhtml")
    private static final class ProviderLinkPageWithoutSlash {
    }

    @SecurityConfig(mfaPage = "mfa.xhtml")
    private static final class MfaPageWithoutSlash {
    }

    @SecurityConfig(
        loginPage = "${pages.login}", landingPage = "${pages.other}", logoutPage = "${pages.other}", providerLinkPage = "${pages.other}", mfaPage = "${pages.other}"
    )
    private static final class BeanPages {
    }

    @SecurityConfig(landingPage = "/user/#top", mfaPage = "#{pages.mfa}")
    private static final class ValidPages {
    }

    @SecurityConfig(baseURL = "https://example.com", magicLinkPage = "login.xhtml")
    private static final class MagicLinkPageWithoutSlash {
    }

    @SecurityConfig(baseURL = "#{config.baseURL}", magicLinkPage = "login.xhtml")
    private static final class MagicLinkPageWithoutSlashAndELBaseURL {
    }

    @SecurityConfig(baseURL = "https://example.com", magicLinkPage = "/login.xhtml#top")
    private static final class MagicLinkPageWithFragment {
    }

    @SecurityConfig(baseURL = "https://example.com", magicLinkPage = "//pages/login.xhtml")
    private static final class MagicLinkPageWithAuthority {
    }

    @SecurityConfig(baseURL = "https://example.com", magicLinkPage = "/pages/../login.xhtml")
    private static final class MagicLinkPageWithDotSegments {
    }

    @SecurityConfig(baseURL = "https://example.com/app", magicLinkPage = "/login.xhtml?mode=link")
    private static final class MagicLinkPageWithQuery {
    }

    @SecurityConfig(baseURL = "https://example.com/app", tokenParameter = "code")
    private static final class CustomTokenParameter {
    }

    @SecurityConfig(mfaPage = "/code.xhtml", mfaMaxAge = "PT1H", mfaRateLimit = "0", totpSecretKey = OmniSecurityIT.TOTP_SECRET_KEY, totpIssuer = "Example")
    private static final class CustomMfa {
    }

    @SecurityConfig(totpSecretKey = "c2hvcnQ=")
    private static final class ShortTotpSecretKey {
    }

    @SecurityConfig(totpSecretKey = "not Base64!")
    private static final class InvalidTotpSecretKey {
    }

    @SecurityConfig(mfaMaxAge = "PT59S")
    private static final class TooSmallMfaMaxAge {
    }

    @SecurityConfig(mfaMaxAge = "PT1H1S")
    private static final class TooLargeMfaMaxAge {
    }

    @SecurityConfig(mfaRateLimit = "5")
    private static final class InvalidMfaRateLimit {
    }

    @SecurityConfig(tokenParameter = "my token")
    private static final class InvalidTokenParameter {
    }

    @SecurityConfig(tokenParameter = "#{config.parameter}")
    private static final class ELTokenParameter {
    }

    @SecurityConfig(baseURL = "HTTPS://example.com/app")
    private static final class UpperCaseScheme {
    }

    @SecurityConfig(
        oauthProviders = @SecurityOAuthProvider(type = SecurityOAuthProviderType.GOOGLE, clientId = "id", clientSecret = "secret")
    )
    private static final class ProviderWithoutBaseURL {
    }

    @SecurityConfig(baseURL = "https://exa mple.com")
    private static final class MalformedBaseURL {
    }

    @SecurityConfig(providerLinkPage = "/link.xhtml")
    private static final class OwnProviderLinkPage {
    }

    @SecurityConfig(
        baseURL = "https://example.com", loginPage = "#{bean.loginPage}", loginRateLimit = "#{bean.rateLimit}", emailVerificationRequired = "#{bean.required}", emailVerificationMaxAge = "#{bean.maxAge}", passwordResetMaxAge = "#{bean.maxAge}", magicLinkMaxAge = "#{bean.maxAge}", magicLinkAutoLogin = "#{bean.autoLogin}", refuseCrossSiteRequests = "true", additionalAllowedOrigins = "#{bean.origin}", mfaMaxAge = "#{bean.maxAge}", mfaRateLimit = "#{bean.rateLimit}"
    )
    private static final class ELSettings {
    }

    private final List<SecuritySettings> registered = new ArrayList<>();

    @SecurityConfig(
        baseURL = "https://example.com", oauthProviders = {
            @SecurityOAuthProvider(type = SecurityOAuthProviderType.GOOGLE, clientId = "id", clientSecret = "secret"),
            @SecurityOAuthProvider(type = SecurityOAuthProviderType.MICROSOFT, name = "staff", clientId = "id", clientSecret = "secret")
        }
    )
    private static final class TwoProviders {
    }

    private SecuritySettings register(ServletContext servletContext, SecurityConfig config) {
        var settings = SecuritySettings.register(servletContext, config);
        registered.add(settings);
        return settings;
    }

    @AfterEach
    void unregister() {
        registered.forEach(SecuritySettings::unregister);
    }

    @Test
    void unknownProviderNameIsRejectedWithExistingNames() {
        var settings = register(servletContext(), TwoProviders.class.getAnnotation(SecurityConfig.class));
        assertEquals("google", settings.getProvider("google").name());
        var exception = assertThrows(IllegalArgumentException.class, () -> settings.getProvider("GOOGLE"));
        assertEquals("@SecurityConfig(oauthProviders) has no provider with name GOOGLE, only: google, staff", exception.getMessage());
    }

    @Test
    void mfaDefaults() {
        var settings = register(servletContext(), OwnLoginPage.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        assertEquals("/signin.xhtml", settings.getMfaPage());
        assertEquals(Duration.ofMinutes(10), settings.getMfaMaxAge());
        assertEquals(new SecuritySettings.RateLimit(5, Duration.ofMinutes(15)), settings.getMfaRateLimit().orElseThrow());
        assertEquals("localhost", settings.getTotpIssuer(requestTo("localhost")));
    }

    @Test
    void customMfaSettingsApply() {
        var settings = register(servletContext(), CustomMfa.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        assertEquals("/code.xhtml", settings.getMfaPage());
        assertEquals(Duration.ofHours(1), settings.getMfaMaxAge());
        assertTrue(settings.getMfaRateLimit().isEmpty());
        assertArrayEquals(Base64.getDecoder().decode(OmniSecurityIT.TOTP_SECRET_KEY), settings.getTotpSecretKey().getEncoded());
        assertEquals("Example", settings.getTotpIssuer(requestTo("localhost")));
    }

    @Test
    void totpIssuerDefaultsToHostOfBaseURL() {
        var settings = register(servletContext(), BaseURLWithTrailingSlash.class.getAnnotation(SecurityConfig.class));
        assertEquals("example.com", settings.getTotpIssuer(requestTo("localhost")));
    }

    @Test
    void invalidMfaSettingsFailAtStartup() {
        assertFailsAtStartup(TooSmallMfaMaxAge.class, "mfaMaxAge");
        assertFailsAtStartup(TooLargeMfaMaxAge.class, "mfaMaxAge");
        assertFailsAtStartup(InvalidMfaRateLimit.class, "mfaRateLimit");
        assertFailsAtStartup(ShortTotpSecretKey.class, "totpSecretKey");
        assertFailsAtStartup(InvalidTotpSecretKey.class, "totpSecretKey");
    }

    @Test
    void missingTotpSecretKeyFailsOnUse() {
        var settings = register(servletContext(), null);
        settings.resolve();
        var exception = assertThrows(IllegalStateException.class, settings::getTotpSecretKey);
        assertTrue(exception.getMessage().contains("totpSecretKey"), exception.getMessage());
    }

    private void assertFailsAtStartup(Class<?> type, String attribute) {
        var settings = register(servletContext(), type.getAnnotation(SecurityConfig.class));
        var exception = assertThrows(IllegalStateException.class, () -> settings.resolve());
        assertTrue(exception.getMessage().contains(attribute), exception.getMessage());
        settings.unregister();
    }

    private static HttpServletRequest requestTo(String serverName) {
        return Stubs.stub(HttpServletRequest.class, (method, args) -> "getServerName".equals(method) ? serverName : null);
    }

    @Test
    void currentReturnsRegisteredSettings() {
        var settings = register(servletContext(), null);
        assertSame(settings, SecuritySettings.current());
    }

    @Test
    void currentFailsAfterUnregister() {
        register(servletContext(), null).unregister();
        assertThrows(IllegalStateException.class, SecuritySettings::current);
    }

    @Test
    void secondRegistrationWithSameClassLoaderFails() {
        register(servletContext(), null);
        assertThrows(IllegalStateException.class, () -> SecuritySettings.register(servletContext(), null));
    }

    @Test
    void uninitializedApplicationFails() {
        var servletContext = servletContext();
        assertThrows(IllegalStateException.class, () -> SecuritySettings.of(servletContext));
    }

    @Test
    void missingValueFailsAtStartup() {
        var settings = register(servletContext(), MissingValue.class.getAnnotation(SecurityConfig.class));
        assertThrows(IllegalStateException.class, () -> settings.resolve());
    }

    @Test
    void firstUseBeforeStartupResolvesOnce() {
        var settings = register(servletContext(), PropertyValue.class.getAnnotation(SecurityConfig.class));
        System.setProperty(LOGIN_PAGE, "/first");

        try {
            assertEquals("/first", settings.getLoginPage());
            System.setProperty(LOGIN_PAGE, "/second");
            settings.resolve();
            assertEquals("/first", settings.getLoginPage());
        }
        finally {
            System.clearProperty(LOGIN_PAGE);
        }
    }

    @Test
    void beanWhichReadsSettingsWhileResolvedFails() {
        var settings = register(servletContext(), BeanValue.class.getAnnotation(SecurityConfig.class));
        var exception = assertThrows(IllegalStateException.class, () -> settings.resolve(expression -> settings.getLogoutPage()));
        assertTrue(exception.getMessage().contains("may not use them while it is created or while its property is read"), exception.getMessage());
    }

    @Test
    void resolveAfterFailedResolveTriesAgain() {
        var settings = register(servletContext(), BeanValue.class.getAnnotation(SecurityConfig.class));
        assertThrows(IllegalStateException.class, () -> settings.resolve(expression -> settings.getLogoutPage()));
        settings.resolve(expression -> "/home");
        assertEquals("/home", settings.getLandingPage());
    }

    @Test
    void elIsNotEvaluatedAtStartup() {
        var settings = register(servletContext(), ELValue.class.getAnnotation(SecurityConfig.class));
        assertDoesNotThrow(() -> settings.resolve());
    }

    @Test
    void settingsWithELAreNotCheckedAtStartup() {
        var settings = register(servletContext(), ELSettings.class.getAnnotation(SecurityConfig.class));
        assertDoesNotThrow(() -> settings.resolve());
    }

    @Test
    void providerNeedsBaseURL() {
        assertFailsAtStartup(ProviderWithoutBaseURL.class, "baseURL");
    }

    @Test
    void malformedBaseURLFailsAtStartup() {
        assertFailsAtStartup(MalformedBaseURL.class, "baseURL");
    }

    @Test
    void providerLinkPageDefaultsToLoginPage() {
        assertEquals("/signin.xhtml", register(servletContext(), OwnLoginPage.class.getAnnotation(SecurityConfig.class)).getProviderLinkPage());
        unregister();
        assertEquals("/link.xhtml", register(servletContext(), OwnProviderLinkPage.class.getAnnotation(SecurityConfig.class)).getProviderLinkPage());
    }

    @Test
    void loginFailedMessageUsesGivenEvaluator() {
        var settings = register(servletContext(), ELValue.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        var expected = "Wrong #{i18n.loginFailed} (" + System.getProperty(JAVA_VERSION) + ")";
        assertEquals(expected, settings.getMessage(SecurityMessages::loginFailed, expression -> "Wrong " + expression));
    }

    @Test
    void loginFailedMessageFallsBackToDefault() {
        var settings = register(servletContext(), ELValue.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        assertEquals("Login failed.", settings.getMessage(SecurityMessages::loginFailed, expression -> {
            throw new IllegalArgumentException(expression);
        }));
    }

    @Test
    void messagesWithSameExpressionFallBackToOwnDefault() {
        var settings = register(servletContext(), SharedMessage.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        Function<String, Object> failing = expression -> {
            throw new IllegalArgumentException(expression);
        };
        assertEquals("Your email is verified.", settings.getMessage(SecurityMessages::emailVerified, failing));
        assertEquals("Your email is changed.", settings.getMessage(SecurityMessages::emailChanged, failing));
        assertEquals("Shared", settings.getMessage(SecurityMessages::emailVerified, expression -> "Shared"));
    }

    @Test
    void messagesWithSameExpressionShareOneWarning() {
        var settings = register(servletContext(), SharedMessage.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        Function<String, Object> failing = expression -> {
            throw new IllegalArgumentException(expression);
        };
        var records = recordLogs(() -> {
            settings.getMessage(SecurityMessages::emailVerified, failing);
            settings.getMessage(SecurityMessages::emailChanged, failing);
        });
        assertEquals(List.of(Level.WARNING, Level.FINE), records.stream().map(LogRecord::getLevel).toList());
    }

    @Test
    void messagesWhichAreNotSetKeepTheirDefault() {
        var settings = register(servletContext(), SharedMessage.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        assertEquals("Done.", settings.getMessage(SecurityMessages::passwordReset));
        assertEquals("Login failed.", settings.getMessage(SecurityMessages::loginFailed));
    }

    @Test
    void loginFailedMessageLogsWarningOnlyOnFirstFailure() {
        var settings = register(servletContext(), ELValue.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        var records = recordLogs(() -> {
            for (int i = 0; i < 2; i++) {
                settings.getMessage(SecurityMessages::loginFailed, expression -> {
                    throw new IllegalArgumentException(expression);
                });
            }
        });
        assertEquals(2, records.size());
        assertEquals(Level.WARNING, records.get(0).getLevel());
        assertNotNull(records.get(0).getThrown());
        assertEquals(Level.FINE, records.get(1).getLevel());
        assertNull(records.get(1).getThrown());
    }

    @Test
    void loginIsRefreshedByDefault() {
        assertTrue(register(servletContext(), null).isRefreshLoginOnUserChange());
    }

    @Test
    void loginRefreshCanBeTurnedOff() {
        assertFalse(register(servletContext(), NoRefreshLoginOnUserChange.class.getAnnotation(SecurityConfig.class)).isRefreshLoginOnUserChange());
    }

    @Test
    void invalidRefreshLoginOnUserChangeFailsAtStartup() {
        var settings = register(servletContext(), InvalidRefreshLoginOnUserChange.class.getAnnotation(SecurityConfig.class));
        var exception = assertThrows(IllegalStateException.class, () -> settings.resolve());
        assertTrue(exception.getMessage().contains("refreshLoginOnUserChange"), exception.getMessage());
    }

    @Test
    void invalidPreventPrivatePageCachingFailsAtStartup() {
        assertFailsAtStartup(InvalidPreventPrivatePageCaching.class, "preventPrivatePageCaching");
    }

    @Test
    void linkPageIsFixedUnlessItNeedsEvaluationOrBaseURL() {
        assertEquals(List.of(LinkKind.EMAIL_CHANGE, LinkKind.EMAIL_CHANGE_UNDO), fixedEmailChangePages(FixedEmailChangePages.class));
        assertEquals(List.of(), fixedEmailChangePages(EmailChangePagesWithoutBaseURL.class));
        assertEquals(List.of(LinkKind.EMAIL_CHANGE_UNDO), fixedEmailChangePages(EmailChangePageByEL.class));
        assertEquals(List.of(LinkKind.EMAIL_CHANGE), fixedEmailChangePages(EmailChangeUndoPageByEL.class));
        assertEquals(List.of(LinkKind.EMAIL_CHANGE), fixedEmailChangePages(NoUndoOfEmailChange.class));
    }

    private List<LinkKind> fixedEmailChangePages(Class<?> config) {
        var settings = register(servletContext(), config.getAnnotation(SecurityConfig.class));

        try {
            return Stream.of(LinkKind.EMAIL_CHANGE, LinkKind.EMAIL_CHANGE_UNDO).filter(settings::hasFixedLinkPage).toList();
        }
        finally {
            settings.unregister();
        }
    }

    @Test
    void passwordChangeMessagesHaveDefaults() {
        var settings = register(servletContext(), null);
        assertEquals("Your password is changed.", settings.getMessage(SecurityMessages::passwordChanged));
        assertEquals("The current password is wrong.", settings.getMessage(SecurityMessages::wrongPassword));
    }

    @Test
    void messagesOfAccountPageHaveDefaults() {
        var settings = register(servletContext(), null);
        assertEquals("All your devices are forgotten.", settings.getMessage(SecurityMessages::rememberMeForgotten));
        assertEquals("The login is no longer linked to your account.", settings.getMessage(SecurityMessages::providerUnlinked));
        assertEquals("Two-factor authentication is turned off.", settings.getMessage(SecurityMessages::mfaDisabled));
    }

    @Test
    void rateLimitsHaveDefaults() {
        var settings = register(servletContext(), null);
        assertEquals(new SecuritySettings.RateLimit(20, Duration.ofMinutes(1)), settings.getClientRateLimit().orElseThrow());
        assertEquals(new SecuritySettings.RateLimit(10, Duration.ofMinutes(1)), settings.getLoginRateLimit().orElseThrow());
        assertEquals(new SecuritySettings.RateLimit(3, Duration.ofMinutes(15)), settings.getLinkRateLimit().orElseThrow());
        assertEquals("Too many attempts. Try again later.", settings.getMessage(SecurityMessages::tooManyAttempts));
        assertEquals(100_000, settings.getRateLimitMaxCounters());
    }

    @Test
    void lowestPasswordHashIterationsAndRateLimitMaxCountersPass() {
        var settings = register(servletContext(), LowestPasswordHashIterationsAndRateLimitMaxCounters.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        assertEquals(1_024, settings.getPasswordHashIterations());
        assertEquals(1_000, settings.getRateLimitMaxCounters());
    }

    @Test
    void tooFewPasswordHashIterationsFailAtStartup() {
        var settings = register(servletContext(), TooFewPasswordHashIterations.class.getAnnotation(SecurityConfig.class));
        var exception = assertThrows(IllegalStateException.class, () -> settings.resolve());
        assertTrue(exception.getMessage().contains("passwordHashIterations"), exception.getMessage());
    }

    @Test
    void tooFewRateLimitMaxCountersFailsAtStartup() {
        var settings = register(servletContext(), TooFewRateLimitMaxCounters.class.getAnnotation(SecurityConfig.class));
        var exception = assertThrows(IllegalStateException.class, () -> settings.resolve());
        assertTrue(exception.getMessage().contains("rateLimitMaxCounters"), exception.getMessage());
    }

    @Test
    void invalidMaxLoginFailuresFailsAtStartup() {
        for (var type : List.of(NegativeMaxLoginFailures.class, TooManyMaxLoginFailures.class)) {
            var message = assertThrows(IllegalStateException.class, () -> resolve(type)).getMessage();
            assertTrue(message.contains("maxLoginFailures"), message);
        }

        assertEquals(0, register(servletContext(), null).getMaxLoginFailures());
    }

    @Test
    void rateLimitsCanBeTurnedOffAndTakeTheirBounds() {
        var settings = register(servletContext(), OwnRateLimits.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        assertTrue(settings.getClientRateLimit().isEmpty());
        assertEquals(new SecuritySettings.RateLimit(1, Duration.ofSeconds(1)), settings.getLoginRateLimit().orElseThrow());
        assertEquals(new SecuritySettings.RateLimit(1_000, Duration.ofDays(1)), settings.getLinkRateLimit().orElseThrow());
    }

    @Test
    void invalidRateLimitFailsAtStartup() {
        var types = List.of(
            RateLimitWithoutWindow.class, ZeroAttemptsRateLimit.class, TooManyAttemptsRateLimit.class, TooSmallRateLimitWindow.class,
            TooLargeRateLimitWindow.class,
            UnparseableRateLimitWindow.class
        );

        for (var type : types) {
            var settings = register(servletContext(), type.getAnnotation(SecurityConfig.class));
            var exception = assertThrows(IllegalStateException.class, () -> settings.resolve(), type.getSimpleName());
            assertTrue(exception.getMessage().contains("RateLimit"), exception.getMessage());
            settings.unregister();
        }
    }

    @Test
    void pageWhichDoesNotStartWithOneSlashFailsAtStartup() {
        var types = List.of(
            LoginPageWithoutSlash.class, LandingPageWithTwoSlashes.class, LogoutPageWithBackslash.class, ProviderLinkPageWithoutSlash.class,
            MfaPageWithoutSlash.class, EmptyLoginPage.class, EmptyLandingPage.class, EmptyLogoutPage.class
        );

        for (var type : types) {
            var settings = register(servletContext(), type.getAnnotation(SecurityConfig.class));
            var exception = assertThrows(IllegalStateException.class, () -> settings.resolve(), type.getSimpleName());
            assertTrue(exception.getMessage().contains("must be a path which starts with one slash"), exception.getMessage());
            settings.unregister();
        }
    }

    @Test
    void evaluatedPageWhichDoesNotStartWithOneSlashFailsOnUse() {
        var pages = Map.<String, Function<SecuritySettings, String>>of(
            "loginPage", SecuritySettings::getLoginPage, "landingPage", SecuritySettings::getLandingPage, "logoutPage", SecuritySettings::getLogoutPage,
            "providerLinkPage", SecuritySettings::getProviderLinkPage, "mfaPage", SecuritySettings::getMfaPage
        );

        for (var invalid : List.of("page.xhtml", "//example.org", "/\\example.org", "/\t/example.org", "/\r\n\\example.org", "https://example.org")) {
            var settings = register(servletContext(), BeanPages.class.getAnnotation(SecurityConfig.class));
            settings.resolve(expression -> invalid);

            pages.forEach((attribute, page) -> {
                var exception = assertThrows(IllegalStateException.class, () -> page.apply(settings), attribute);
                assertEquals("@SecurityConfig(" + attribute + ") must be a path which starts with one slash: " + invalid, exception.getMessage());
            });

            settings.unregister();
        }
    }

    @Test
    void onlyOptionalPageMayEvaluateToEmpty() {
        var settings = register(servletContext(), BeanPages.class.getAnnotation(SecurityConfig.class));
        settings.resolve(expression -> expression.contains("login") ? "/signin" : "");
        assertThrows(IllegalStateException.class, () -> settings.getLandingPage());
        assertThrows(IllegalStateException.class, () -> settings.getLogoutPage());
        assertEquals("/signin", settings.getProviderLinkPage());
        assertEquals("/signin", settings.getMfaPage());
    }

    @Test
    void pageWithFragmentOrELIsAcceptedAtStartup() {
        var settings = register(servletContext(), ValidPages.class.getAnnotation(SecurityConfig.class));
        assertDoesNotThrow(() -> settings.resolve());
    }

    @Test
    void rateLimitWithELIsNotCheckedAtStartup() {
        var settings = register(servletContext(), ELRateLimit.class.getAnnotation(SecurityConfig.class));
        assertDoesNotThrow(() -> settings.resolve());
    }

    @Test
    void sessionMaxAgeIsThirtyDaysByDefaultAndCanBeTurnedOff() {
        assertEquals(Optional.empty(), resolve(NoSessionMaxAge.class).getSessionMaxAge());
        assertEquals(Optional.of(Duration.ofDays(30)), register(servletContext(), null).getSessionMaxAge());
    }

    @Test
    void invalidSessionMaxAgeFailsAtStartup() {
        for (var type : List.of(TooShortSessionMaxAge.class, TooLongSessionMaxAge.class)) {
            var message = assertThrows(IllegalStateException.class, () -> resolve(type)).getMessage();
            assertTrue(message.contains("sessionMaxAge"), message);
        }
    }

    @Test
    void rememberMeMaxAgeDefaultsToThirtyDays() {
        var settings = register(servletContext(), null);
        assertEquals(Duration.ofDays(30), settings.getRememberMeMaxAge());
    }

    @Test
    void rememberMeMaxAgeOfOneYearIsAccepted() {
        var settings = register(servletContext(), LargestMaxAge.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        assertEquals(Duration.ofDays(365), settings.getRememberMeMaxAge());
    }

    @Test
    void invalidRememberMeMaxAgeFailsAtStartup() {
        for (var type : List.of(UnparseableMaxAge.class, NegativeMaxAge.class, ZeroMaxAge.class, SubDayMaxAge.class, TooLargeMaxAge.class)) {
            var settings = register(servletContext(), type.getAnnotation(SecurityConfig.class));
            var exception = assertThrows(IllegalStateException.class, () -> settings.resolve(), type.getSimpleName());
            assertTrue(exception.getMessage().contains("rememberMeMaxAge"), exception.getMessage());
            settings.unregister();
        }
    }

    @Test
    void rememberMeMaxAgeWithELIsNotCheckedAtStartup() {
        var settings = register(servletContext(), ELMaxAge.class.getAnnotation(SecurityConfig.class));
        assertDoesNotThrow(() -> settings.resolve());
    }

    @Test
    void rememberMeDoesNotSlideByDefault() {
        assertFalse(register(servletContext(), null).isRememberMeSliding());
    }

    @Test
    void rememberMeSlidingCanBeTurnedOn() {
        assertTrue(register(servletContext(), SlidingRememberMe.class.getAnnotation(SecurityConfig.class)).isRememberMeSliding());
    }

    @Test
    void invalidRememberMeSlidingFailsAtStartup() {
        var settings = register(servletContext(), InvalidRememberMeSliding.class.getAnnotation(SecurityConfig.class));
        var exception = assertThrows(IllegalStateException.class, () -> settings.resolve());
        assertTrue(exception.getMessage().contains("rememberMeSliding"), exception.getMessage());
    }

    @Test
    void baseURLIsNeededForMagicLink() {
        var settings = register(servletContext(), null);
        var exception = assertThrows(IllegalStateException.class, () -> settings.getBaseURL());
        assertTrue(exception.getMessage().contains("baseURL"), exception.getMessage());
    }

    @Test
    void relativeBaseURLFailsAtStartup() {
        var settings = register(servletContext(), RelativeBaseURL.class.getAnnotation(SecurityConfig.class));
        var exception = assertThrows(IllegalStateException.class, () -> settings.resolve());
        assertTrue(exception.getMessage().contains("baseURL"), exception.getMessage());
    }

    @Test
    void baseURLWithELIsNotCheckedAtStartup() {
        var settings = register(servletContext(), ELBaseURL.class.getAnnotation(SecurityConfig.class));
        assertDoesNotThrow(() -> settings.resolve());
    }

    @Test
    void baseURLLosesTrailingSlash() {
        var settings = register(servletContext(), BaseURLWithTrailingSlash.class.getAnnotation(SecurityConfig.class));
        assertEquals("https://example.com/app", settings.getBaseURL());
    }

    @Test
    void magicLinkPageDefaultsToLoginPage() {
        var settings = register(servletContext(), OwnLoginPage.class.getAnnotation(SecurityConfig.class));
        assertEquals("/signin.xhtml", settings.getLinkPage(LinkKind.MAGIC_LINK));
    }

    @Test
    void magicLinkMaxAgeDefaultsToFifteenMinutes() {
        var settings = register(servletContext(), null);
        assertEquals(Duration.ofMinutes(15), settings.getLinkMaxAge(LinkKind.MAGIC_LINK));
    }

    @Test
    void invalidMagicLinkMaxAgeFailsAtStartup() {
        for (var type : List.of(ZeroMagicLinkMaxAge.class, TooLargeMagicLinkMaxAge.class)) {
            var settings = register(servletContext(), type.getAnnotation(SecurityConfig.class));
            var exception = assertThrows(IllegalStateException.class, () -> settings.resolve(), type.getSimpleName());
            assertTrue(exception.getMessage().contains("magicLinkMaxAge"), exception.getMessage());
            settings.unregister();
        }
    }

    @Test
    void magicLinkMaxAgeOfOneDayIsAccepted() {
        var settings = register(servletContext(), LargestMagicLinkMaxAge.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        assertEquals(Duration.ofDays(1), settings.getLinkMaxAge(LinkKind.MAGIC_LINK));
    }

    @Test
    void magicLinkIsConfirmedByDefault() {
        assertFalse(register(servletContext(), null).isMagicLinkAutoLogin());
    }

    @Test
    void magicLinkCanBeDirect() {
        assertTrue(register(servletContext(), DirectMagicLink.class.getAnnotation(SecurityConfig.class)).isMagicLinkAutoLogin());
    }

    @Test
    void baseURLWithQueryFragmentOrUserInfoFailsAtStartup() {
        for (var type : List.of(BaseURLWithQuery.class, BaseURLWithFragment.class, BaseURLWithUserInfo.class)) {
            var settings = register(servletContext(), type.getAnnotation(SecurityConfig.class));
            var exception = assertThrows(IllegalStateException.class, () -> settings.resolve(), type.getSimpleName());
            assertTrue(exception.getMessage().contains("baseURL"), exception.getMessage());
            settings.unregister();
        }
    }

    @Test
    void baseURLLosesAllTrailingSlashes() {
        var settings = register(servletContext(), BaseURLWithTrailingSlashes.class.getAnnotation(SecurityConfig.class));
        assertEquals("https://example.com", settings.getBaseURL());
    }

    @Test
    void invalidMagicLinkPageFailsAtStartup() {
        var settings = register(servletContext(), InvalidMagicLinkPage.class.getAnnotation(SecurityConfig.class));
        var exception = assertThrows(IllegalStateException.class, () -> settings.resolve());
        assertTrue(exception.getMessage().contains("magicLinkPage"), exception.getMessage());
    }

    @Test
    void invalidMagicLinkAutoLoginFailsAtStartup() {
        var settings = register(servletContext(), InvalidMagicLinkAutoLogin.class.getAnnotation(SecurityConfig.class));
        var exception = assertThrows(IllegalStateException.class, () -> settings.resolve());
        assertTrue(exception.getMessage().contains("magicLinkAutoLogin"), exception.getMessage());
    }

    @Test
    void emailVerificationPageDefaultsToLoginPage() {
        var settings = register(servletContext(), OwnLoginPage.class.getAnnotation(SecurityConfig.class));
        assertEquals("/signin.xhtml", settings.getLinkPage(LinkKind.EMAIL_VERIFICATION));
    }

    @Test
    void emailVerificationLinkStartsWithItsOwnPage() {
        var settings = register(servletContext(), OwnEmailVerificationPage.class.getAnnotation(SecurityConfig.class));
        assertEquals("https://example.com/app/verify.xhtml?token=", settings.getLinkPrefix(LinkKind.EMAIL_VERIFICATION));
        assertEquals("https://example.com/app/login?token=", settings.getLinkPrefix(LinkKind.MAGIC_LINK));
    }

    @Test
    void emailVerificationMaxAgeDefaultsToOneDay() {
        var settings = register(servletContext(), null);
        assertEquals(Duration.ofDays(1), settings.getLinkMaxAge(LinkKind.EMAIL_VERIFICATION));
    }

    @Test
    void invalidEmailVerificationMaxAgeFailsAtStartup() {
        for (var type : List.of(TooSmallEmailVerificationMaxAge.class, TooLargeEmailVerificationMaxAge.class)) {
            var settings = register(servletContext(), type.getAnnotation(SecurityConfig.class));
            var exception = assertThrows(IllegalStateException.class, () -> settings.resolve(), type.getSimpleName());
            assertTrue(exception.getMessage().contains("emailVerificationMaxAge"), exception.getMessage());
            settings.unregister();
        }
    }

    @Test
    void emailVerificationMaxAgeOfSevenDaysIsAccepted() {
        var settings = register(servletContext(), LargestEmailVerificationMaxAge.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        assertEquals(Duration.ofDays(7), settings.getLinkMaxAge(LinkKind.EMAIL_VERIFICATION));
    }

    @Test
    void invalidEmailVerificationPageFailsAtStartup() {
        var settings = register(servletContext(), InvalidEmailVerificationPage.class.getAnnotation(SecurityConfig.class));
        var exception = assertThrows(IllegalStateException.class, () -> settings.resolve());
        assertTrue(exception.getMessage().startsWith("@SecurityConfig(emailVerificationPage)"), exception.getMessage());
    }

    @Test
    void emailVerificationIsRequiredByDefault() {
        assertTrue(register(servletContext(), null).isEmailVerificationRequired());
    }

    @Test
    void emailVerificationCanBeNotRequired() {
        assertFalse(register(servletContext(), EmailVerificationNotRequired.class.getAnnotation(SecurityConfig.class)).isEmailVerificationRequired());
    }

    @Test
    void invalidEmailVerificationRequiredFailsAtStartup() {
        var settings = register(servletContext(), InvalidEmailVerificationRequired.class.getAnnotation(SecurityConfig.class));
        var exception = assertThrows(IllegalStateException.class, () -> settings.resolve());
        assertTrue(exception.getMessage().contains("emailVerificationRequired"), exception.getMessage());
    }

    @Test
    void passwordResetPageDefaultsToLoginPage() {
        var settings = register(servletContext(), OwnLoginPage.class.getAnnotation(SecurityConfig.class));
        assertEquals("/signin.xhtml", settings.getLinkPage(LinkKind.PASSWORD_RESET));
    }

    @Test
    void passwordResetLinkStartsWithItsOwnPage() {
        var settings = register(servletContext(), OwnPasswordResetPage.class.getAnnotation(SecurityConfig.class));
        assertEquals("https://example.com/app/reset.xhtml?token=", settings.getLinkPrefix(LinkKind.PASSWORD_RESET));
    }

    @Test
    void passwordResetMaxAgeDefaultsToOneHour() {
        assertEquals(Duration.ofHours(1), register(servletContext(), null).getLinkMaxAge(LinkKind.PASSWORD_RESET));
    }

    @Test
    void invalidPasswordResetMaxAgeFailsAtStartup() {
        for (var type : List.of(TooSmallPasswordResetMaxAge.class, TooLargePasswordResetMaxAge.class)) {
            var settings = register(servletContext(), type.getAnnotation(SecurityConfig.class));
            var exception = assertThrows(IllegalStateException.class, () -> settings.resolve(), type.getSimpleName());
            assertTrue(exception.getMessage().contains("passwordResetMaxAge"), exception.getMessage());
            settings.unregister();
        }
    }

    @Test
    void emailChangeLinkNeedsItsOwnPage() {
        var settings = register(servletContext(), OwnPasswordResetPage.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        assertFalse(settings.hasLinkPage(LinkKind.EMAIL_CHANGE));
        assertTrue(settings.hasLinkPage(LinkKind.MAGIC_LINK));
        var exception = assertThrows(IllegalStateException.class, () -> settings.getLinkPrefix(LinkKind.EMAIL_CHANGE));
        assertTrue(exception.getMessage().contains("emailChangePage"), exception.getMessage());
    }

    @Test
    void accountDeletionLinkNeedsItsOwnPageAndNeverLogsIn() {
        var settings = register(servletContext(), null);
        assertFalse(settings.hasLinkPage(LinkKind.ACCOUNT_DELETION));
        assertFalse(settings.isLinkAutoLogin(LinkKind.ACCOUNT_DELETION));
        assertEquals(Duration.ofHours(1), settings.getLinkMaxAge(LinkKind.ACCOUNT_DELETION));
        var exception = assertThrows(IllegalStateException.class, () -> settings.getLinkPage(LinkKind.ACCOUNT_DELETION));
        assertTrue(exception.getMessage().contains("accountDeletionPage"), exception.getMessage());
    }

    @Test
    void invalidAccountDeletionSettingsFailAtStartup() {
        assertFailsAtStartup(InvalidAccountDeletionPage.class, "accountDeletionPage");
        assertFailsAtStartup(TooLongAccountDeletionMaxAge.class, "accountDeletionMaxAge");
    }

    @SecurityConfig(baseURL = "https://example.com", accountDeletionPage = "delete")
    private static final class InvalidAccountDeletionPage {
    }

    @SecurityConfig(accountDeletionMaxAge = "P2D")
    private static final class TooLongAccountDeletionMaxAge {
    }

    @Test
    void emailChangeNeedsUndoPageUnlessItHasNoGracePeriod() {
        var message = assertThrows(IllegalStateException.class, () -> resolve(NoEmailChangeUndoPage.class)).getMessage();
        assertTrue(message.contains("needs @SecurityConfig(emailChangeUndoPage)"), message);
        message = assertThrows(IllegalStateException.class, () -> resolve(EmailChangeUndoPageWithoutGracePeriod.class)).getMessage();
        assertTrue(message.contains("emailChangeUndoGracePeriod) is 0"), message);
        assertEquals(Optional.empty(), resolve(NoEmailChangeUndoGracePeriod.class).getEmailChangeUndoGracePeriod());
    }

    @Test
    void emailChangeUndoGracePeriodIsSevenDaysAndWithinOneAndThirtyDays() {
        var message = assertThrows(IllegalStateException.class, () -> resolve(TooShortEmailChangeUndoGracePeriod.class)).getMessage();
        assertTrue(message.contains("emailChangeUndoGracePeriod"), message);
        message = assertThrows(IllegalStateException.class, () -> resolve(TooLongEmailChangeUndoGracePeriod.class)).getMessage();
        assertTrue(message.contains("emailChangeUndoGracePeriod"), message);
        assertEquals(Optional.of(Duration.ofDays(7)), register(servletContext(), null).getEmailChangeUndoGracePeriod());
    }

    private SecuritySettings resolve(Class<?> config) {
        var settings = register(servletContext(), config.getAnnotation(SecurityConfig.class));

        try {
            settings.resolve();
            return settings;
        }
        finally {
            settings.unregister();
        }
    }

    @SecurityConfig(baseURL = "https://example.com", emailChangePage = "/email")
    private static final class NoEmailChangeUndoPage {
    }

    @SecurityConfig(baseURL = "https://example.com", emailChangePage = "/email", emailChangeUndoPage = "/undo", emailChangeUndoGracePeriod = "0")
    private static final class EmailChangeUndoPageWithoutGracePeriod {
    }

    @SecurityConfig(baseURL = "https://example.com", emailChangePage = "/email", emailChangeUndoGracePeriod = "0")
    private static final class NoEmailChangeUndoGracePeriod {
    }

    @SecurityConfig(emailChangeUndoGracePeriod = "PT23H")
    private static final class TooShortEmailChangeUndoGracePeriod {
    }

    @SecurityConfig(emailChangeUndoGracePeriod = "P31D")
    private static final class TooLongEmailChangeUndoGracePeriod {
    }

    @Test
    void onlyMagicLinkLogsInByDefault() {
        var settings = register(servletContext(), null);
        assertTrue(settings.isLinkAutoLogin(LinkKind.MAGIC_LINK));
        assertFalse(settings.isLinkAutoLogin(LinkKind.EMAIL_VERIFICATION));
        assertFalse(settings.isLinkAutoLogin(LinkKind.PASSWORD_RESET));
        assertFalse(settings.isLinkAutoLogin(LinkKind.EMAIL_CHANGE));
    }

    @Test
    void emailVerificationAndPasswordResetCanLogIn() {
        var settings = register(servletContext(), LinkAutoLogin.class.getAnnotation(SecurityConfig.class));
        assertTrue(settings.isLinkAutoLogin(LinkKind.EMAIL_VERIFICATION));
        assertTrue(settings.isLinkAutoLogin(LinkKind.PASSWORD_RESET));
    }

    @Test
    void invalidLinkAutoLoginFailsAtStartup() {
        for (var type : List.of(InvalidEmailVerificationAutoLogin.class, InvalidPasswordResetAutoLogin.class)) {
            var settings = register(servletContext(), type.getAnnotation(SecurityConfig.class));
            var exception = assertThrows(IllegalStateException.class, () -> settings.resolve(), type.getSimpleName());
            var attribute = type == InvalidEmailVerificationAutoLogin.class ? "emailVerificationAutoLogin" : "passwordResetAutoLogin";
            assertTrue(exception.getMessage().contains(attribute), exception.getMessage());
            settings.unregister();
        }
    }

    @Test
    void httpBaseURLOnPublicHostLogsWarning() {
        assertEquals(1, warningsOf(PublicHttpBaseURL.class).size());
    }

    @Test
    void missingBaseURLLogsWarningAtStartup() {
        var warnings = warningsOf(OwnLoginPage.class, SecuritySettings::resolve);
        assertEquals(1, warnings.size());
        assertTrue(warnings.get(0).contains("Sec-Fetch-Site"), warnings.get(0));
    }

    @SecurityConfig(staticResourcePaths = { "/static/*", "*.png" })
    private static class StaticResourcePaths {
    }

    @SecurityConfig(staticResourcePaths = "static/*")
    private static class StaticPathWithoutSlash {
    }

    @SecurityConfig(staticResourcePaths = "/static")
    private static class StaticPathOfOneFile {
    }

    @SecurityConfig(staticResourcePaths = "/static/*.png")
    private static class StaticPathOfExtensionInFolder {
    }

    @SecurityConfig(staticResourcePaths = "")
    private static class EmptyStaticPath {
    }

    @Test
    void facesResourcesAreStaticByDefault() {
        var settings = register(servletContext(), null);
        assertTrue(settings.isStaticResource("/jakarta.faces.resource/style.css.xhtml", null));
        assertTrue(settings.isStaticResource("/faces", "/jakarta.faces.resource/style.css"));
        assertFalse(settings.isStaticResource("/page.xhtml", null));
        assertFalse(settings.isStaticResource("/style.css", null));
    }

    @Test
    void staticResourcePathsMatchFolderAndExtension() {
        var settings = resolve(StaticResourcePaths.class);
        assertTrue(settings.isStaticResource("/static/a/b.css", null));
        assertTrue(settings.isStaticResource("/static", "/a.css"));
        assertTrue(settings.isStaticResource("/static", null));
        assertTrue(settings.isStaticResource("/images/a.png", null));
        assertFalse(settings.isStaticResource("/statics/a.css", null));
        assertFalse(settings.isStaticResource("/stati", null));
        assertFalse(settings.isStaticResource("/a.pngx", null));
        assertFalse(settings.isStaticResource("/jakarta.faces.resource/style.css.xhtml", null));
    }

    @Test
    void invalidStaticResourcePathFailsAtStartup() {
        for (var type : List.of(StaticPathWithoutSlash.class, StaticPathOfOneFile.class, StaticPathOfExtensionInFolder.class, EmptyStaticPath.class)) {
            assertFailsAtStartup(type, "staticResourcePaths");
        }
    }

    @Test
    void baseURLLogsNoWarningAtStartup() {
        assertEquals(0, warningsOf(LocalHttpBaseURL.class, SecuritySettings::resolve).size());
    }

    @Test
    void fewerPasswordHashIterationsThanDefaultLogWarningAtStartup() {
        assertEquals(1, warningsOf(FewPasswordHashIterations.class, SecuritySettings::resolve).size());
    }

    @Test
    void httpBaseURLOnLocalHostLogsNoWarning() {
        assertEquals(0, warningsOf(LocalHttpBaseURL.class).size());
    }

    @Test
    void invalidBaseURLFailsAtStartupAlsoWhenPageHasEL() {
        var settings = register(servletContext(), InvalidBaseURLWithELPage.class.getAnnotation(SecurityConfig.class));
        var exception = assertThrows(IllegalStateException.class, () -> settings.resolve());
        assertTrue(exception.getMessage().contains("baseURL"), exception.getMessage());
    }

    @Test
    void magicLinkPageWhichNoRequestPathMatchesFailsAtStartup() {
        for (var type : List.of(
            MagicLinkPageWithoutSlash.class, MagicLinkPageWithFragment.class, MagicLinkPageWithoutSlashAndELBaseURL.class,
            MagicLinkPageWithAuthority.class, MagicLinkPageWithDotSegments.class
        )) {
            var settings = register(servletContext(), type.getAnnotation(SecurityConfig.class));
            var exception = assertThrows(IllegalStateException.class, () -> settings.resolve(), type.getSimpleName());
            assertTrue(exception.getMessage().contains("magicLinkPage"), exception.getMessage());
            settings.unregister();
        }
    }

    @Test
    void magicLinkPageWithQueryGetsTokenAsNextParameter() {
        var settings = register(servletContext(), MagicLinkPageWithQuery.class.getAnnotation(SecurityConfig.class));
        assertEquals("https://example.com/app/login.xhtml?mode=link&token=", settings.getLinkPrefix(LinkKind.MAGIC_LINK));
    }

    @Test
    void tokenParameterNamesTokenInLink() {
        var settings = register(servletContext(), CustomTokenParameter.class.getAnnotation(SecurityConfig.class));
        assertEquals("https://example.com/app/login?code=", settings.getLinkPrefix(LinkKind.MAGIC_LINK));
    }

    @Test
    void invalidTokenParameterFailsAtStartup() {
        var settings = register(servletContext(), InvalidTokenParameter.class.getAnnotation(SecurityConfig.class));
        var exception = assertThrows(IllegalStateException.class, () -> settings.resolve());
        assertTrue(exception.getMessage().contains("tokenParameter"), exception.getMessage());
    }

    @Test
    void tokenParameterWithELIsNotCheckedAtStartup() {
        var settings = register(servletContext(), ELTokenParameter.class.getAnnotation(SecurityConfig.class));
        assertDoesNotThrow(() -> settings.resolve());
    }

    @Test
    void baseURLSchemeIgnoresCase() {
        var settings = register(servletContext(), UpperCaseScheme.class.getAnnotation(SecurityConfig.class));
        assertDoesNotThrow(() -> settings.resolve());
    }

    private List<String> warningsOf(Class<?> type) {
        return warningsOf(type, settings -> {
            settings.getBaseURL();
            settings.getBaseURL();
        });
    }

    private List<String> warningsOf(Class<?> type, Consumer<SecuritySettings> action) {
        return RecordedLog.of(SecuritySettings.class, () -> action.accept(register(servletContext(), type.getAnnotation(SecurityConfig.class))));
    }

    private static List<LogRecord> recordLogs(Runnable action) {
        var records = new ArrayList<LogRecord>();
        var handler = new Handler() {

            @Override
            public void publish(LogRecord record) {
                records.add(record);
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }

        };
        var logger = Logger.getLogger(SecuritySettings.class.getName());
        var level = logger.getLevel();
        logger.setLevel(Level.FINE);
        logger.addHandler(handler);

        try {
            action.run();
        }
        finally {
            logger.removeHandler(handler);
            logger.setLevel(level);
        }

        return records;
    }

}
