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

import static java.util.logging.Level.WARNING;
import static java.util.stream.Collectors.joining;

import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import java.time.format.DateTimeParseException;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.logging.Logger;
import java.util.regex.Pattern;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;

import org.omnifaces.security.SecurityConfig;

/**
 * The {@link SecurityConfig} of the application, with its {@code ${...}} expressions resolved once, on first use or at the latest when the application starts,
 * and its {@code #{...}} expressions evaluated on every use.
 */
public final class SecuritySettings {

    private static final Logger logger = Logger.getLogger(SecuritySettings.class.getName());

    private static final String KEY = SecuritySettings.class.getName();
    static final String ABSOLUTE_ORDERING_HINT = " When web.xml has <absolute-ordering>, name omnisecurity in it, or add <others/>.";
    private static final String NOT_INITIALIZED = "OmniSecurity is not initialized: its ServletContainerInitializer did not run." + ABSOLUTE_ORDERING_HINT;
    private static final String NOT_AN_APPLICATION_THREAD = "There are no OmniSecurity settings for the context classloader of this thread:"
        + " call it from a thread of the web application." + ABSOLUTE_ORDERING_HINT;
    private static final String SHARED_CLASS_LOADER = "Another web application already uses OmniSecurity with this classloader:"
        + " put the omnisecurity JAR in WEB-INF/lib of each web application.";
    private static final String RESOLVING = "OmniSecurity is resolving its settings: a bean of a ${...} expression in @SecurityConfig may not use them while "
        + "it is created or while its property is read.";
    private static final Duration MIN_SESSION_MAX_AGE = Duration.ofMinutes(1);
    private static final Duration MAX_SESSION_MAX_AGE = Duration.ofDays(365);
    private static final String NO_SESSION_MAX_AGE = "0";
    private static final Duration MIN_REMEMBER_ME_MAX_AGE = Duration.ofDays(1);
    private static final Duration MAX_REMEMBER_ME_MAX_AGE = Duration.ofDays(365);
    private static final Duration MIN_MFA_MAX_AGE = Duration.ofMinutes(1);
    private static final Duration MAX_MFA_MAX_AGE = Duration.ofHours(1);
    private static final String INVALID_MAX_AGE = "@SecurityConfig(%s) must be a duration in days, hours, minutes and seconds, such as %s, of at least %d"
        + " and at most %d seconds: %s";
    private static final String NO_RATE_LIMIT = "0";
    private static final Pattern RATE_LIMIT = Pattern.compile("(\\d{1,9})/(\\S+)");
    private static final int MAX_RATE_LIMIT_ATTEMPTS = 1_000;
    private static final Duration MIN_RATE_LIMIT_WINDOW = Duration.ofSeconds(1);
    private static final Duration MAX_RATE_LIMIT_WINDOW = Duration.ofDays(1);
    private static final String INVALID_RATE_LIMIT = "@SecurityConfig(%s) must be 0, or a number of attempts of at least 1 and at most %d, a slash, and a"
        + " duration in days, hours, minutes and seconds of at least %d and at most %d seconds, such as %s; for more attempts, set it to 0 and limit in front"
        + " of the application: %s";
    private static final int MIN_RATE_LIMIT_MAX_COUNTERS = 1_000;
    private static final int MAX_MAX_LOGIN_FAILURES = 1_000;
    private static final String INVALID_MAX_LOGIN_FAILURES = "@SecurityConfig(maxLoginFailures) must be at least 0, which is off, and at most %d: %d";
    private static final int MIN_PASSWORD_HASH_ITERATIONS = 1_024;
    private static final String FEW_PASSWORD_HASH_ITERATIONS = "@SecurityConfig(passwordHashIterations) is %d: a leaked password hash is easier to crack than"
        + " with the default of %d. Use fewer only in tests.";
    private static final String INVALID_PASSWORD_HASH_ITERATIONS = "@SecurityConfig(passwordHashIterations) must be at least %d: %d";
    private static final String INVALID_MAX_COUNTERS = "@SecurityConfig(rateLimitMaxCounters) must be at least %d, as each client and email needs counters of"
        + " its own, and a new one is refused once they are all in use: %d";
    private static final String EXAMPLE_BASE_URL = "https://example.com/app";
    private static final String MISSING_BASE_URL = "Email verification links, password reset links, email change links and magic links need"
        + " @SecurityConfig(baseURL): the absolute URL of the application, such as " + EXAMPLE_BASE_URL + ".";
    private static final String INVALID_BASE_URL = "@SecurityConfig(baseURL) must be an absolute http or https URL without query, fragment or user info, such as "
        + EXAMPLE_BASE_URL + ": %s";
    private static final String PROVIDERS_NEED_BASE_URL = "@SecurityConfig(oauthProviders) needs baseURL, which the redirect URI of each provider starts with: the"
        + " absolute URL of the application, such as " + EXAMPLE_BASE_URL + ".";
    private static final String INVALID_ORIGIN = "@SecurityConfig(additionalAllowedOrigins) must be http or https URLs of only a scheme, a host and optionally a"
        + " port, such as https://app.example.com: %s";
    private static final String UNKNOWN_PROVIDER = "@SecurityConfig(oauthProviders) has no provider with name %s, only: %s";
    private static final String NO_BASE_URL = "@SecurityConfig(baseURL) is not set, so no email verification link, password reset link, email change"
        + " link or magic link can be created, and a user whose email is not verified cannot log in unless emailVerificationRequired is false. A cross-site"
        + " request is refused only when the browser sends the Sec-Fetch-Site header. Set it to the absolute URL of the application, such as "
        + EXAMPLE_BASE_URL + ".";
    private static final String HTTP_BASE_URL = "@SecurityConfig(baseURL) is http on a host which is not local, so links go out without TLS: %s";
    private static final String INVALID_PAGE = "@SecurityConfig(%s) must be a normalized path which starts with one slash, without fragment: %s";
    private static final String MISSING_PAGE = "@SecurityConfig(%s) is not set, and it has no default.";
    private static final String NO_EMAIL_CHANGE_UNDO_GRACE_PERIOD = "0";
    private static final String NO_EMAIL_CHANGE_UNDO = "@SecurityConfig(emailChangeUndoGracePeriod) is 0, so an email change cannot be undone, but"
        + " @SecurityConfig(emailChangeUndoPage) is set.";
    private static final String MISSING_EMAIL_CHANGE_UNDO = "@SecurityConfig(emailChangePage) needs @SecurityConfig(emailChangeUndoPage), where the old email"
        + " can undo the change, or @SecurityConfig(emailChangeUndoGracePeriod = \"0\") for no undo.";
    private static final String INVALID_PAGE_START = "@SecurityConfig(%s) must be a path which starts with one slash: %s";
    private static final Pattern PAGE_START = Pattern.compile("/(?![\\t\\n\\r]*[/\\\\])"); // Browsers drop tabs and newlines in a URL.
    private static final String INVALID_TOKEN_PARAMETER = "@SecurityConfig(tokenParameter) must be a name of letters, digits, -, ., _ or ~: %s";
    private static final Pattern TOKEN_PARAMETER = Pattern.compile("[A-Za-z0-9._~-]+");
    private static final String ANY = "*";
    private static final Pattern URL_PATTERN = Pattern.compile("(/[^*]*)?/\\*|\\*\\.[^*/]+");
    private static final String INVALID_URL_PATTERN = "@SecurityConfig(refreshLoginExcludedPaths) must be paths which start with a slash and end with /*, or"
        + " extensions such as *.png: %s";
    private static final String INVALID_BOOLEAN = "@SecurityConfig(%s) must be true or false: %s";
    private static final int TOTP_SECRET_KEY_BYTES = 32;
    private static final String TOTP_SECRET_KEY_ALGORITHM = "AES";
    private static final String MISSING_TOTP_SECRET_KEY = "MFA needs @SecurityConfig(totpSecretKey): 32 random bytes as Base64, e.g. of openssl rand -base64 32.";
    private static final String INVALID_TOTP_SECRET_KEY = "@SecurityConfig(totpSecretKey) must be 32 random bytes as Base64, e.g. of openssl rand -base64 32.";
    private static final String TRAILING_SLASHES = "/+$";
    private static final String PATH_SEPARATOR = "/";
    private static final String HTTP = "http";
    private static final String HTTPS = "https";
    private static final int HTTP_PORT = 80;
    private static final int HTTPS_PORT = 443;
    private static final int NO_PORT = -1;
    private static final String QUERY = "?";
    private static final String NEXT_PARAMETER = "&";
    private static final Map<ClassLoader, SecuritySettings> BY_CLASS_LOADER = new ConcurrentHashMap<>();

    @SecurityConfig
    static final class Defaults {
    }

    private static final SecurityConfig DEFAULTS = Defaults.class.getAnnotation(SecurityConfig.class);

    /**
     * The attributes of {@link SecurityConfig} which hold expressions.
     */
    private record Expressions(
        Expression loginPage, Expression landingPage, Expression logoutPage, Expression loginFailedMessage, Expression tooManyAttemptsMessage,
        Expression refreshLoginOnUserChange, List<Expression> refreshLoginExcludedPaths, Expression sessionMaxAge, Expression passwordChangedMessage,
        Expression wrongPasswordMessage,
        Expression clientRateLimit, Expression loginRateLimit,
        Expression rememberMeMaxAge, Expression rememberMeSliding, Expression rememberMeForgottenMessage,
        Expression baseURL, Expression refuseCrossSiteRequests, List<Expression> additionalAllowedOrigins, Expression tokenParameter, Expression linkRateLimit,
        Expression emailVerificationRequired, Expression emailVerificationPage, Expression emailVerificationMaxAge, Expression emailVerificationSentMessage,
        Expression emailVerifiedMessage, Expression emailNotVerifiedMessage, Expression emailVerificationAutoLogin,
        Expression passwordResetPage, Expression passwordResetMaxAge, Expression passwordResetSentMessage, Expression passwordResetMessage,
        Expression passwordResetAutoLogin,
        Expression emailChangePage, Expression emailChangeMaxAge, Expression emailChangeSentMessage, Expression emailChangedMessage,
        Expression emailChangeFailedMessage, Expression emailChangeUndoGracePeriod, Expression emailChangeTooSoonMessage, Expression emailChangeUndoPage,
        Expression emailChangeUndoneMessage,
        Expression magicLinkPage, Expression magicLinkMaxAge, Expression magicLinkSentMessage, Expression magicLinkAutoLogin,
        List<ProviderSettings> providers, Expression providerLinkPage, Expression providerNotLinkedMessage, Expression providerLinkedMessage,
        Expression providerLinkFailedMessage, Expression providerUnlinkedMessage,
        Expression mfaPage, Expression mfaMaxAge, Expression mfaRateLimit, Expression mfaFailedMessage, Expression mfaDisabledMessage,
        Expression mfaSetupRefusedMessage,
        Expression totpSecretKey, Expression totpIssuer
    ) {
    }

    /**
     * A rate limit: at most the given attempts within the given window.
     *
     * @param maxAttempts The most attempts within the window.
     * @param window The duration of the window.
     */
    record RateLimit(int maxAttempts, Duration window) {
    }

    /**
     * The attributes of {@link SecurityConfig} of a {@link LinkKind}.
     */
    private record LinkExpressions(Expression page, Expression maxAge, String defaultMaxAge, Expression login) {
    }

    private final ServletContext servletContext;
    private final ClassLoader classLoader;
    private final SecurityConfig config;
    private final boolean hasProviders;
    private final Set<String> failureLogged = ConcurrentHashMap.newKeySet();
    private final AtomicBoolean httpBaseURLLogged = new AtomicBoolean();
    private final Object lock = new Object();
    private volatile Expressions expressions;
    private boolean resolving;

    private SecuritySettings(ServletContext servletContext, SecurityConfig config) {
        this.servletContext = servletContext;
        this.classLoader = Thread.currentThread().getContextClassLoader();
        this.config = config == null ? DEFAULTS : config;
        this.hasProviders = this.config.oauthProviders().length > 0;
    }

    /**
     * Keeps the settings of the given web application, also for {@link #current()} on threads with the current context classloader.
     *
     * @throws IllegalStateException When another web application already registered settings with the current context classloader.
     */
    static SecuritySettings register(ServletContext servletContext, SecurityConfig config) {
        var settings = new SecuritySettings(servletContext, config);

        if (BY_CLASS_LOADER.putIfAbsent(settings.classLoader, settings) != null) {
            throw new IllegalStateException(SHARED_CLASS_LOADER);
        }

        servletContext.setAttribute(KEY, settings);
        return settings;
    }

    /**
     * Returns the settings of the given web application.
     *
     * @param servletContext The servlet context of the web application.
     * @return The settings of the given web application.
     * @throws IllegalStateException When the {@code ServletContainerInitializer} of OmniSecurity did not run, e.g. because {@code <absolute-ordering>} in
     * {@code web.xml} leaves it out.
     */
    public static SecuritySettings of(ServletContext servletContext) {
        var settings = (SecuritySettings) servletContext.getAttribute(KEY);

        if (settings == null) {
            throw new IllegalStateException(NOT_INITIALIZED);
        }

        return settings;
    }

    /**
     * Returns the settings of the web application of the current thread, for code which runs outside a request, e.g. while the application starts. An injected
     * {@link ServletContext} need not point to the application yet at that moment.
     *
     * @return The settings of the web application of the current thread.
     * @throws IllegalStateException When the context classloader of the current thread is not the one of a web application with OmniSecurity.
     */
    static SecuritySettings current() {
        var settings = BY_CLASS_LOADER.get(Thread.currentThread().getContextClassLoader());

        if (settings == null) {
            throw new IllegalStateException(NOT_AN_APPLICATION_THREAD);
        }

        return settings;
    }

    /**
     * Returns the servlet context of the web application.
     */
    ServletContext getServletContext() {
        return servletContext;
    }

    private Expressions parse(Function<String, Object> el) {
        return new Expressions(
            ExpressionResolver.parse(config.loginPage(), el),
            ExpressionResolver.parse(config.landingPage(), el),
            ExpressionResolver.parse(config.logoutPage(), el),
            ExpressionResolver.parse(config.loginFailedMessage(), el),
            ExpressionResolver.parse(config.tooManyAttemptsMessage(), el),
            ExpressionResolver.parse(config.refreshLoginOnUserChange(), el),
            Arrays.stream(config.refreshLoginExcludedPaths()).map(exclude -> ExpressionResolver.parse(exclude, el)).toList(),
            ExpressionResolver.parse(config.sessionMaxAge(), el),
            ExpressionResolver.parse(config.passwordChangedMessage(), el),
            ExpressionResolver.parse(config.wrongPasswordMessage(), el),
            ExpressionResolver.parse(config.clientRateLimit(), el),
            ExpressionResolver.parse(config.loginRateLimit(), el),
            ExpressionResolver.parse(config.rememberMeMaxAge(), el),
            ExpressionResolver.parse(config.rememberMeSliding(), el),
            ExpressionResolver.parse(config.rememberMeForgottenMessage(), el),
            ExpressionResolver.parse(config.baseURL(), el),
            ExpressionResolver.parse(config.refuseCrossSiteRequests(), el),
            Arrays.stream(config.additionalAllowedOrigins()).map(origin -> ExpressionResolver.parse(origin, el)).toList(),
            ExpressionResolver.parse(config.tokenParameter(), el),
            ExpressionResolver.parse(config.linkRateLimit(), el),
            ExpressionResolver.parse(config.emailVerificationRequired(), el),
            ExpressionResolver.parse(config.emailVerificationPage(), el),
            ExpressionResolver.parse(config.emailVerificationMaxAge(), el),
            ExpressionResolver.parse(config.emailVerificationSentMessage(), el),
            ExpressionResolver.parse(config.emailVerifiedMessage(), el),
            ExpressionResolver.parse(config.emailNotVerifiedMessage(), el),
            ExpressionResolver.parse(config.emailVerificationAutoLogin(), el),
            ExpressionResolver.parse(config.passwordResetPage(), el),
            ExpressionResolver.parse(config.passwordResetMaxAge(), el),
            ExpressionResolver.parse(config.passwordResetSentMessage(), el),
            ExpressionResolver.parse(config.passwordResetMessage(), el),
            ExpressionResolver.parse(config.passwordResetAutoLogin(), el),
            ExpressionResolver.parse(config.emailChangePage(), el),
            ExpressionResolver.parse(config.emailChangeMaxAge(), el),
            ExpressionResolver.parse(config.emailChangeSentMessage(), el),
            ExpressionResolver.parse(config.emailChangedMessage(), el),
            ExpressionResolver.parse(config.emailChangeFailedMessage(), el),
            ExpressionResolver.parse(config.emailChangeUndoGracePeriod(), el),
            ExpressionResolver.parse(config.emailChangeTooSoonMessage(), el),
            ExpressionResolver.parse(config.emailChangeUndoPage(), el),
            ExpressionResolver.parse(config.emailChangeUndoneMessage(), el),
            ExpressionResolver.parse(config.magicLinkPage(), el),
            ExpressionResolver.parse(config.magicLinkMaxAge(), el),
            ExpressionResolver.parse(config.magicLinkSentMessage(), el),
            ExpressionResolver.parse(config.magicLinkAutoLogin(), el),
            ProviderSettings.parse(config.oauthProviders(), config.oauthCallbackPath(), el),
            ExpressionResolver.parse(config.providerLinkPage(), el),
            ExpressionResolver.parse(config.providerNotLinkedMessage(), el),
            ExpressionResolver.parse(config.providerLinkedMessage(), el),
            ExpressionResolver.parse(config.providerLinkFailedMessage(), el),
            ExpressionResolver.parse(config.providerUnlinkedMessage(), el),
            ExpressionResolver.parse(config.mfaPage(), el),
            ExpressionResolver.parse(config.mfaMaxAge(), el),
            ExpressionResolver.parse(config.mfaRateLimit(), el),
            ExpressionResolver.parse(config.mfaFailedMessage(), el),
            ExpressionResolver.parse(config.mfaDisabledMessage(), el),
            ExpressionResolver.parse(config.mfaSetupRefusedMessage(), el),
            ExpressionResolver.parse(config.totpSecretKey(), el),
            ExpressionResolver.parse(config.totpIssuer(), el)
        );
    }

    private Expressions resolveOnce(Supplier<Expressions> resolver) {
        synchronized (lock) {
            var resolved = expressions;

            if (resolved == null) {
                if (resolving) {
                    throw new IllegalStateException(RESOLVING);
                }

                resolving = true;

                try {
                    resolved = resolver.get();
                }
                finally {
                    resolving = false;
                }

                expressions = resolved;
            }

            return resolved;
        }
    }

    private Expressions expressions() {
        var resolved = expressions;
        return resolved != null ? resolved : resolveOnce(() -> Expression.evaluateByCDI(this::parse));
    }

    /**
     * Resolves the {@code ${...}} expressions of the attributes once, with EL by the given evaluator.
     */
    void resolve(Function<String, Object> el) {
        resolveOnce(() -> parse(el));
    }

    /**
     * Resolves the {@code ${...}} expressions of the attributes, once: when the application starts, so a missing value fails it, or before, on first use, e.g.
     * by a listener of the application which runs earlier. The {@code #{...}} expressions are evaluated on every use.
     *
     * @throws IllegalStateException When a {@code ${...}} expression has no value, or when a bean of a {@code ${...}} expression uses these settings while they
     * are resolved, or when an attribute without {@code #{...}} is invalid, or misses another one which it needs.
     */
    void resolve() {
        var resolved = expressions();
        checkPage("loginPage", resolved.loginPage());
        checkPage("landingPage", resolved.landingPage());
        checkPage("logoutPage", resolved.logoutPage());
        checkOptionalPage("providerLinkPage", resolved.providerLinkPage());
        checkOptionalPage("mfaPage", resolved.mfaPage());

        if (!resolved.refreshLoginOnUserChange().hasEL()) {
            isRefreshLoginOnUserChange();
        }

        resolved.refreshLoginExcludedPaths().stream().filter(exclude -> !exclude.hasEL()).forEach(exclude -> requireUrlPattern(exclude.evaluate()));

        if (!resolved.clientRateLimit().hasEL()) {
            getClientRateLimit();
        }

        if (!resolved.loginRateLimit().hasEL()) {
            getLoginRateLimit();
        }

        if (!resolved.linkRateLimit().hasEL()) {
            getLinkRateLimit();
        }

        if (getPasswordHashIterations() < DEFAULTS.passwordHashIterations()) {
            logger.warning(String.format(FEW_PASSWORD_HASH_ITERATIONS, getPasswordHashIterations(), DEFAULTS.passwordHashIterations()));
        }

        getRateLimitMaxCounters();
        getMaxLoginFailures();

        if (!resolved.sessionMaxAge().hasEL()) {
            getSessionMaxAge();
        }

        if (!resolved.rememberMeMaxAge().hasEL()) {
            getRememberMeMaxAge();
        }

        if (!resolved.rememberMeSliding().hasEL()) {
            isRememberMeSliding();
        }

        for (var kind : LinkKind.values()) {
            var expressions = linkExpressions(resolved, kind);

            if (!expressions.maxAge().hasEL() && !isNoEmailChangeUndoGracePeriod(kind)) {
                getLinkMaxAge(kind);
            }

            if (expressions.login() != null && !expressions.login().hasEL()) {
                isLinkAutoLogin(kind);
            }
        }

        if (!hasLinks()) {
            logger.warning(NO_BASE_URL);
        }
        else {
            if (!resolved.baseURL().hasEL()) {
                getBaseURL();
            }

            for (var kind : LinkKind.values()) {
                if (!hasLinkPageEL(resolved, kind) && hasLinkPage(kind)) {
                    getLinkPageURI(kind);
                }
            }

            if (!resolved.emailChangePage().hasEL() && !resolved.emailChangeUndoGracePeriod().hasEL() && !resolved.emailChangeUndoPage().hasEL()) {
                requireEmailChangeUndo();
            }
        }

        if (!resolved.tokenParameter().hasEL()) {
            getTokenParameter();
        }

        if (!resolved.emailVerificationRequired().hasEL()) {
            isEmailVerificationRequired();
        }

        if (!resolved.magicLinkAutoLogin().hasEL()) {
            isMagicLinkAutoLogin();
        }

        checkCrossSiteRequests(resolved);
        checkProviders(resolved);
        checkMfa(resolved);
    }

    private static void checkOptionalPage(String attribute, Expression page) {
        if (page.hasEL() || !page.evaluate().isEmpty()) {
            checkPage(attribute, page);
        }
    }

    private static void checkPage(String attribute, Expression page) {
        if (!page.hasEL()) {
            requirePageStart(attribute, page.evaluate());
        }
    }

    private void checkCrossSiteRequests(Expressions resolved) {
        if (!resolved.refuseCrossSiteRequests().hasEL()) {
            isRefuseCrossSiteRequests();
        }

        resolved.additionalAllowedOrigins().stream().filter(origin -> !origin.hasEL()).forEach(origin -> parseOrigin(origin.evaluate()));
    }

    private void checkProviders(Expressions resolved) {
        if (hasProviders && !hasLinks()) {
            throw new IllegalStateException(PROVIDERS_NEED_BASE_URL);
        }

        resolved.providers().forEach(ProviderSettings::check);
    }

    private void checkMfa(Expressions resolved) {
        if (!resolved.mfaMaxAge().hasEL()) {
            getMfaMaxAge();
        }

        if (!resolved.mfaRateLimit().hasEL()) {
            getMfaRateLimit();
        }

        if (!resolved.totpSecretKey().hasEL() && !resolved.totpSecretKey().evaluate().isEmpty()) {
            getTotpSecretKey();
        }
    }

    /**
     * Returns the evaluated {@link SecurityConfig#loginPage()}.
     *
     * @return The evaluated {@link SecurityConfig#loginPage()}.
     * @throws IllegalStateException When it does not start with one slash.
     */
    public String getLoginPage() {
        return requirePageStart("loginPage", expressions().loginPage().evaluate());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#landingPage()}.
     *
     * @return The evaluated {@link SecurityConfig#landingPage()}.
     * @throws IllegalStateException When it does not start with one slash.
     */
    public String getLandingPage() {
        return requirePageStart("landingPage", expressions().landingPage().evaluate());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#logoutPage()}.
     *
     * @return The evaluated {@link SecurityConfig#logoutPage()}.
     * @throws IllegalStateException When it does not start with one slash.
     */
    public String getLogoutPage() {
        return requirePageStart("logoutPage", expressions().logoutPage().evaluate());
    }

    /**
     * Returns the given evaluation of the message of the given attribute. When it fails, it returns the given default, and logs a warning the first time.
     */
    private String message(String attribute, Supplier<String> evaluation, String defaultValue) {
        try {
            return evaluation.get();
        }
        catch (RuntimeException e) {
            if (failureLogged.add(attribute)) {
                logger.log(WARNING, e, () -> "Evaluating " + attribute + " failed; showing the default.");
            }
            else {
                logger.fine(() -> "Evaluating " + attribute + " failed again; showing the default: " + e);
            }

            return defaultValue;
        }
    }

    private String loginFailedMessage(Supplier<String> evaluation) {
        return message("loginFailedMessage", evaluation, DEFAULTS.loginFailedMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#loginFailedMessage()}. When evaluating fails, it returns the default, and logs a warning the first time.
     *
     * @return The evaluated {@link SecurityConfig#loginFailedMessage()}.
     */
    public String getLoginFailedMessage() {
        var message = expressions().loginFailedMessage();
        return loginFailedMessage(message::evaluate);
    }

    /**
     * Returns the {@link SecurityConfig#loginFailedMessage()}, with EL by the given evaluator. When evaluating fails, it logs a warning the first time, and
     * returns the default.
     */
    String getLoginFailedMessage(Function<String, Object> el) {
        var message = expressions().loginFailedMessage();
        return loginFailedMessage(() -> message.evaluate(el));
    }

    /**
     * Returns the evaluated {@link SecurityConfig#tooManyAttemptsMessage()}. When evaluating fails, it returns the default, and logs a warning the first time.
     *
     * @return The evaluated {@link SecurityConfig#tooManyAttemptsMessage()}.
     */
    public String getTooManyAttemptsMessage() {
        return message("tooManyAttemptsMessage", expressions().tooManyAttemptsMessage()::evaluate, DEFAULTS.tooManyAttemptsMessage());
    }

    /**
     * Returns the {@link SecurityConfig#passwordHashIterations()}.
     *
     * @return The {@link SecurityConfig#passwordHashIterations()}.
     * @throws IllegalStateException When it is less than 1,024.
     */
    int getPasswordHashIterations() {
        var iterations = config.passwordHashIterations();

        if (iterations < MIN_PASSWORD_HASH_ITERATIONS) {
            throw new IllegalStateException(String.format(INVALID_PASSWORD_HASH_ITERATIONS, MIN_PASSWORD_HASH_ITERATIONS, iterations));
        }

        return iterations;
    }

    /**
     * Returns whether every request of a logged-in session finds the user again, see {@link SecurityConfig#refreshLoginOnUserChange()}.
     *
     * @return Whether every request of a logged-in session finds the user again.
     */
    boolean isRefreshLoginOnUserChange() {
        return parseBoolean("refreshLoginOnUserChange", expressions().refreshLoginOnUserChange().evaluate());
    }

    /**
     * Returns whether {@link SecurityConfig#refreshLoginExcludedPaths()} has any.
     *
     * @return Whether {@link SecurityConfig#refreshLoginExcludedPaths()} has any.
     */
    boolean hasRefreshLoginExcludedPaths() {
        return !expressions().refreshLoginExcludedPaths().isEmpty();
    }

    /**
     * Returns whether one of the {@link SecurityConfig#refreshLoginExcludedPaths()} matches the given path.
     *
     * @param servletPath The servlet path of the request.
     * @param pathInfo The path info of the request, or {@code null}.
     * @return Whether one of the {@link SecurityConfig#refreshLoginExcludedPaths()} matches it.
     * @throws IllegalStateException When one is invalid.
     */
    boolean isRefreshLoginExcluded(String servletPath, String pathInfo) {
        var path = pathInfo == null ? servletPath : servletPath + pathInfo;

        for (var exclude : expressions().refreshLoginExcludedPaths()) {
            var pattern = requireUrlPattern(exclude.evaluate());

            if (matches(pattern, path) || pathInfo != null && matches(pattern, pathInfo)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Returns the evaluated {@link SecurityConfig#passwordChangedMessage()}. When evaluating fails, it returns the default, and logs a warning the first time.
     *
     * @return The evaluated {@link SecurityConfig#passwordChangedMessage()}.
     */
    public String getPasswordChangedMessage() {
        return message("passwordChangedMessage", expressions().passwordChangedMessage()::evaluate, DEFAULTS.passwordChangedMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#wrongPasswordMessage()}. When evaluating fails, it returns the default, and logs a warning the first time.
     *
     * @return The evaluated {@link SecurityConfig#wrongPasswordMessage()}.
     */
    public String getWrongPasswordMessage() {
        return message("wrongPasswordMessage", expressions().wrongPasswordMessage()::evaluate, DEFAULTS.wrongPasswordMessage());
    }

    /**
     * Returns the {@link SecurityConfig#clientRateLimit()}.
     *
     * @return The {@link SecurityConfig#clientRateLimit()}, or empty when it is {@code 0}.
     * @throws IllegalStateException When the configured value is no valid rate limit.
     */
    Optional<RateLimit> getClientRateLimit() {
        return parseRateLimit("clientRateLimit", DEFAULTS.clientRateLimit(), expressions().clientRateLimit().evaluate());
    }

    /**
     * Returns the {@link SecurityConfig#loginRateLimit()}.
     *
     * @return The {@link SecurityConfig#loginRateLimit()}, or empty when it is {@code 0}.
     * @throws IllegalStateException When the configured value is no valid rate limit.
     */
    Optional<RateLimit> getLoginRateLimit() {
        return parseRateLimit("loginRateLimit", DEFAULTS.loginRateLimit(), expressions().loginRateLimit().evaluate());
    }

    /**
     * Returns the {@link SecurityConfig#maxLoginFailures()}.
     *
     * @return The {@link SecurityConfig#maxLoginFailures()}, or {@code 0} when it is off.
     * @throws IllegalStateException When it is negative or more than 1,000.
     */
    int getMaxLoginFailures() {
        var maxLoginFailures = config.maxLoginFailures();

        if (maxLoginFailures < 0 || maxLoginFailures > MAX_MAX_LOGIN_FAILURES) {
            throw new IllegalStateException(String.format(INVALID_MAX_LOGIN_FAILURES, MAX_MAX_LOGIN_FAILURES, maxLoginFailures));
        }

        return maxLoginFailures;
    }

    /**
     * Returns the {@link SecurityConfig#rateLimitMaxCounters()}.
     *
     * @return The {@link SecurityConfig#rateLimitMaxCounters()}.
     * @throws IllegalStateException When it is less than 1,000.
     */
    int getRateLimitMaxCounters() {
        var maxCounters = config.rateLimitMaxCounters();

        if (maxCounters < MIN_RATE_LIMIT_MAX_COUNTERS) {
            throw new IllegalStateException(String.format(INVALID_MAX_COUNTERS, MIN_RATE_LIMIT_MAX_COUNTERS, maxCounters));
        }

        return maxCounters;
    }

    /**
     * Returns how long a session stays logged in at most, see {@link SecurityConfig#sessionMaxAge()}.
     *
     * @return How long a session stays logged in at most, or empty for no maximum.
     * @throws IllegalStateException When the configured value is neither {@code 0} nor a duration of at least one minute and at most one year.
     */
    Optional<Duration> getSessionMaxAge() {
        var value = expressions().sessionMaxAge().evaluate();
        return NO_SESSION_MAX_AGE.equals(value)
            ? Optional.empty()
            : Optional.of(parseMaxAge("sessionMaxAge", DEFAULTS.sessionMaxAge(), value, MIN_SESSION_MAX_AGE, MAX_SESSION_MAX_AGE));
    }

    /**
     * Returns how long a login with remember me lasts.
     *
     * @return How long a login with remember me lasts.
     * @throws IllegalStateException When the configured value is no duration of at least one day and at most one year.
     */
    Duration getRememberMeMaxAge() {
        return parseMaxAge(
            "rememberMeMaxAge", DEFAULTS.rememberMeMaxAge(), expressions().rememberMeMaxAge().evaluate(), MIN_REMEMBER_ME_MAX_AGE,
            MAX_REMEMBER_ME_MAX_AGE
        );
    }

    /**
     * Returns whether each login by the remember me cookie starts the max age again, see {@link SecurityConfig#rememberMeSliding()}.
     *
     * @return Whether each login by the remember me cookie starts the max age again.
     */
    boolean isRememberMeSliding() {
        return parseBoolean("rememberMeSliding", expressions().rememberMeSliding().evaluate());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#rememberMeForgottenMessage()}. When evaluating fails, it returns the default, and logs a warning the first
     * time.
     *
     * @return The evaluated {@link SecurityConfig#rememberMeForgottenMessage()}.
     */
    public String getRememberMeForgottenMessage() {
        return message("rememberMeForgottenMessage", expressions().rememberMeForgottenMessage()::evaluate, DEFAULTS.rememberMeForgottenMessage());
    }

    /**
     * Returns the {@link SecurityConfig#baseURL()}, without trailing slashes. Logs a warning the first time when it is {@code http} on a host which is not
     * local, see {@link LocalHosts}.
     *
     * @return The {@link SecurityConfig#baseURL()}, without trailing slashes.
     * @throws IllegalStateException When it is not configured, or is no absolute http or https URL without query, fragment or user info.
     */
    String getBaseURL() {
        var value = expressions().baseURL().evaluate();

        if (value.isEmpty()) {
            throw new IllegalStateException(MISSING_BASE_URL);
        }

        var uri = parseURL(value, INVALID_BASE_URL);

        if (HTTP.equalsIgnoreCase(uri.getScheme()) && !LocalHosts.isLocal(uri.getHost()) && httpBaseURLLogged.compareAndSet(false, true)) {
            logger.warning(String.format(HTTP_BASE_URL, value));
        }

        return value.replaceFirst(TRAILING_SLASHES, "");
    }

    /**
     * Returns whether to refuse a cross-site request, see {@link SecurityConfig#refuseCrossSiteRequests()}: {@code true} when that is empty.
     *
     * @return Whether to refuse a cross-site request.
     */
    boolean isRefuseCrossSiteRequests() {
        var value = expressions().refuseCrossSiteRequests().evaluate();
        return value.isEmpty() || parseBoolean("refuseCrossSiteRequests", value);
    }

    /**
     * Returns the origins from which a request is no cross-site request, as a browser writes them in the {@code Origin} header: the one of the
     * {@link SecurityConfig#baseURL()}, if any, and the {@link SecurityConfig#additionalAllowedOrigins()}.
     *
     * @return The allowed origins.
     * @throws IllegalStateException When {@link #getBaseURL()} throws, or an additional one is invalid.
     */
    Set<String> getAllowedOrigins() {
        var origins = new HashSet<String>();

        if (hasLinks()) {
            origins.add(originOf(URI.create(getBaseURL())));
        }

        expressions().additionalAllowedOrigins().forEach(origin -> origins.add(parseOrigin(origin.evaluate())));
        return origins;
    }

    /**
     * Returns whether the application can have links with a token, such as magic links: whether {@link SecurityConfig#baseURL()} has {@code #{...}} or is not
     * empty.
     *
     * @return Whether the application can have links with a token.
     */
    boolean hasLinks() {
        var baseURL = expressions().baseURL();
        return baseURL.hasEL() || !baseURL.evaluate().isEmpty();
    }

    /**
     * Returns the name of the request parameter with the token of a link, see {@link SecurityConfig#tokenParameter()}.
     *
     * @return The name of the request parameter with the token of a link.
     * @throws IllegalStateException When it has another character than a letter, digit, {@code -}, {@code .}, {@code _} or {@code ~}, or is empty.
     */
    String getTokenParameter() {
        var parameter = expressions().tokenParameter().evaluate();

        if (!TOKEN_PARAMETER.matcher(parameter).matches()) {
            throw new IllegalStateException(String.format(INVALID_TOKEN_PARAMETER, parameter));
        }

        return parameter;
    }

    /**
     * Returns the evaluated page which a link of the given kind opens: {@link SecurityConfig#emailVerificationPage()},
     * {@link SecurityConfig#passwordResetPage()} or {@link SecurityConfig#magicLinkPage()}, else the {@link SecurityConfig#loginPage()}; or
     * {@link SecurityConfig#emailChangePage()} or {@link SecurityConfig#emailChangeUndoPage()}, which have no other.
     *
     * @param kind The kind of link.
     * @return The evaluated page which a link of the given kind opens.
     * @throws IllegalStateException When it is the login page, and that does not start with one slash, or when the kind has no page, see
     * {@link #hasLinkPage(LinkKind)}.
     */
    String getLinkPage(LinkKind kind) {
        var page = linkExpressions(expressions(), kind).page().evaluate();

        if (!page.isEmpty()) {
            return page;
        }

        if (!kind.defaultsToLoginPage()) {
            throw new IllegalStateException(String.format(MISSING_PAGE, kind.pageAttribute()));
        }

        return getLoginPage();
    }

    /**
     * Returns whether a link of the given kind has a page to open: its own, or the {@link SecurityConfig#loginPage()}.
     *
     * @param kind The kind of link.
     * @return Whether a link of the given kind has a page to open.
     */
    boolean hasLinkPage(LinkKind kind) {
        return kind.defaultsToLoginPage() || !linkExpressions(expressions(), kind).page().evaluate().isEmpty();
    }

    /**
     * Returns how long a link of the given kind works: {@link SecurityConfig#emailVerificationMaxAge()}, {@link SecurityConfig#passwordResetMaxAge()},
     * {@link SecurityConfig#emailChangeMaxAge()}, {@link SecurityConfig#emailChangeUndoGracePeriod()} or {@link SecurityConfig#magicLinkMaxAge()}.
     *
     * @param kind The kind of link.
     * @return How long a link of the given kind works.
     * @throws IllegalStateException When the configured value is no duration within the bounds of its attribute.
     */
    Duration getLinkMaxAge(LinkKind kind) {
        var expressions = linkExpressions(expressions(), kind);
        return parseMaxAge(kind.maxAgeAttribute(), expressions.defaultMaxAge(), expressions.maxAge().evaluate(), kind.minMaxAge(), kind.maxMaxAge());
    }

    /**
     * Returns how long the old email can undo an email change, and the user cannot change the email again, see
     * {@link SecurityConfig#emailChangeUndoGracePeriod()}.
     *
     * @return The grace period, or empty when it is {@code 0}.
     * @throws IllegalStateException When the configured value is neither {@code 0} nor a duration within its bounds.
     */
    Optional<Duration> getEmailChangeUndoGracePeriod() {
        return isNoEmailChangeUndoGracePeriod(LinkKind.EMAIL_CHANGE_UNDO) ? Optional.empty() : Optional.of(getLinkMaxAge(LinkKind.EMAIL_CHANGE_UNDO));
    }

    private boolean isNoEmailChangeUndoGracePeriod(LinkKind kind) {
        return kind == LinkKind.EMAIL_CHANGE_UNDO && NO_EMAIL_CHANGE_UNDO_GRACE_PERIOD.equals(expressions().emailChangeUndoGracePeriod().evaluate());
    }

    /**
     * Checks that an application with an {@link SecurityConfig#emailChangePage()} has a valid {@link SecurityConfig#emailChangeUndoPage()} as well, unless the
     * {@link SecurityConfig#emailChangeUndoGracePeriod()} is {@code 0}: then it may not have one.
     *
     * @throws IllegalStateException When it does not, or when the grace period is invalid.
     */
    void requireEmailChangeUndo() {
        var hasUndo = getEmailChangeUndoGracePeriod().isPresent();
        var hasUndoPage = hasLinkPage(LinkKind.EMAIL_CHANGE_UNDO);

        if (!hasUndo && hasUndoPage) {
            throw new IllegalStateException(NO_EMAIL_CHANGE_UNDO);
        }

        if (hasUndo && !hasUndoPage && hasLinkPage(LinkKind.EMAIL_CHANGE)) {
            throw new IllegalStateException(MISSING_EMAIL_CHANGE_UNDO);
        }

        if (hasUndoPage) {
            getLinkPageURI(LinkKind.EMAIL_CHANGE_UNDO);
        }
    }

    /**
     * Returns whether the use of a link of the given kind logs in: always for a magic link, never for a link which changes the email or undoes that, else by
     * {@link SecurityConfig#emailVerificationAutoLogin()} or {@link SecurityConfig#passwordResetAutoLogin()}.
     *
     * @param kind The kind of link.
     * @return Whether the use of a link of the given kind logs in.
     * @throws IllegalStateException When the configured value is not {@code true} or {@code false}.
     */
    boolean isLinkAutoLogin(LinkKind kind) {
        var login = linkExpressions(expressions(), kind).login();
        return login == null ? kind == LinkKind.MAGIC_LINK : parseBoolean(kind.loginAttribute(), login.evaluate());
    }

    /**
     * Returns the start of a link of the given kind, which only the token has to follow: the {@link SecurityConfig#baseURL()}, the page of
     * {@link #getLinkPage(LinkKind)}, and the token parameter.
     *
     * @param kind The kind of link.
     * @return The start of a link of the given kind.
     * @throws IllegalStateException When {@link #getBaseURL()} or {@link #getTokenParameter()} throws, or the page does not start with a slash, or the start of
     * the link is no valid URI without fragment.
     */
    String getLinkPrefix(LinkKind kind) {
        return getBaseURL() + getLinkPageURI(kind) + getTokenParameter() + "=";
    }

    /**
     * Returns the decoded path of the page which a link of the given kind opens, relative to the context root. A page which is a folder is requested by this
     * path, with or without a slash at its end, while the servlet path has its welcome file.
     *
     * @param kind The kind of link.
     * @return The decoded path of the page which a link of the given kind opens.
     * @throws IllegalStateException When the page does not start with a slash, or is no valid URI without fragment.
     */
    String getLinkPath(LinkKind kind) {
        return getLinkPageURI(kind).getPath();
    }

    private URI getLinkPageURI(LinkKind kind) {
        return parsePage(kind.pageAttribute(), getLinkPage(kind));
    }

    /**
     * Returns the {@link SecurityConfig#linkRateLimit()}.
     *
     * @return The {@link SecurityConfig#linkRateLimit()}, or empty when it is {@code 0}.
     * @throws IllegalStateException When the configured value is no valid rate limit.
     */
    Optional<RateLimit> getLinkRateLimit() {
        return parseRateLimit("linkRateLimit", DEFAULTS.linkRateLimit(), expressions().linkRateLimit().evaluate());
    }

    /**
     * Returns whether a login needs a verified email, see {@link SecurityConfig#emailVerificationRequired()}.
     *
     * @return Whether a login needs a verified email.
     */
    boolean isEmailVerificationRequired() {
        return parseBoolean("emailVerificationRequired", expressions().emailVerificationRequired().evaluate());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#emailVerificationSentMessage()}. When evaluating fails, it returns the default, and logs a warning the first
     * time.
     *
     * @return The evaluated {@link SecurityConfig#emailVerificationSentMessage()}.
     */
    public String getEmailVerificationSentMessage() {
        return message("emailVerificationSentMessage", expressions().emailVerificationSentMessage()::evaluate, DEFAULTS.emailVerificationSentMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#emailVerifiedMessage()}. When evaluating fails, it returns the default, and logs a warning the first time.
     *
     * @return The evaluated {@link SecurityConfig#emailVerifiedMessage()}.
     */
    public String getEmailVerifiedMessage() {
        return message("emailVerifiedMessage", expressions().emailVerifiedMessage()::evaluate, DEFAULTS.emailVerifiedMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#emailNotVerifiedMessage()}. When evaluating fails, it returns the default, and logs a warning the first time.
     *
     * @return The evaluated {@link SecurityConfig#emailNotVerifiedMessage()}.
     */
    public String getEmailNotVerifiedMessage() {
        return message("emailNotVerifiedMessage", expressions().emailNotVerifiedMessage()::evaluate, DEFAULTS.emailNotVerifiedMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#passwordResetSentMessage()}. When evaluating fails, it returns the default, and logs a warning the first
     * time.
     *
     * @return The evaluated {@link SecurityConfig#passwordResetSentMessage()}.
     */
    public String getPasswordResetSentMessage() {
        return message("passwordResetSentMessage", expressions().passwordResetSentMessage()::evaluate, DEFAULTS.passwordResetSentMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#passwordResetMessage()}. When evaluating fails, it returns the default, and logs a warning the first time.
     *
     * @return The evaluated {@link SecurityConfig#passwordResetMessage()}.
     */
    public String getPasswordResetMessage() {
        return message("passwordResetMessage", expressions().passwordResetMessage()::evaluate, DEFAULTS.passwordResetMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#emailChangeSentMessage()}. When evaluating fails, it returns the default, and logs a warning the first time.
     *
     * @return The evaluated {@link SecurityConfig#emailChangeSentMessage()}.
     */
    public String getEmailChangeSentMessage() {
        return message("emailChangeSentMessage", expressions().emailChangeSentMessage()::evaluate, DEFAULTS.emailChangeSentMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#emailChangedMessage()}. When evaluating fails, it returns the default, and logs a warning the first time.
     *
     * @return The evaluated {@link SecurityConfig#emailChangedMessage()}.
     */
    public String getEmailChangedMessage() {
        return message("emailChangedMessage", expressions().emailChangedMessage()::evaluate, DEFAULTS.emailChangedMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#emailChangeFailedMessage()}. When evaluating fails, it returns the default, and logs a warning the first
     * time.
     *
     * @return The evaluated {@link SecurityConfig#emailChangeFailedMessage()}.
     */
    public String getEmailChangeFailedMessage() {
        return message("emailChangeFailedMessage", expressions().emailChangeFailedMessage()::evaluate, DEFAULTS.emailChangeFailedMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#emailChangeTooSoonMessage()}. When evaluating fails, it returns the default, and logs a warning the first
     * time.
     *
     * @return The evaluated {@link SecurityConfig#emailChangeTooSoonMessage()}.
     */
    public String getEmailChangeTooSoonMessage() {
        return message("emailChangeTooSoonMessage", expressions().emailChangeTooSoonMessage()::evaluate, DEFAULTS.emailChangeTooSoonMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#emailChangeUndoneMessage()}. When evaluating fails, it returns the default, and logs a warning the first
     * time.
     *
     * @return The evaluated {@link SecurityConfig#emailChangeUndoneMessage()}.
     */
    public String getEmailChangeUndoneMessage() {
        return message("emailChangeUndoneMessage", expressions().emailChangeUndoneMessage()::evaluate, DEFAULTS.emailChangeUndoneMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#magicLinkSentMessage()}. When evaluating fails, it returns the default, and logs a warning the first time.
     *
     * @return The evaluated {@link SecurityConfig#magicLinkSentMessage()}.
     */
    public String getMagicLinkSentMessage() {
        return message("magicLinkSentMessage", expressions().magicLinkSentMessage()::evaluate, DEFAULTS.magicLinkSentMessage());
    }

    /**
     * Returns whether opening a magic link logs in by itself, see {@link SecurityConfig#magicLinkAutoLogin()}.
     *
     * @return Whether opening a magic link logs in by itself.
     */
    boolean isMagicLinkAutoLogin() {
        return parseBoolean("magicLinkAutoLogin", expressions().magicLinkAutoLogin().evaluate());
    }

    /**
     * Returns whether {@link SecurityConfig#oauthProviders()} has any.
     *
     * @return Whether the application has providers.
     */
    boolean hasProviders() {
        return hasProviders;
    }

    /**
     * Returns the settings of the {@link SecurityConfig#oauthProviders()}.
     *
     * @return The settings of the providers.
     */
    List<ProviderSettings> getProviders() {
        return expressions().providers();
    }

    private ProviderSettings getProviderSettings(String name) {
        return getProviders().stream().filter(provider -> provider.getName().equals(name)).findFirst()
            .orElseThrow(
                () -> new IllegalArgumentException(
                    String.format(UNKNOWN_PROVIDER, name, getProviders().stream().map(ProviderSettings::getName).collect(joining(", ")))
                )
            );
    }

    /**
     * Returns the evaluated provider with the given name.
     *
     * @param name The name of the provider.
     * @return The evaluated provider.
     * @throws IllegalArgumentException When no such provider is configured.
     * @throws IllegalStateException When an attribute of it is missing or invalid.
     */
    Provider getProvider(String name) {
        return getProviderSettings(name).evaluate();
    }

    /**
     * Returns the redirect URI of the provider with the given name: the {@link SecurityConfig#baseURL()}, and its callback path.
     *
     * @param name The name of the provider.
     * @return The redirect URI of the provider.
     * @throws IllegalArgumentException When no such provider is configured.
     * @throws IllegalStateException When {@link #getBaseURL()} throws.
     */
    String getProviderRedirectURI(String name) {
        return getBaseURL() + getProviderSettings(name).getCallbackPath();
    }

    /**
     * Returns the name of the provider with the given callback path.
     *
     * @param path The decoded path of a request, relative to the context root.
     * @return The name of the provider, if any.
     */
    Optional<String> findProviderOfCallback(String path) {
        for (var provider : getProviders()) {
            if (provider.getCallbackPath().equals(path)) {
                return Optional.of(provider.getName());
            }
        }

        return Optional.empty();
    }

    /**
     * Returns the evaluated {@link SecurityConfig#providerLinkPage()}, else the {@link SecurityConfig#loginPage()}.
     *
     * @return The evaluated page which asks whether to link a login by a provider.
     * @throws IllegalStateException When it does not start with one slash.
     */
    public String getProviderLinkPage() {
        return getPageOrLoginPage("providerLinkPage", expressions().providerLinkPage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#providerNotLinkedMessage()}. When evaluating fails, it returns the default, and logs a warning the first
     * time.
     *
     * @return The evaluated {@link SecurityConfig#providerNotLinkedMessage()}.
     */
    String getProviderNotLinkedMessage() {
        return message("providerNotLinkedMessage", expressions().providerNotLinkedMessage()::evaluate, DEFAULTS.providerNotLinkedMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#providerLinkedMessage()}. When evaluating fails, it returns the default, and logs a warning the first time.
     *
     * @return The evaluated {@link SecurityConfig#providerLinkedMessage()}.
     */
    String getProviderLinkedMessage() {
        return message("providerLinkedMessage", expressions().providerLinkedMessage()::evaluate, DEFAULTS.providerLinkedMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#providerLinkFailedMessage()}. When evaluating fails, it returns the default, and logs a warning the first
     * time.
     *
     * @return The evaluated {@link SecurityConfig#providerLinkFailedMessage()}.
     */
    String getProviderLinkFailedMessage() {
        return message("providerLinkFailedMessage", expressions().providerLinkFailedMessage()::evaluate, DEFAULTS.providerLinkFailedMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#providerUnlinkedMessage()}. When evaluating fails, it returns the default, and logs a warning the first time.
     *
     * @return The evaluated {@link SecurityConfig#providerUnlinkedMessage()}.
     */
    public String getProviderUnlinkedMessage() {
        return message("providerUnlinkedMessage", expressions().providerUnlinkedMessage()::evaluate, DEFAULTS.providerUnlinkedMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#mfaPage()}, else the {@link SecurityConfig#loginPage()}.
     *
     * @return The evaluated page for the second step of a login.
     * @throws IllegalStateException When it does not start with one slash.
     */
    public String getMfaPage() {
        return getPageOrLoginPage("mfaPage", expressions().mfaPage());
    }

    private String getPageOrLoginPage(String attribute, Expression optionalPage) {
        var page = optionalPage.evaluate();
        return page.isEmpty() ? getLoginPage() : requirePageStart(attribute, page);
    }

    /**
     * Returns how long a login waits for its second step, see {@link SecurityConfig#mfaMaxAge()}.
     *
     * @return How long a login waits for its second step.
     * @throws IllegalStateException When the configured value is no duration of at least one minute and at most one hour.
     */
    Duration getMfaMaxAge() {
        return parseMaxAge("mfaMaxAge", DEFAULTS.mfaMaxAge(), expressions().mfaMaxAge().evaluate(), MIN_MFA_MAX_AGE, MAX_MFA_MAX_AGE);
    }

    /**
     * Returns the {@link SecurityConfig#mfaRateLimit()}.
     *
     * @return The {@link SecurityConfig#mfaRateLimit()}, or empty when it is {@code 0}.
     * @throws IllegalStateException When the configured value is no valid rate limit.
     */
    Optional<RateLimit> getMfaRateLimit() {
        return parseRateLimit("mfaRateLimit", DEFAULTS.mfaRateLimit(), expressions().mfaRateLimit().evaluate());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#mfaFailedMessage()}. When evaluating fails, it returns the default, and logs a warning the first time.
     *
     * @return The evaluated {@link SecurityConfig#mfaFailedMessage()}.
     */
    public String getMfaFailedMessage() {
        return message("mfaFailedMessage", expressions().mfaFailedMessage()::evaluate, DEFAULTS.mfaFailedMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#mfaDisabledMessage()}. When evaluating fails, it returns the default, and logs a warning the first time.
     *
     * @return The evaluated {@link SecurityConfig#mfaDisabledMessage()}.
     */
    public String getMfaDisabledMessage() {
        return message("mfaDisabledMessage", expressions().mfaDisabledMessage()::evaluate, DEFAULTS.mfaDisabledMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#mfaSetupRefusedMessage()}. When evaluating fails, it returns the default, and logs a warning the first time.
     *
     * @return The evaluated {@link SecurityConfig#mfaSetupRefusedMessage()}.
     */
    public String getMfaSetupRefusedMessage() {
        return message("mfaSetupRefusedMessage", expressions().mfaSetupRefusedMessage()::evaluate, DEFAULTS.mfaSetupRefusedMessage());
    }

    /**
     * Returns the key of {@link SecurityConfig#totpSecretKey()}.
     *
     * @return The key which encrypts the secrets of MFA.
     * @throws IllegalStateException When it is empty, or not 32 bytes as Base64.
     */
    SecretKey getTotpSecretKey() {
        var key = expressions().totpSecretKey().evaluate();

        if (key.isEmpty()) {
            throw new IllegalStateException(MISSING_TOTP_SECRET_KEY);
        }

        try {
            var bytes = Base64.getDecoder().decode(key);

            if (bytes.length != TOTP_SECRET_KEY_BYTES) {
                throw new IllegalStateException(INVALID_TOTP_SECRET_KEY);
            }

            return new SecretKeySpec(bytes, TOTP_SECRET_KEY_ALGORITHM);
        }
        catch (IllegalArgumentException e) {
            throw new IllegalStateException(INVALID_TOTP_SECRET_KEY, e);
        }
    }

    /**
     * Returns the evaluated {@link SecurityConfig#totpIssuer()}, else the host of the {@link SecurityConfig#baseURL()}, else the one of the given request.
     *
     * @param request The request.
     * @return The name of the application for an authenticator app.
     * @throws IllegalStateException When it is empty, and {@link #getBaseURL()} throws for a configured {@link SecurityConfig#baseURL()}.
     */
    String getTotpIssuer(HttpServletRequest request) {
        var issuer = expressions().totpIssuer().evaluate();

        if (!issuer.isEmpty()) {
            return issuer;
        }

        return hasLinks() ? URI.create(getBaseURL()).getHost() : request.getServerName();
    }

    /**
     * Forgets these settings for {@link #current()}, unless other settings took their place.
     */
    void unregister() {
        BY_CLASS_LOADER.remove(classLoader, this);
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns the URL of the given page of the settings of the application of the given request: the context path, and the page.
     *
     * @param request The request.
     * @param page The page of the settings, e.g. {@code SecuritySettings::getLoginPage}.
     * @return The URL of the given page.
     * @throws IllegalStateException When the page does not start with one slash.
     */
    public static String urlOf(HttpServletRequest request, Function<SecuritySettings, String> page) {
        return request.getContextPath() + page.apply(of(request.getServletContext()));
    }

    private static Duration parseMaxAge(String attribute, String example, String value, Duration min, Duration max) {
        return parseDuration(value, min, max, () -> String.format(INVALID_MAX_AGE, attribute, example, min.toSeconds(), max.toSeconds(), value));
    }

    private static Optional<RateLimit> parseRateLimit(String attribute, String example, String value) {
        if (NO_RATE_LIMIT.equals(value)) {
            return Optional.empty();
        }

        Supplier<String> invalid = () -> String.format(
            INVALID_RATE_LIMIT, attribute, MAX_RATE_LIMIT_ATTEMPTS, MIN_RATE_LIMIT_WINDOW.toSeconds(), MAX_RATE_LIMIT_WINDOW.toSeconds(), example, value
        );
        var matcher = RATE_LIMIT.matcher(value);
        var maxAttempts = matcher.matches() ? Integer.parseInt(matcher.group(1)) : 0;

        if (maxAttempts < 1 || maxAttempts > MAX_RATE_LIMIT_ATTEMPTS) {
            throw new IllegalStateException(invalid.get());
        }

        return Optional.of(new RateLimit(maxAttempts, parseDuration(matcher.group(2), MIN_RATE_LIMIT_WINDOW, MAX_RATE_LIMIT_WINDOW, invalid)));
    }

    /**
     * Parses the given duration, and checks that it is within the given bounds.
     *
     * @throws IllegalStateException With the given message, when the duration cannot be parsed, or is out of bounds.
     */
    private static Duration parseDuration(String value, Duration min, Duration max, Supplier<String> invalid) {
        Duration duration;

        try {
            duration = Duration.parse(value);
        }
        catch (DateTimeParseException e) {
            throw new IllegalStateException(invalid.get(), e);
        }

        if (duration.compareTo(min) < 0 || duration.compareTo(max) > 0) {
            throw new IllegalStateException(invalid.get());
        }

        return duration;
    }

    /**
     * Returns the given absolute http or https URL without query, fragment or user info.
     *
     * @throws IllegalStateException When it is another one, with the given message, which has a placeholder for the value.
     */
    private static URI parseURL(String value, String message) {
        URI uri;

        try {
            uri = new URI(value);
        }
        catch (URISyntaxException e) {
            throw new IllegalStateException(String.format(message, value), e);
        }

        if (
            !(HTTPS.equalsIgnoreCase(uri.getScheme()) || HTTP.equalsIgnoreCase(uri.getScheme())) || uri.getHost() == null || uri.getRawQuery() != null
                || uri.getRawFragment() != null || uri.getRawUserInfo() != null
        ) {
            throw new IllegalStateException(String.format(message, value));
        }

        return uri;
    }

    private static String requireUrlPattern(String value) {
        if (!URL_PATTERN.matcher(value).matches()) {
            throw new IllegalStateException(String.format(INVALID_URL_PATTERN, value));
        }

        return value;
    }

    /**
     * Returns whether the given valid URL pattern matches the given path, as in a servlet mapping: {@code /static/*} also matches {@code /static}.
     */
    private static boolean matches(String pattern, String path) {
        if (pattern.startsWith(ANY)) {
            return path.endsWith(pattern.substring(ANY.length()));
        }

        var folder = pattern.substring(0, pattern.length() - ANY.length());
        return path.startsWith(folder) || path.length() == folder.length() - 1 && folder.startsWith(path);
    }

    private static String parseOrigin(String value) {
        var uri = parseURL(value, INVALID_ORIGIN);

        if (!uri.getRawPath().isEmpty()) {
            throw new IllegalStateException(String.format(INVALID_ORIGIN, value));
        }

        return originOf(uri);
    }

    /**
     * Returns the origin of the given URL as a browser writes it: in lower case, without the default port of the scheme.
     */
    private static String originOf(URI url) {
        var defaultPort = HTTPS.equalsIgnoreCase(url.getScheme()) ? HTTPS_PORT : HTTP_PORT;
        var port = url.getPort() == NO_PORT || url.getPort() == defaultPort ? "" : ":" + url.getPort();
        return (url.getScheme() + "://" + url.getHost() + port).toLowerCase(Locale.ROOT);
    }

    private static boolean parseBoolean(String attribute, String value) {
        if (!Boolean.TRUE.toString().equalsIgnoreCase(value) && !Boolean.FALSE.toString().equalsIgnoreCase(value)) {
            throw new IllegalStateException(String.format(INVALID_BOOLEAN, attribute, value));
        }

        return Boolean.parseBoolean(value);
    }

    private static LinkExpressions linkExpressions(Expressions resolved, LinkKind kind) {
        return switch (kind) {
            case EMAIL_VERIFICATION -> new LinkExpressions(
                resolved.emailVerificationPage(), resolved.emailVerificationMaxAge(), DEFAULTS.emailVerificationMaxAge(), resolved.emailVerificationAutoLogin()
            );
            case PASSWORD_RESET -> new LinkExpressions(
                resolved.passwordResetPage(), resolved.passwordResetMaxAge(), DEFAULTS.passwordResetMaxAge(), resolved.passwordResetAutoLogin()
            );
            case EMAIL_CHANGE -> new LinkExpressions(resolved.emailChangePage(), resolved.emailChangeMaxAge(), DEFAULTS.emailChangeMaxAge(), null);
            case EMAIL_CHANGE_UNDO -> new LinkExpressions(
                resolved.emailChangeUndoPage(), resolved.emailChangeUndoGracePeriod(), DEFAULTS.emailChangeUndoGracePeriod(), null
            );
            case MAGIC_LINK -> new LinkExpressions(resolved.magicLinkPage(), resolved.magicLinkMaxAge(), DEFAULTS.magicLinkMaxAge(), null);
        };
    }

    private static boolean hasLinkPageEL(Expressions resolved, LinkKind kind) {
        var page = linkExpressions(resolved, kind).page();
        return page.hasEL() || page.evaluate().isEmpty() && resolved.loginPage().hasEL();
    }

    /**
     * Returns the given evaluated page of the given attribute.
     *
     * @throws IllegalStateException When the page does not start with one slash.
     */
    private static String requirePageStart(String attribute, String page) {
        if (!PAGE_START.matcher(page).lookingAt()) {
            throw new IllegalStateException(String.format(INVALID_PAGE_START, attribute, page));
        }

        return page;
    }

    /**
     * Parses the given page of the given attribute, with {@code ?} or {@code &} appended for the token parameter, as URI: its string starts a link, and its
     * path is the path of a request of the page.
     *
     * @throws IllegalStateException When the page does not start with one {@code /}, is not normalized, has a fragment, or is no valid URI.
     */
    private static URI parsePage(String attribute, String page) {
        try {
            var uri = new URI(page + (page.contains(QUERY) ? NEXT_PARAMETER : QUERY));

            if (page.startsWith(PATH_SEPARATOR) && uri.getRawAuthority() == null && uri.getRawFragment() == null && uri.normalize().equals(uri)) {
                return uri;
            }
        }
        catch (URISyntaxException e) {
            throw new IllegalStateException(String.format(INVALID_PAGE, attribute, page), e);
        }

        throw new IllegalStateException(String.format(INVALID_PAGE, attribute, page));
    }

}
