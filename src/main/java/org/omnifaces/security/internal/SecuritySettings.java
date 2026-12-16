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

import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import java.time.format.DateTimeParseException;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.logging.Logger;
import java.util.regex.Pattern;

import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;

import org.omnifaces.security.SecurityConfig;

/**
 * The {@link SecurityConfig} of the application, with its {@code ${...}} expressions resolved once, on first use or at the latest when the application starts,
 * and its {@code #{...}} expressions evaluated on every use.
 */
public final class SecuritySettings {

    private static final Logger logger = Logger.getLogger(SecuritySettings.class.getName());

    private static final String ATTRIBUTE = SecuritySettings.class.getName();
    static final String ABSOLUTE_ORDERING_HINT = " When web.xml has <absolute-ordering>, name omnisecurity in it, or add <others/>.";
    private static final String NOT_INITIALIZED = "OmniSecurity is not initialized: its ServletContainerInitializer did not run." + ABSOLUTE_ORDERING_HINT;
    private static final String NOT_AN_APPLICATION_THREAD = "There are no OmniSecurity settings for the context classloader of this thread:"
        + " call it from a thread of the web application." + ABSOLUTE_ORDERING_HINT;
    private static final String SHARED_CLASS_LOADER = "Another web application already uses OmniSecurity with this classloader:"
        + " put the omnisecurity JAR in WEB-INF/lib of each web application.";
    private static final String RESOLVING = "OmniSecurity is resolving its settings: a bean of a ${...} expression in @SecurityConfig may not use them while "
        + "it is created or while its property is read.";
    private static final Duration MIN_REMEMBER_ME_MAX_AGE = Duration.ofDays(1);
    private static final Duration MAX_REMEMBER_ME_MAX_AGE = Duration.ofDays(365);
    private static final String INVALID_MAX_AGE = "@SecurityConfig(%s) must be a duration in days, hours, minutes and seconds, such as %s, of at least %d"
        + " and at most %d seconds: %s";
    private static final String EXAMPLE_BASE_URL = "https://example.com/app";
    private static final String MISSING_BASE_URL = "Email verification links, password reset links and magic links need @SecurityConfig(baseURL): "
        + "the absolute URL of the application, such as " + EXAMPLE_BASE_URL + ".";
    private static final String INVALID_BASE_URL = "@SecurityConfig(baseURL) must be an absolute http or https URL without query, fragment or user info, such as "
        + EXAMPLE_BASE_URL + ": %s";
    private static final String NO_BASE_URL = "@SecurityConfig(baseURL) is not set, so no email verification link, no password reset link and no magic link"
        + " can be created, and a user whose email is not verified cannot log in unless emailVerificationRequired is false. Set it to the absolute URL of the"
        + " application, such as "
        + EXAMPLE_BASE_URL + ".";
    private static final String HTTP_BASE_URL = "@SecurityConfig(baseURL) is http on a host which is not local, so links go out without TLS: %s";
    private static final String INVALID_PAGE = "@SecurityConfig(%s) must be a normalized path which starts with one slash, without fragment: %s";
    private static final String INVALID_TOKEN_PARAMETER = "@SecurityConfig(tokenParameter) must be a name of letters, digits, -, ., _ or ~, without #{...}: %s";
    private static final Pattern TOKEN_PARAMETER = Pattern.compile("[A-Za-z0-9._~-]+");
    private static final String INVALID_BOOLEAN = "@SecurityConfig(%s) must be true or false: %s";
    private static final String TRAILING_SLASHES = "/+$";
    private static final String PATH_SEPARATOR = "/";
    private static final String HTTP = "http";
    private static final String HTTPS = "https";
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
        Expression loginPage, Expression landingPage, Expression logoutPage, Expression loginFailedMessage,
        Expression refreshLoginOnUserChange, Expression passwordChangedMessage, Expression passwordChangeFailedMessage,
        Expression rememberMeMaxAge,
        Expression baseURL, Expression tokenParameter,
        Expression emailVerificationRequired, Expression emailVerificationPage, Expression emailVerificationMaxAge, Expression emailVerificationSentMessage,
        Expression emailVerifiedMessage, Expression emailNotVerifiedMessage, Expression emailVerificationAutoLogin,
        Expression passwordResetPage, Expression passwordResetMaxAge, Expression passwordResetSentMessage, Expression passwordResetMessage,
        Expression passwordResetAutoLogin,
        Expression magicLinkPage, Expression magicLinkMaxAge, Expression magicLinkSentMessage, Expression magicLinkAutoLogin
    ) {
    }

    /**
     * The attributes of {@link SecurityConfig} of a {@link LinkKind}.
     */
    private record LinkExpressions(Expression page, Expression maxAge, String defaultMaxAge, Expression login) {
    }

    private final ClassLoader classLoader;
    private final SecurityConfig config;
    private final Set<String> failureLogged = ConcurrentHashMap.newKeySet();
    private final AtomicBoolean httpBaseURLLogged = new AtomicBoolean();
    private final Object lock = new Object();
    private volatile Expressions expressions;
    private boolean resolving;

    private SecuritySettings(SecurityConfig config) {
        this.classLoader = Thread.currentThread().getContextClassLoader();
        this.config = config == null ? DEFAULTS : config;
    }

    /**
     * Keeps the settings of the given web application, also for {@link #current()} on threads with the current context classloader.
     *
     * @throws IllegalStateException When another web application already registered settings with the current context classloader.
     */
    static SecuritySettings register(ServletContext servletContext, SecurityConfig config) {
        var settings = new SecuritySettings(config);

        if (BY_CLASS_LOADER.putIfAbsent(settings.classLoader, settings) != null) {
            throw new IllegalStateException(SHARED_CLASS_LOADER);
        }

        servletContext.setAttribute(ATTRIBUTE, settings);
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
        var settings = (SecuritySettings) servletContext.getAttribute(ATTRIBUTE);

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

    private Expressions parse(Function<String, Object> el) {
        return new Expressions(
            ExpressionResolver.parse(config.loginPage(), el),
            ExpressionResolver.parse(config.landingPage(), el),
            ExpressionResolver.parse(config.logoutPage(), el),
            ExpressionResolver.parse(config.loginFailedMessage(), el),
            ExpressionResolver.parse(config.refreshLoginOnUserChange(), el),
            ExpressionResolver.parse(config.passwordChangedMessage(), el),
            ExpressionResolver.parse(config.passwordChangeFailedMessage(), el),
            ExpressionResolver.parse(config.rememberMeMaxAge(), el),
            ExpressionResolver.parse(config.baseURL(), el),
            ExpressionResolver.parse(config.tokenParameter(), el),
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
            ExpressionResolver.parse(config.magicLinkPage(), el),
            ExpressionResolver.parse(config.magicLinkMaxAge(), el),
            ExpressionResolver.parse(config.magicLinkSentMessage(), el),
            ExpressionResolver.parse(config.magicLinkAutoLogin(), el)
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
     * are resolved, or when a max age, a true or false attribute, or the {@link SecurityConfig#tokenParameter()}, or a non-empty
     * {@link SecurityConfig#baseURL()} with the pages of the links, without {@code #{...}}, is invalid.
     */
    void resolve() {
        var resolved = expressions();

        if (!resolved.refreshLoginOnUserChange().hasEL()) {
            isRefreshLoginOnUserChange();
        }

        if (!resolved.rememberMeMaxAge().hasEL()) {
            getRememberMeMaxAge();
        }

        for (var kind : LinkKind.values()) {
            var expressions = linkExpressions(resolved, kind);

            if (!expressions.maxAge().hasEL()) {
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
                if (!hasLinkPageEL(resolved, kind)) {
                    getLinkPageURI(kind);
                }
            }
        }

        checkTokenParameter();

        if (!resolved.emailVerificationRequired().hasEL()) {
            isEmailVerificationRequired();
        }

        if (!resolved.magicLinkAutoLogin().hasEL()) {
            isMagicLinkAutoLogin();
        }
    }

    /**
     * Returns the evaluated {@link SecurityConfig#loginPage()}.
     *
     * @return The evaluated {@link SecurityConfig#loginPage()}.
     */
    public String getLoginPage() {
        return expressions().loginPage().evaluate();
    }

    /**
     * Returns the evaluated {@link SecurityConfig#landingPage()}.
     *
     * @return The evaluated {@link SecurityConfig#landingPage()}.
     */
    public String getLandingPage() {
        return expressions().landingPage().evaluate();
    }

    /**
     * Returns the evaluated {@link SecurityConfig#logoutPage()}.
     *
     * @return The evaluated {@link SecurityConfig#logoutPage()}.
     */
    public String getLogoutPage() {
        return expressions().logoutPage().evaluate();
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
     * Returns the {@link SecurityConfig#passwordHashIterations()}.
     *
     * @return The {@link SecurityConfig#passwordHashIterations()}.
     */
    int getPasswordHashIterations() {
        return config.passwordHashIterations();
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
     * Returns the evaluated {@link SecurityConfig#passwordChangedMessage()}. When evaluating fails, it returns the default, and logs a warning the first time.
     *
     * @return The evaluated {@link SecurityConfig#passwordChangedMessage()}.
     */
    public String getPasswordChangedMessage() {
        return message("passwordChangedMessage", expressions().passwordChangedMessage()::evaluate, DEFAULTS.passwordChangedMessage());
    }

    /**
     * Returns the evaluated {@link SecurityConfig#passwordChangeFailedMessage()}. When evaluating fails, it returns the default, and logs a warning the first
     * time.
     *
     * @return The evaluated {@link SecurityConfig#passwordChangeFailedMessage()}.
     */
    public String getPasswordChangeFailedMessage() {
        return message("passwordChangeFailedMessage", expressions().passwordChangeFailedMessage()::evaluate, DEFAULTS.passwordChangeFailedMessage());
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

        URI uri;

        try {
            uri = new URI(value);
        }
        catch (URISyntaxException e) {
            throw new IllegalStateException(String.format(INVALID_BASE_URL, value), e);
        }

        if (
            !(HTTPS.equalsIgnoreCase(uri.getScheme()) || HTTP.equalsIgnoreCase(uri.getScheme())) || uri.getHost() == null || uri.getRawQuery() != null
                || uri.getRawFragment() != null || uri.getRawUserInfo() != null
        ) {
            throw new IllegalStateException(String.format(INVALID_BASE_URL, value));
        }

        if (HTTP.equalsIgnoreCase(uri.getScheme()) && !LocalHosts.isLocal(uri.getHost()) && httpBaseURLLogged.compareAndSet(false, true)) {
            logger.warning(String.format(HTTP_BASE_URL, value));
        }

        return value.replaceFirst(TRAILING_SLASHES, "");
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
     * Returns the name of the request parameter with the token of a link, see {@link SecurityConfig#tokenParameter()}. {@link #resolve()} checks it.
     *
     * @return The name of the request parameter with the token of a link.
     */
    String getTokenParameter() {
        return expressions().tokenParameter().evaluate();
    }

    private void checkTokenParameter() {
        var expression = expressions().tokenParameter();

        if (expression.hasEL() || !TOKEN_PARAMETER.matcher(expression.evaluate()).matches()) {
            throw new IllegalStateException(String.format(INVALID_TOKEN_PARAMETER, config.tokenParameter()));
        }
    }

    /**
     * Returns the evaluated page which a link of the given kind opens: {@link SecurityConfig#emailVerificationPage()},
     * {@link SecurityConfig#passwordResetPage()} or {@link SecurityConfig#magicLinkPage()}, else the {@link SecurityConfig#loginPage()}.
     *
     * @param kind The kind of link.
     * @return The evaluated page which a link of the given kind opens.
     */
    String getLinkPage(LinkKind kind) {
        var page = linkExpressions(expressions(), kind).page().evaluate();
        return page.isEmpty() ? getLoginPage() : page;
    }

    /**
     * Returns how long a link of the given kind works: {@link SecurityConfig#emailVerificationMaxAge()}, {@link SecurityConfig#passwordResetMaxAge()} or
     * {@link SecurityConfig#magicLinkMaxAge()}.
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
     * Returns whether the use of a link of the given kind logs in: always for a magic link, else by {@link SecurityConfig#emailVerificationAutoLogin()} or
     * {@link SecurityConfig#passwordResetAutoLogin()}.
     *
     * @param kind The kind of link.
     * @return Whether the use of a link of the given kind logs in.
     * @throws IllegalStateException When the configured value is not {@code true} or {@code false}.
     */
    boolean isLinkAutoLogin(LinkKind kind) {
        var login = linkExpressions(expressions(), kind).login();
        return login == null || parseBoolean(kind.loginAttribute(), login.evaluate());
    }

    /**
     * Returns the start of a link of the given kind, which only the token has to follow: the {@link SecurityConfig#baseURL()}, the page of
     * {@link #getLinkPage(LinkKind)}, and the token parameter.
     *
     * @param kind The kind of link.
     * @return The start of a link of the given kind.
     * @throws IllegalStateException When {@link #getBaseURL()} throws, or the page does not start with a slash, or the start of the link is no valid URI
     * without fragment.
     */
    String getLinkPrefix(LinkKind kind) {
        return getBaseURL() + getLinkPageURI(kind) + getTokenParameter() + "=";
    }

    /**
     * Returns the decoded path of the page which a link of the given kind opens, as a request of it has it in its servlet path and path info.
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
     */
    public static String urlOf(HttpServletRequest request, Function<SecuritySettings, String> page) {
        return request.getContextPath() + page.apply(of(request.getServletContext()));
    }

    private static Duration parseMaxAge(String attribute, String example, String value, Duration min, Duration max) {
        var invalid = String.format(INVALID_MAX_AGE, attribute, example, min.toSeconds(), max.toSeconds(), value);
        Duration maxAge;

        try {
            maxAge = Duration.parse(value);
        }
        catch (DateTimeParseException e) {
            throw new IllegalStateException(invalid, e);
        }

        if (maxAge.compareTo(min) < 0 || maxAge.compareTo(max) > 0) {
            throw new IllegalStateException(invalid);
        }

        return maxAge;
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
            case MAGIC_LINK -> new LinkExpressions(resolved.magicLinkPage(), resolved.magicLinkMaxAge(), DEFAULTS.magicLinkMaxAge(), null);
        };
    }

    private static boolean hasLinkPageEL(Expressions resolved, LinkKind kind) {
        var page = linkExpressions(resolved, kind).page();
        return page.hasEL() || page.evaluate().isEmpty() && resolved.loginPage().hasEL();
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
