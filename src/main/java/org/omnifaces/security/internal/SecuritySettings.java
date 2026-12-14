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

import java.time.Duration;
import java.time.format.DateTimeParseException;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.logging.Logger;

import jakarta.servlet.ServletContext;

import org.omnifaces.security.SecurityConfig;

/**
 * The {@link SecurityConfig} of the application, with its {@code ${...}} expressions resolved once, on first use or at the latest when the application starts,
 * and its {@code #{...}} expressions evaluated on every use.
 */
public final class SecuritySettings {

    private static final Logger logger = Logger.getLogger(SecuritySettings.class.getName());

    private static final String ATTRIBUTE = SecuritySettings.class.getName();
    private static final String ABSOLUTE_ORDERING_HINT = " When web.xml has <absolute-ordering>, name omnisecurity in it, or add <others/>.";
    private static final String NOT_INITIALIZED = "OmniSecurity is not initialized: its ServletContainerInitializer did not run." + ABSOLUTE_ORDERING_HINT;
    private static final String NOT_AN_APPLICATION_THREAD = "There are no OmniSecurity settings for the context classloader of this thread:"
        + " call it from a thread of the web application." + ABSOLUTE_ORDERING_HINT;
    private static final String SHARED_CLASS_LOADER = "Another web application already uses OmniSecurity with this classloader:"
        + " put the omnisecurity JAR in WEB-INF/lib of each web application.";
    private static final String RESOLVING = "OmniSecurity is resolving its settings: a bean of a ${...} expression in @SecurityConfig may not use them while "
        + "it is created or while its property is read.";
    private static final Duration MIN_REMEMBER_ME_MAX_AGE = Duration.ofSeconds(1);
    private static final Duration MAX_REMEMBER_ME_MAX_AGE = Duration.ofSeconds(Integer.MAX_VALUE);
    private static final String INVALID_REMEMBER_ME_MAX_AGE = "@SecurityConfig(rememberMeMaxAge) is no duration in days, hours, minutes and seconds, such as P30D,"
        + " of at least " + MIN_REMEMBER_ME_MAX_AGE.toSeconds() + " and at most " + MAX_REMEMBER_ME_MAX_AGE.toSeconds() + " seconds: %s";
    private static final Map<ClassLoader, SecuritySettings> BY_CLASS_LOADER = new ConcurrentHashMap<>();

    @SecurityConfig
    static final class Defaults {
    }

    private static final SecurityConfig DEFAULTS = Defaults.class.getAnnotation(SecurityConfig.class);

    /**
     * The attributes of {@link SecurityConfig} which hold expressions.
     */
    private record Expressions(
        Expression loginPage, Expression landingPage, Expression logoutPage, Expression loginFailedMessage, Expression rememberMeMaxAge
    ) {
    }

    private final ClassLoader classLoader;
    private final SecurityConfig config;
    private final AtomicBoolean loginFailedMessageFailureLogged = new AtomicBoolean();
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
            ExpressionResolver.parse(config.rememberMeMaxAge(), el)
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
     * are resolved, or when {@link SecurityConfig#rememberMeMaxAge()} without {@code #{...}} is invalid.
     */
    void resolve() {
        if (!expressions().rememberMeMaxAge().hasEL()) {
            getRememberMeMaxAge();
        }
    }

    /**
     * Returns the evaluated {@link SecurityConfig#loginPage()}.
     *
     * @return The evaluated {@link SecurityConfig#loginPage()}.
     */
    String getLoginPage() {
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

    private String orDefaultLoginFailedMessage(Supplier<String> evaluation) {
        try {
            return evaluation.get();
        }
        catch (RuntimeException e) {
            if (loginFailedMessageFailureLogged.compareAndSet(false, true)) {
                logger.log(WARNING, "Evaluating loginFailedMessage failed; showing the default.", e);
            }
            else {
                logger.fine(() -> "Evaluating loginFailedMessage failed again; showing the default: " + e);
            }

            return DEFAULTS.loginFailedMessage();
        }
    }

    /**
     * Returns the evaluated {@link SecurityConfig#loginFailedMessage()}. When evaluating fails, it returns the default, and logs a warning the first time.
     *
     * @return The evaluated {@link SecurityConfig#loginFailedMessage()}.
     */
    public String getLoginFailedMessage() {
        var message = expressions().loginFailedMessage();
        return orDefaultLoginFailedMessage(message::evaluate);
    }

    /**
     * Returns the {@link SecurityConfig#loginFailedMessage()}, with EL by the given evaluator. When evaluating fails, it logs a warning the first time, and
     * returns the default.
     */
    String getLoginFailedMessage(Function<String, Object> el) {
        var message = expressions().loginFailedMessage();
        return orDefaultLoginFailedMessage(() -> message.evaluate(el));
    }

    /**
     * Returns how long a login with remember me lasts.
     *
     * @return How long a login with remember me lasts.
     * @throws IllegalStateException When the configured value is no duration of at least one second and at most {@link Integer#MAX_VALUE} seconds, as a cookie
     * takes it.
     */
    Duration getRememberMeMaxAge() {
        var value = expressions().rememberMeMaxAge().evaluate();
        Duration maxAge;

        try {
            maxAge = Duration.parse(value);
        }
        catch (DateTimeParseException e) {
            throw new IllegalStateException(String.format(INVALID_REMEMBER_ME_MAX_AGE, value), e);
        }

        if (maxAge.compareTo(MIN_REMEMBER_ME_MAX_AGE) < 0 || maxAge.compareTo(MAX_REMEMBER_ME_MAX_AGE) > 0) {
            throw new IllegalStateException(String.format(INVALID_REMEMBER_ME_MAX_AGE, value));
        }

        return maxAge;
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
     * Forgets these settings for {@link #current()}, unless other settings took their place.
     */
    void unregister() {
        BY_CLASS_LOADER.remove(classLoader, this);
    }

}
