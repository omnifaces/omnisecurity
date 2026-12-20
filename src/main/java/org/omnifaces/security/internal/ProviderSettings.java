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

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;
import java.util.logging.Logger;
import java.util.regex.Pattern;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityOAuthProvider;
import org.omnifaces.security.SecurityOAuthProviderType;

/**
 * The attributes of a {@link SecurityOAuthProvider}, with their {@code ${...}} expressions resolved, and the defaults of their types.
 */
final class ProviderSettings {

    private static final Logger logger = Logger.getLogger(ProviderSettings.class.getName());

    private static final Pattern NAME = Pattern.compile("[a-z0-9-]{1,32}");
    private static final String INVALID_NAME = "@SecurityOAuthProvider(name) must consist of at most 32 lower case letters, digits and hyphens, and has no expressions: %s";
    private static final String SAMPLE_NAME = "name";
    private static final String DUPLICATE_NAME = "@SecurityConfig(oauthProviders) must not have two providers with the same name: %s";
    private static final String CALLBACK_NAME = "{name}";
    private static final Pattern CALLBACK_PATH = Pattern.compile("(?:/(?!\\.{1,2}(?:/|$))[A-Za-z0-9._~-]+)+/?");
    private static final String INVALID_CALLBACK_PATH = "@SecurityConfig(oauthCallbackPath) must start with one slash, contain {name}, consist of letters, digits, -, ., _"
        + " and ~ between its slashes, and has no #{...}, such as /oauth/{name}: %s";
    private static final String MISSING_NAME = "@SecurityOAuthProvider(type = CUSTOM) needs name.";
    private static final String MISSING = "@SecurityOAuthProvider(name = \"%s\") needs %s.";
    private static final String INVALID_URL = "@SecurityOAuthProvider(name = \"%s\", %s) must be an absolute http or https URL without fragment or user info: %s";
    private static final String HTTP_URL = "@SecurityOAuthProvider(name = \"%s\", %s) is http on a host which is not local, so secrets go out without TLS: %s";
    private static final String HTTP = "http";
    private static final String HTTPS = "https";
    private static final String NONE = "";
    private static final String SUBJECT = "sub";
    private static final String EMAIL = "email";
    private static final String EMAIL_VERIFIED = "email_verified";
    private static final String OPENID_SCOPE = "openid email";
    private static final String FACEBOOK_GRAPH = "https://graph.facebook.com/v27.0/";

    /**
     * The attributes which hold expressions.
     */
    private enum Attribute {

        CLIENT_ID("clientId", SecurityOAuthProvider::clientId, true, false),
        CLIENT_SECRET("clientSecret", SecurityOAuthProvider::clientSecret, true, false),
        SCOPE("scope", SecurityOAuthProvider::scope, true, false),
        AUTHORIZATION_URL("authorizationURL", SecurityOAuthProvider::authorizationURL, true, true),
        TOKEN_URL("tokenURL", SecurityOAuthProvider::tokenURL, true, true),
        USER_INFO_URL("userInfoURL", SecurityOAuthProvider::userInfoURL, false, true),
        SUBJECT_CLAIM("subjectClaim", SecurityOAuthProvider::subjectClaim, true, false),
        EMAIL_CLAIM("emailClaim", SecurityOAuthProvider::emailClaim, true, false),
        EMAIL_VERIFIED_CLAIM("emailVerifiedClaim", SecurityOAuthProvider::emailVerifiedClaim, false, false);

        private final String attribute;
        private final Function<SecurityOAuthProvider, String> value;
        private final boolean required;
        private final boolean url;

        Attribute(String attribute, Function<SecurityOAuthProvider, String> value, boolean required, boolean url) {
            this.attribute = attribute;
            this.value = value;
            this.required = required;
            this.url = url;
        }

    }

    /** The defaults of what a type does not define itself: those of OpenID Connect. */
    private static final Map<Attribute, String> STANDARD = Map.of(
        Attribute.SCOPE, OPENID_SCOPE, Attribute.SUBJECT_CLAIM, SUBJECT, Attribute.EMAIL_CLAIM, EMAIL, Attribute.EMAIL_VERIFIED_CLAIM, EMAIL_VERIFIED
    );

    /** The defaults of the types. Those which support it let the user pick an account by {@code prompt=select_account}. */
    private static final Map<SecurityOAuthProviderType, Map<Attribute, String>> TYPES = Map.of(
        SecurityOAuthProviderType.GOOGLE, Map.of(
            Attribute.AUTHORIZATION_URL, "https://accounts.google.com/o/oauth2/v2/auth?prompt=select_account",
            Attribute.TOKEN_URL, "https://oauth2.googleapis.com/token",
            Attribute.USER_INFO_URL, "https://openidconnect.googleapis.com/v1/userinfo"
        ),
        SecurityOAuthProviderType.GITHUB, Map.of(
            Attribute.AUTHORIZATION_URL, "https://github.com/login/oauth/authorize?prompt=select_account",
            Attribute.TOKEN_URL, "https://github.com/login/oauth/access_token",
            Attribute.USER_INFO_URL, "https://api.github.com/user",
            Attribute.SCOPE, "read:user user:email",
            Attribute.SUBJECT_CLAIM, "id"
        ),
        SecurityOAuthProviderType.LINKEDIN, Map.of(
            Attribute.AUTHORIZATION_URL, "https://www.linkedin.com/oauth/v2/authorization",
            Attribute.TOKEN_URL, "https://www.linkedin.com/oauth/v2/accessToken",
            Attribute.USER_INFO_URL, "https://api.linkedin.com/v2/userinfo",
            Attribute.SCOPE, "openid profile email"
        ),
        SecurityOAuthProviderType.MICROSOFT, Map.of(
            Attribute.AUTHORIZATION_URL, "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?prompt=select_account",
            Attribute.TOKEN_URL, "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            Attribute.USER_INFO_URL, "https://graph.microsoft.com/oidc/userinfo",
            Attribute.SCOPE, "openid email profile",
            Attribute.EMAIL_VERIFIED_CLAIM, NONE
        ),
        SecurityOAuthProviderType.FACEBOOK, Map.of(
            Attribute.AUTHORIZATION_URL, "https://www.facebook.com/v27.0/dialog/oauth",
            Attribute.TOKEN_URL, FACEBOOK_GRAPH + "oauth/access_token",
            Attribute.USER_INFO_URL, FACEBOOK_GRAPH + "me?fields=id,email",
            Attribute.SCOPE, "email public_profile",
            Attribute.SUBJECT_CLAIM, "id",
            Attribute.EMAIL_VERIFIED_CLAIM, NONE
        )
    );

    private final SecurityOAuthProviderType type;
    private final String name;
    private final String callbackPath;
    private final Map<Attribute, Expression> expressions = new EnumMap<>(Attribute.class);

    private ProviderSettings(SecurityOAuthProvider config, String callbackPath, Function<String, Object> el) {
        type = config.type();
        name = nameOf(config);
        this.callbackPath = callbackPath.replace(CALLBACK_NAME, name);

        for (var attribute : Attribute.values()) {
            expressions.put(attribute, ExpressionResolver.parse(attribute.value.apply(config), el));
        }
    }

    /**
     * Returns the settings of the given providers, with the given {@link SecurityConfig#oauthCallbackPath()}, and their {@code ${...}} expressions resolved by
     * the given evaluator.
     *
     * @throws IllegalStateException When the callback path or a name is invalid, or two providers have the same name, or a custom one has none, or when a
     * {@code ${...}} expression has no value.
     */
    static List<ProviderSettings> parse(SecurityOAuthProvider[] providers, String callbackPath, Function<String, Object> el) {
        var resolvedCallbackPath = resolveCallbackPath(callbackPath, el);

        var names = new HashSet<String>();

        for (var provider : providers) {
            var name = nameOf(provider);

            if (name.isEmpty()) {
                throw new IllegalStateException(MISSING_NAME);
            }

            if (!NAME.matcher(name).matches()) {
                throw new IllegalStateException(String.format(INVALID_NAME, name));
            }

            if (!names.add(name)) {
                throw new IllegalStateException(String.format(DUPLICATE_NAME, name));
            }
        }

        return Arrays.stream(providers).map(provider -> new ProviderSettings(provider, resolvedCallbackPath, el)).toList();
    }

    /**
     * Returns the {@link SecurityOAuthProvider#name()}, or its default.
     */
    String getName() {
        return name;
    }

    /**
     * Returns the path to which the provider sends the user back, relative to the context root. Each provider has a path of its own, against a mix-up of
     * providers (RFC 9700).
     */
    String getCallbackPath() {
        return callbackPath;
    }

    /**
     * Checks the attributes without {@code #{...}}, and logs a warning for a URL with {@code http} on a host which is not local.
     *
     * @throws IllegalStateException When a required one is missing, or a URL is invalid.
     */
    void check() {
        expressions.forEach((attribute, expression) -> {
            if (!expression.hasEL()) {
                var value = evaluate(attribute);

                if (attribute.url && !value.isEmpty() && isInsecure(URI.create(value))) {
                    logger.warning(() -> String.format(HTTP_URL, name, attribute.attribute, value));
                }
            }
        });
    }

    /**
     * Returns whether {@link SecurityOAuthProvider#userInfoURL()} has a value, or has {@code #{...}}.
     */
    boolean hasUserInfoURL() {
        return expressions.get(Attribute.USER_INFO_URL).hasEL() || !evaluate(Attribute.USER_INFO_URL).isEmpty();
    }

    /**
     * Returns the provider with its attributes evaluated.
     *
     * @throws IllegalStateException When a required one is missing, or a URL is invalid.
     */
    Provider evaluate() {
        return new Provider(
            type, name, evaluate(Attribute.CLIENT_ID), evaluate(Attribute.CLIENT_SECRET), evaluate(Attribute.SCOPE), evaluate(Attribute.AUTHORIZATION_URL),
            evaluate(Attribute.TOKEN_URL), evaluate(Attribute.USER_INFO_URL), evaluate(Attribute.SUBJECT_CLAIM), evaluate(Attribute.EMAIL_CLAIM),
            evaluate(Attribute.EMAIL_VERIFIED_CLAIM)
        );
    }

    private String evaluate(Attribute attribute) {
        var configured = expressions.get(attribute).evaluate();
        var value = configured.isEmpty() ? defaultOf(attribute) : configured;

        if (value.isEmpty() && attribute.required) {
            throw new IllegalStateException(String.format(MISSING, name, attribute.attribute));
        }

        if (attribute.url && !value.isEmpty() && !isAbsoluteURL(value)) {
            throw new IllegalStateException(String.format(INVALID_URL, name, attribute.attribute, value));
        }

        return value;
    }

    private String defaultOf(Attribute attribute) {
        return TYPES.getOrDefault(type, STANDARD).getOrDefault(attribute, STANDARD.getOrDefault(attribute, NONE));
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns the name of the given provider, by default its type in lower case, or empty when it is a custom one without a name.
     */
    private static String nameOf(SecurityOAuthProvider config) {
        return config.name().isEmpty() && config.type() != SecurityOAuthProviderType.CUSTOM ? config.type().name().toLowerCase(Locale.ROOT) : config.name();
    }

    private static String resolveCallbackPath(String callbackPath, Function<String, Object> el) {
        var expression = ExpressionResolver.parse(callbackPath, el);
        var resolved = expression.hasEL() ? callbackPath : expression.evaluate();

        if (!resolved.contains(CALLBACK_NAME) || !CALLBACK_PATH.matcher(resolved.replace(CALLBACK_NAME, SAMPLE_NAME)).matches()) {
            throw new IllegalStateException(String.format(INVALID_CALLBACK_PATH, resolved));
        }

        return resolved;
    }

    private static boolean isAbsoluteURL(String value) {
        try {
            var uri = new URI(value);
            return (HTTPS.equalsIgnoreCase(uri.getScheme()) || HTTP.equalsIgnoreCase(uri.getScheme())) && uri.getHost() != null && uri.getRawFragment() == null
                && uri.getRawUserInfo() == null;
        }
        catch (URISyntaxException e) {
            return false;
        }
    }

    private static boolean isInsecure(URI uri) {
        return HTTP.equalsIgnoreCase(uri.getScheme()) && !LocalHosts.isLocal(uri.getHost());
    }

}
