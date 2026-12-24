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

import static java.lang.annotation.RetentionPolicy.RUNTIME;

import java.lang.annotation.Documented;
import java.lang.annotation.Retention;
import java.lang.annotation.Target;

/**
 * Configures an OAuth 2.0 provider by which a user can log in, as an element of {@link SecurityConfig#oauthProviders()}, e.g.:
 *
 * <pre>
 * &#64;SecurityConfig(baseURL = "https://example.com", oauthProviders = {
 *     &#64;SecurityOAuthProvider(type = GOOGLE, clientId = "${config:google.id}", clientSecret = "${config:google.secret}"),
 *     &#64;SecurityOAuthProvider(
 *         type = CUSTOM, name = "acme", clientId = "${config:acme.id}", clientSecret = "${config:acme.secret}",
 *         authorizationURL = "https://acme.example/authorize", tokenURL = "https://acme.example/token", userInfoURL = "https://acme.example/userinfo"
 *     )
 * })
 * </pre>
 * <p>
 * OmniSecurity provides default URLs, scopes and claims for every {@link #type()} but {@link SecurityOAuthProviderType#CUSTOM}. Those with defaults only need a
 * client ID and a client secret, and any other attribute you set overrides its default. Register the redirect URI at the provider: the
 * {@link SecurityConfig#baseURL()} with the {@link SecurityConfig#oauthCallbackPath()}, e.g. {@code https://example.com/oauth/google}. OmniSecurity handles
 * that path itself; keep it out of the security constraints of the application.
 * <p>
 * Every attribute but {@link #type()} and {@link #name()} may hold the expressions of {@link SecurityConfig}. A {@code #{...}} value is evaluated on every use,
 * any other only once when the application starts.
 */
@Documented
@Retention(RUNTIME)
@Target({})
public @interface SecurityOAuthProvider {

    /**
     * Returns the type of the provider.
     *
     * @return The type of the provider.
     */
    SecurityOAuthProviderType type();

    /**
     * Returns the name of the provider, by which {@link SecurityFacade#loginByProvider(String)} takes it. The default is the {@link #type()} in lower case,
     * e.g. {@code google}. Required for {@link SecurityOAuthProviderType#CUSTOM}. Set it for another type to have two providers of that type, e.g. two tenants
     * of Microsoft, each with its own URLs.
     * <p>
     * It does not support expressions, because it is stored with every link to a user by {@link SecurityExternalLoginStore}, and is part of the redirect URI
     * which the provider knows: never change it. It must be unique, and consist of at most 32 lower case letters, digits and hyphens; anything else fails the
     * deployment.
     *
     * @return The name of the provider.
     */
    String name() default "";

    /**
     * Returns the client ID which the provider gave to the application.
     *
     * @return The client ID.
     */
    String clientId();

    /**
     * Returns the client secret which the provider gave to the application. Keep it out of the source code, e.g. by <code>${config:google.secret}</code>.
     *
     * @return The client secret.
     */
    String clientSecret();

    /**
     * Returns the scopes to ask for, separated by a space. The default is {@code openid email}, unless the {@link #type()} has its own.
     *
     * @return The scopes to ask for.
     */
    String scope() default "";

    /**
     * Returns the URL of the authorization endpoint, where the user logs in at the provider. It may have a query, e.g. {@code ?prompt=select_account} for a
     * provider which then lets the user pick an account, as the types which support it do. Required for {@link SecurityOAuthProviderType#CUSTOM}.
     *
     * @return The URL of the authorization endpoint.
     */
    String authorizationURL() default "";

    /**
     * Returns the URL of the token endpoint, which OmniSecurity calls with the client ID and the client secret in the body of the request. Use {@code https}:
     * an {@code http} URL on a host which is not local logs a warning, unless it has {@code #{...}}. Required for {@link SecurityOAuthProviderType#CUSTOM}.
     *
     * @return The URL of the token endpoint.
     */
    String tokenURL() default "";

    /**
     * Returns the URL of the user info endpoint, which answers the access token with the claims of the user as JSON. Required for
     * {@link SecurityOAuthProviderType#CUSTOM}, unless the application has a {@link SecurityOAuthUserFinder}.
     *
     * @return The URL of the user info endpoint.
     */
    String userInfoURL() default "";

    /**
     * Returns the name of the claim which identifies the user at the provider, and never changes or is given to another user. The default is {@code sub},
     * unless the {@link #type()} has its own.
     *
     * @return The name of the claim which identifies the user.
     */
    String subjectClaim() default "";

    /**
     * Returns the name of the claim with the email of the user. The default is {@code email}. {@link SecurityOAuthProviderType#GITHUB} ignores it: OmniSecurity
     * then asks GitHub for the primary email.
     *
     * @return The name of the claim with the email of the user.
     */
    String emailClaim() default "";

    /**
     * Returns the name of the claim which tells whether the provider verified that the user controls the email. The default is {@code email_verified}. Without
     * this claim, the email counts as not verified. It does so for {@link SecurityOAuthProviderType#MICROSOFT} and {@link SecurityOAuthProviderType#FACEBOOK},
     * which do not tell. Name a claim only when the provider documents that it means this: a new user with a verified email logs in at once.
     * {@link SecurityOAuthProviderType#GITHUB} ignores it: GitHub tells it with the primary email.
     *
     * @return The name of the claim which tells whether the email is verified.
     */
    String emailVerifiedClaim() default "";

}
