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
package org.omnifaces.security.test.provider;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityOAuthProvider;
import org.omnifaces.security.SecurityOAuthProviderType;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.ProviderMock;

@SecurityConfig(
    loginPage = "/login.xhtml", baseURL = TestConfig.BASE_URL, landingPage = TestConfig.LANDING_PAGE, totpSecretKey = OmniSecurityIT.TOTP_SECRET_KEY, clientRateLimit = OmniSecurityIT.NO_RATE_LIMIT, loginRateLimit = OmniSecurityIT.NO_RATE_LIMIT, linkRateLimit = OmniSecurityIT.NO_RATE_LIMIT, passwordResetPage = "/reset", emailVerificationPage = "/verify", oauthProviders = {
        @SecurityOAuthProvider(
            type = SecurityOAuthProviderType.CUSTOM, name = TestConfig.CUSTOM, clientId = ProviderMock.CLIENT_ID, clientSecret = ProviderMock.CLIENT_SECRET, authorizationURL = ProviderMock.AUTHORIZATION_URL, tokenURL = ProviderMock.TOKEN_URL, userInfoURL = ProviderMock.USER_INFO_URL
        ),
        @SecurityOAuthProvider(
            type = SecurityOAuthProviderType.CUSTOM, name = TestConfig.UNVERIFIED, clientId = ProviderMock.CLIENT_ID, clientSecret = ProviderMock.CLIENT_SECRET, scope = "profile", authorizationURL = ProviderMock.AUTHORIZATION_URL, tokenURL = ProviderMock.TOKEN_URL, userInfoURL = ProviderMock.USER_INFO_URL, subjectClaim = "key", emailClaim = "mail", emailVerifiedClaim = "unknown"
        ),
        @SecurityOAuthProvider(
            type = SecurityOAuthProviderType.GITHUB, clientId = ProviderMock.CLIENT_ID, clientSecret = ProviderMock.CLIENT_SECRET, tokenURL = ProviderMock.TOKEN_URL, userInfoURL = ProviderMock.USER_INFO_URL
        ),
        @SecurityOAuthProvider(
            type = SecurityOAuthProviderType.CUSTOM, name = TestConfig.FINDER, clientId = ProviderMock.CLIENT_ID, clientSecret = ProviderMock.CLIENT_SECRET, authorizationURL = ProviderMock.AUTHORIZATION_URL, tokenURL = ProviderMock.TOKEN_URL
        )
    }
)
public class TestConfig {

    static final String BASE_URL = "https://example.com/app";
    static final String LANDING_PAGE = "/user/landing";
    static final String CUSTOM = "custom";
    static final String UNVERIFIED = "unverified";
    static final String GITHUB = "github";
    static final String FINDER = "finder";

}
