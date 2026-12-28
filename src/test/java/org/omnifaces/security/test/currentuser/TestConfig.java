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
package org.omnifaces.security.test.currentuser;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityOAuthProvider;
import org.omnifaces.security.SecurityOAuthProviderType;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.ProviderMock;

@SecurityConfig(
    baseURL = "https://example.com/app", clientRateLimit = OmniSecurityIT.NO_RATE_LIMIT, loginRateLimit = OmniSecurityIT.NO_RATE_LIMIT, totpSecretKey = OmniSecurityIT.TOTP_SECRET_KEY, maxLoginFailures = 5, emailVerificationRequired = "false", emailVerificationPage = "/verify", landingPage = "#{security.user.admin ? '"
        + TestConfig.ADMIN_LANDING_PAGE + "' : '" + TestConfig.LANDING_PAGE + "'}" + TestConfig.EMAIL_VERIFIED
        + "#{security.user.emailVerified}", logoutPage = "#{security.user.admin ? '"
            + TestConfig.ADMIN_LOGOUT_PAGE + "' : security.user.email eq '" + TestUsers.MFA + "' ? 'invalid' : '" + TestConfig.LOGOUT_PAGE
            + "'}", oauthProviders = @SecurityOAuthProvider(
                type = SecurityOAuthProviderType.CUSTOM, name = TestConfig.PROVIDER, clientId = ProviderMock.CLIENT_ID, clientSecret = ProviderMock.CLIENT_SECRET, authorizationURL = ProviderMock.AUTHORIZATION_URL, tokenURL = ProviderMock.TOKEN_URL, userInfoURL = ProviderMock.USER_INFO_URL
            )
)
public class TestConfig {

    static final String LANDING_PAGE = "/user/";
    static final String ADMIN_LANDING_PAGE = "/admin/";
    static final String LOGOUT_PAGE = "/goodbye";
    static final String ADMIN_LOGOUT_PAGE = "/goodbye/admin";
    static final String EMAIL_VERIFIED = "?emailVerified=";
    static final String PROVIDER = "custom";

}
