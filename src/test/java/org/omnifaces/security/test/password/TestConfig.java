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
package org.omnifaces.security.test.password;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityMessages;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.app.User;

@SecurityConfig(
    clientRateLimit = OmniSecurityIT.NO_RATE_LIMIT, loginRateLimit = OmniSecurityIT.NO_RATE_LIMIT, loginPage = TestConfig.LOGIN_PAGE, landingPage = "#{request.isUserInRole('"
        + User.ADMIN_GROUP + "') ? '" + TestConfig.ADMIN_LANDING_PAGE + "' : '"
        + TestConfig.LANDING_PAGE
        + "'}", logoutPage = TestConfig.LOGOUT_PAGE, messages = @SecurityMessages(
            loginFailed = "#{i18n.loginFailed}"
        ), passwordHashIterations = TestConfig.ITERATIONS
)
public class TestConfig {

    static final String LOGIN_PAGE = "/login.xhtml";
    static final String LANDING_PAGE = "/user/home";
    static final String ADMIN_LANDING_PAGE = "/admin/";
    static final String LOGOUT_PAGE = "/goodbye";
    static final int ITERATIONS = 650_000;
    static final String LOGIN_FAILED = "Wrong email or password.";

}
