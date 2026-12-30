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
package org.omnifaces.security.test.emailchange;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.test.OmniSecurityIT;

@SecurityConfig(
    loginPage = "/login.xhtml", clientRateLimit = OmniSecurityIT.NO_RATE_LIMIT, loginRateLimit = OmniSecurityIT.NO_RATE_LIMIT, totpSecretKey = OmniSecurityIT.TOTP_SECRET_KEY, baseURL = TestConfig.BASE_URL, emailChangePage = TestConfig.EMAIL_CHANGE_PAGE, emailChangeUndoPage = TestConfig.EMAIL_CHANGE_UNDO_PAGE, landingPage = TestConfig.LANDING_PAGE
        + "#{security.user.email}"
)
public class TestConfig {

    static final String BASE_URL = "https://example.com/app";
    static final String EMAIL_CHANGE_PAGE = "/user/email.xhtml";
    static final String EMAIL_CHANGE_UNDO_PAGE = "/undo.xhtml";
    static final String LANDING_PAGE = "/user/landing?email=";

}
