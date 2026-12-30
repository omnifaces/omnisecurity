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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.currentuser.TestUsers.ADMIN;
import static org.omnifaces.security.test.currentuser.TestUsers.ALICE;
import static org.omnifaces.security.test.currentuser.TestUsers.CHANGING;
import static org.omnifaces.security.test.currentuser.TestUsers.MFA;
import static org.omnifaces.security.test.currentuser.TestUsers.NO_PASSWORD;
import static org.omnifaces.security.test.currentuser.TestUsers.PASSWORD;
import static org.omnifaces.security.test.currentuser.TestUsers.UNVERIFIED;

import java.net.http.HttpResponse;
import java.util.Map;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.nofaces.ChangePasswordServlet;

/**
 * The {@code security} bean tells about the user who is logged in now, also after a login, a logout or a change of the user in the same request. So the landing
 * page can depend on {@code #{security.user}}, also when the login page used the bean before the login.
 */
public class CurrentUserIT extends OmniSecurityIT {

    private static final String LOGIN = "login";
    private static final String EXTENSIONLESS_MAPPING = "<context-param><param-name>jakarta.faces.AUTOMATIC_EXTENSIONLESS_MAPPING</param-name>"
        + "<param-value>true</param-value></context-param>";

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        var archive = createWebArchiveWithApp(CurrentUserIT.class).addClass(ChangePasswordServlet.class);
        return replaceInWebXml(archive, "<servlet>", EXTENSIONLESS_MAPPING + "<servlet>");
    }

    @Test
    void defaultLoginPageIsFacesPageByExtensionlessMapping() {
        assertEquals("/" + LOGIN, redirectPath(get("user/")));
        var body = get(LOGIN).body();
        assertTrue(body.contains("jakarta.faces.ViewState"), body);
    }

    @Test
    void adminLandsOnAdminPage() {
        assertRedirect(TestConfig.ADMIN_LANDING_PAGE, true, login(ADMIN));
    }

    @Test
    void otherUserLandsOnUserPage() {
        assertRedirect(TestConfig.LANDING_PAGE, true, login(ALICE));
    }

    @Test
    void adminLandsOnAdminPageWhenOtherUserWasLoggedIn() {
        login(ALICE);
        assertUser(ALICE);
        assertRedirect(TestConfig.ADMIN_LANDING_PAGE, true, login(ADMIN));
        assertUser(ADMIN);
    }

    @Test
    void otherUserLandsOnUserPageWhenAdminWasLoggedIn() {
        login(ADMIN);
        assertUser(ADMIN);
        assertRedirect(TestConfig.LANDING_PAGE, true, login(ALICE));
        assertUser(ALICE);
    }

    @Test
    void beanTellsAboutNewUserAfterLoginInSameRequest() {
        assertState(ALICE + " mfaSetupAvailable totpSetup emailChangeAllowed providerLinked", loginVerifiedUser(ALICE));
        assertState(MFA + " mfaEnabled emailChangeAllowed providerLinkable", loginVerifiedUser(MFA));
        assertState(NO_PASSWORD, loginVerifiedUser(NO_PASSWORD));
        assertState(ALICE + " mfaSetupAvailable totpSetup emailChangeAllowed providerLinked", loginVerifiedUser(ALICE));
    }

    @Test
    void beanTellsAboutNobodyAfterLogoutInSameRequest() {
        loginVerifiedUser(MFA);
        assertState("nobody", submit(LOGIN, Map.of(), "logout"));
    }

    @Test
    void logoutPageSeesUserWhoLogsOut() {
        login(ADMIN);
        assertEquals(TestConfig.ADMIN_LOGOUT_PAGE, redirectPath(submit(LOGIN, Map.of(), "logoutAndRedirect")));
        assertUser("");
        login(ALICE);
        assertEquals(TestConfig.LOGOUT_PAGE, redirectPath(submit(LOGIN, Map.of(), "logoutAndRedirect")));
        assertUser("");
    }

    @Test
    void invalidLogoutPageStillLogsOut() {
        loginVerifiedUser(MFA);
        assertUser(MFA);
        assertEquals(500, submit(LOGIN, Map.of(), "logoutAndRedirect").statusCode());
        assertUser("");
    }

    @Test
    void userHasNewPasswordHashAfterPasswordChangeInSameRequest() {
        login(ADMIN);
        assertText("passwordHashChanged", "true", submit(LOGIN, Map.of("password", PASSWORD), "changePassword"));
    }

    @Test
    void userHasNewLoginFailuresAfterWrongPasswordInSameRequest() {
        login(CHANGING);
        assertText("loginFailures", "0", get(LOGIN));
        assertText("loginFailures", "1", submit(LOGIN, Map.of("password", "wrong"), "changePassword"));
    }

    @Test
    void landingPageSeesChangedUserAfterLoginOfSameUser() {
        login(CHANGING);
        assertRedirect(TestConfig.LANDING_PAGE, false, submit(LOGIN, Map.of("email", CHANGING, "password", PASSWORD), "unverifyEmailAndLogin"));
    }

    @Test
    void landingPageSeesVerifiedEmailAfterVerificationInSameRequest() {
        assertRedirect(TestConfig.LANDING_PAGE, false, login(UNVERIFIED));
        assertRedirect(TestConfig.LANDING_PAGE, true, submit(LOGIN, Map.of(), "verifyEmail"));
    }

    @Test
    void actionWhichShowsMessageIsRefusedOutsideFacesRequestBeforeItDoesAnything() {
        login(ADMIN);
        var refused = post("changepassword", Map.of("password", PASSWORD, "newPassword", "other")).body();
        assertTrue(refused.contains("SecurityAuthenticator"), refused);
        assertRedirect(TestConfig.ADMIN_LANDING_PAGE, true, login(ADMIN));
    }

    private HttpResponse<String> login(String email) {
        return submit(LOGIN, Map.of("email", email, "password", PASSWORD), "login");
    }

    private HttpResponse<String> loginVerifiedUser(String email) {
        return submit(LOGIN, Map.of("email", email), "loginVerifiedUser");
    }

    private void assertRedirect(String page, boolean emailVerified, HttpResponse<String> response) {
        assertEquals(page + TestConfig.EMAIL_VERIFIED + emailVerified, redirectPath(response));
    }

    private void assertUser(String email) {
        assertText("user", email, get(LOGIN));
    }

    private static void assertState(String state, HttpResponse<String> response) {
        assertText("state", state, response);
    }

    private static void assertText(String id, String text, HttpResponse<String> response) {
        assertTrue(response.body().contains("<span id=\"" + id + "\">" + text + "</span>"), response.body());
    }

}
