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
package org.omnifaces.security.test.nofaces;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.calleruniqueid.IdUserStore.EMAIL;
import static org.omnifaces.security.test.calleruniqueid.IdUserStore.ID;
import static org.omnifaces.security.test.calleruniqueid.IdUserStore.PASSWORD;

import java.util.Map;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.calleruniqueid.IdUserStore;

/**
 * An application without Faces deploys, has the {@code security} bean, evaluates the EL of its login page by CDI, and redirects after login and logout by
 * {@code SecurityAuthenticator}. WildFly hides Faces from this application by {@code jboss-deployment-structure.xml}. Liberty enables Faces per server, so the
 * Liberty profile runs this test on a second server, without Faces.
 */
@EnabledIfSystemProperty(named = "it.server", matches = "wildfly|liberty-nofaces")
public class NoFacesIT extends OmniSecurityIT {

    private static final String PAGE = "user/page";
    private static final String LOGIN_PAGE = "/signin";
    private static final String LOGIN_AND_REDIRECT = "redirect/login";
    private static final String LOGOUT_AND_REDIRECT = "redirect/logout";

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return addPackage(createWebArchive(NoFacesIT.class), IdUserStore.class.getPackage());
    }

    @Test
    void applicationSeesNoFacesAndHasSecurityBean() {
        assertEquals("faces=false security=true", get("environment").body());
    }

    @Test
    void protectedPageRedirectsToLoginPageFromEL() {
        var response = get(PAGE);
        assertEquals(302, response.statusCode());
        assertEquals(LOGIN_PAGE, redirectPath(response));
    }

    @Test
    void loginAndRedirectRedirectsToLandingPageOfUser() {
        assertEquals(TestConfig.LANDING_PAGE + EMAIL, redirectPath(post(LOGIN_AND_REDIRECT, Map.of("email", EMAIL, "password", PASSWORD))));
        assertEquals(ID, get(PAGE).body());
    }

    @Test
    void logoutAndRedirectRedirectsToLogoutPageOfUser() {
        post(LOGIN_AND_REDIRECT, Map.of("email", EMAIL, "password", PASSWORD));
        assertEquals(ID, get(PAGE).body());
        assertEquals(TestConfig.LOGOUT_PAGE + EMAIL, redirectPath(post(LOGOUT_AND_REDIRECT, Map.of())));
        assertEquals(LOGIN_PAGE, redirectPath(get(PAGE)));
    }

    @Test
    void actionWhichShowsMessageIsRefusedBeforeItDoesAnything() {
        var credentials = Map.of("email", EMAIL, "password", PASSWORD);
        post(LOGIN_AND_REDIRECT, credentials);
        var refused = post("changepassword", Map.of("password", PASSWORD, "newPassword", "other")).body();
        assertTrue(refused.contains("SecurityAuthenticator"), refused);
        assertEquals(TestConfig.LANDING_PAGE + EMAIL, redirectPath(post(LOGIN_AND_REDIRECT, credentials)));
    }

    @Test
    void protectedPageAnswers401ToScript() {
        assertEquals(401, fetch(PAGE, ACCEPT, "*/*").statusCode());
    }

}
