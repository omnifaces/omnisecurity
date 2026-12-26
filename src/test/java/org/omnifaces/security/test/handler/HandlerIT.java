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
package org.omnifaces.security.test.handler;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.http.HttpResponse;
import java.util.Map;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;

/**
 * The container invokes an {@code HttpAuthenticationMechanismHandler} of the application on every request. OmniSecurity selects its mechanisms by one, which
 * needs Jakarta Security 4.0. A login which no mechanism completes fails, also on a server which reports success for a mechanism which does nothing, and a
 * login which a mechanism continues leaves the response to it, also by the {@code security} bean.
 */
public class HandlerIT extends OmniSecurityIT {

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(HandlerIT.class);
    }

    @Test
    void handlerIsInvokedOnUnprotectedRequest() {
        var response = get("handler");
        assertEquals(200, response.statusCode());
        assertEquals(TestHandler.INVOKED, response.body());
    }

    @Test
    void loginWhichNoMechanismHandlesFails() {
        assertEquals("SEND_FAILURE null", get("login?email=someone@example.com").body());
    }

    @Test
    void loginWhichMechanismContinuesLeavesResponseToMechanism() {
        assertContinuedElsewhere(get("login?email=" + TestMechanism.CONTINUE));
    }

    @Test
    void facesLoginWhichMechanismContinuesRendersNothing() {
        assertContinuedElsewhere(submit("login.xhtml", Map.of("email", TestMechanism.CONTINUE), "login"));
    }

    @Test
    void facesPasswordResetWithLoginWhichMechanismContinuesRendersNothing() {
        var token = tokenOf(post("resetlink", Map.of("email", "reset@example.com")).body());
        assertContinuedElsewhere(submit("reset.xhtml?" + TOKEN_PARAMETER + token, Map.of(), "reset"));
    }

    @Test
    void facesPasswordResetWhichMechanismContinuesAfterLoginIsHeldBackRendersNothing() {
        var token = tokenOf(post("resetlink", Map.of("email", "mfa@example.com", "mfa", "true")).body());
        assertContinuedElsewhere(submit("reset.xhtml?" + TOKEN_PARAMETER + token, Map.of(), "reset"));
    }

    @Test
    void passwordResetWhichMechanismContinuesAfterLoginIsHeldBackReturnsFalse() {
        var token = tokenOf(post("resetlink", Map.of("email", "held@example.com", "mfa", "true")).body());
        assertContinuedElsewhere(post("reset", Map.of("token", token)));
    }

    private void assertContinuedElsewhere(HttpResponse<String> response) {
        assertEquals(302, response.statusCode());
        assertEquals(TestMechanism.ELSEWHERE, redirectPath(response));
        assertEquals("", response.body());
    }

}
