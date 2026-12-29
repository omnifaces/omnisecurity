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
package org.omnifaces.security.test.transaction;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Map;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;

/**
 * In the project stage Development, a call which logs in, sends a link or changes a user fails within a Jakarta transaction of the application. It works
 * without one, and after its commit.
 */
public class TransactionIT extends OmniSecurityIT {

    private static final String END = "</web-app>";
    private static final String DEVELOPMENT = "<context-param><param-name>jakarta.faces.PROJECT_STAGE</param-name><param-value>Development</param-value>"
        + "</context-param>";

    private static final List<String> REFUSED = List.of(
        "signUp", "login", "changePassword", "revokeLogins", "sendEmailVerification", "verifyEmail", "sendPasswordReset", "resetPassword", "sendMagicLink",
        "loginByMagicLink", "createProviderLinkURI", "confirmProviderLink", "unlinkProvider", "loginVerifiedUser", "loginByCode", "enableMfa", "disableMfa",
        "replaceRecoveryCodes"
    );
    private static final Map<String, String> OUTCOMES = Map.of("login", "SEND_FAILURE", "sendMagicLink", "true", "resetPassword", "false");

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return replaceInWebXml(createWebArchiveWithApp(TransactionIT.class), END, DEVELOPMENT + END);
    }

    @Test
    void callWithinTransactionFails() {
        REFUSED.forEach(method -> assertEquals(CallServlet.REFUSED, call("within", method), method));
    }

    @Test
    void callWithoutTransactionWorks() {
        OUTCOMES.forEach((method, outcome) -> assertEquals(outcome, call("without", method), method));
    }

    @Test
    void callAfterCommitWorks() {
        assertEquals("true", call("aftercommit", "sendMagicLink"));
    }

    @Test
    void readWithinTransactionWorks() {
        assertEquals("false", call("within", "getUser"));
        assertEquals("SUCCESS", call("without", "loginUser"));
        assertEquals("true", call("within", "getUser"));
    }

    @Test
    void forgetRememberMeWithinTransactionWorks() {
        assertEquals(CallServlet.DONE, call("within", "forgetRememberMe"));
    }

    private String call(String path, String method) {
        return post(path, Map.of("method", method)).body();
    }

}
