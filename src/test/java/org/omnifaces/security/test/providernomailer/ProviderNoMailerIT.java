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
package org.omnifaces.security.test.providernomailer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityProviderStatus;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.ProviderMock;
import org.omnifaces.security.test.provider.ProviderIT;

/**
 * An application without {@code SecurityMailer} deploys with providers, and answers a login with an unverified email the same whether the email is registered.
 */
public class ProviderNoMailerIT extends OmniSecurityIT {

    private static final String LOGIN_PAGE = "/login.xhtml";
    private static final String NOT_LINKED = "This login is not linked to an account yet.";
    private static final String NOT_VERIFIED = "Your email is not verified yet.";

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return addPackage(createWebArchiveWithApp(ProviderNoMailerIT.class), ProviderIT.class.getPackage());
    }

    @Test
    void unverifiedEmailDoesNotTellWhetherUserExists() {
        post("create", Map.of("email", "registered@example.com"));

        try (var mock = new ProviderMock()) {
            for (var email : new String[] { "registered@example.com", "unknown@example.com" }) {
                logIn(mock, email);
                assertEquals(SecurityProviderStatus.EMAIL_NOT_VERIFIED.name(), post("status", Map.of()).body(), email);
                logIn(mock, email);
                var body = get(LOGIN_PAGE).body();
                assertTrue(body.contains(NOT_LINKED) && body.contains(NOT_VERIFIED), body);
            }
        }
    }

    private void logIn(ProviderMock mock, String email) {
        var authorizationURL = post("starturi", Map.of("provider", "unverified")).body();
        assertEquals(LOGIN_PAGE, redirectPath(get(mock.logIn(authorizationURL, "{\"key\":\"" + email + "\",\"mail\":\"" + email + "\"}"))));
    }

}
