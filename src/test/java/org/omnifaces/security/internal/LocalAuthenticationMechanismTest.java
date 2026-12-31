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
package org.omnifaces.security.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.omnifaces.security.internal.Stubs.stub;

import java.io.IOException;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.List;

import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.security.enterprise.authentication.mechanism.http.AuthenticationParameters;
import jakarta.security.enterprise.authentication.mechanism.http.HttpMessageContext;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;

import org.junit.jupiter.api.Test;

class LocalAuthenticationMechanismTest {

    private final ServletContext context = Stubs.servletContext();

    private final HttpServletRequest request = stub(HttpServletRequest.class, (method, args) -> switch (method) {
        case "getServletContext" -> context;
        case "getContextPath" -> "";
        case "getHeader" -> "Faces-Request".equals(args[0]) ? "partial/ajax" : null;
        case "getAttribute", "removeAttribute" -> null;
        case "isSecure" -> false;
        default -> throw new UnsupportedOperationException(method);
    });

    private final HttpServletResponse response = new HttpServletResponseWrapper(stub(HttpServletResponse.class, (method, args) -> null)) {

        @Override
        public PrintWriter getWriter() throws IOException {
            throw new IOException("The client is gone.");
        }

    };

    @Test
    void ajaxRequestWhoseClientIsGoneIsHandled() {
        var settings = SecuritySettings.register(context, null);

        try {
            settings.resolve();
            var message = stub(HttpMessageContext.class, (method, args) -> switch (method) {
                case "getAuthParameters" -> new AuthenticationParameters();
                case "getRequest" -> request;
                case "isProtected" -> true;
                default -> throw new UnsupportedOperationException(method);
            });
            assertEquals(AuthenticationStatus.SEND_CONTINUE, new LocalAuthenticationMechanism().validateRequest(request, response, message));
        }
        finally {
            settings.unregister();
        }
    }

    @Test
    void logoutRemovesCookieOfLoginOverHttpAsWell() {
        var secureRequest = stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "getContextPath" -> "";
            case "isSecure" -> true;
            case "getCookies" -> new Cookie[] { new Cookie("JREMEMBERMEID", "http"), new Cookie("__Host-JREMEMBERMEID", "https") };
            default -> throw new UnsupportedOperationException(method);
        });
        var removed = new ArrayList<String>();
        var cookieResponse = stub(HttpServletResponse.class, (method, args) -> removed.add(((Cookie) args[0]).getName()));
        new LocalAuthenticationMechanism().cleanSubject(secureRequest, cookieResponse, stub(HttpMessageContext.class, (method, args) -> null));
        assertEquals(List.of("__Host-JREMEMBERMEID", "JREMEMBERMEID"), removed);
    }

}
