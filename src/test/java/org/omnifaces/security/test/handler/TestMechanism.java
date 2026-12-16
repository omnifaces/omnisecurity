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

import java.io.IOException;
import java.io.UncheckedIOException;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.security.enterprise.authentication.mechanism.http.HttpAuthenticationMechanism;
import jakarta.security.enterprise.authentication.mechanism.http.HttpMessageContext;
import jakarta.security.enterprise.credential.UsernamePasswordCredential;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.internal.LinkCredential;

/**
 * Lets the container activate Jakarta Security, which it does only when the application has a mechanism. It redirects a login by {@link #CONTINUE} elsewhere,
 * by a committed response which still shows what the caller writes after it; else it does nothing.
 */
@ApplicationScoped
public class TestMechanism implements HttpAuthenticationMechanism {

    static final String CONTINUE = "continue@example.com";
    static final String ELSEWHERE = "/elsewhere";
    private static final String LOCATION = "Location";

    @Override
    public AuthenticationStatus validateRequest(HttpServletRequest request, HttpServletResponse response, HttpMessageContext context) {
        var credential = context.getAuthParameters().getCredential();

        if (credential instanceof LinkCredential || credential instanceof UsernamePasswordCredential password && CONTINUE.equals(password.getCaller())) {
            response.setStatus(HttpServletResponse.SC_FOUND);
            response.setHeader(LOCATION, request.getContextPath() + ELSEWHERE);
            flush(response);
            return AuthenticationStatus.SEND_CONTINUE;
        }

        return context.doNothing();
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static void flush(HttpServletResponse response) {
        try {
            response.flushBuffer();
        }
        catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

}
