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
package org.omnifaces.security.test.ratelimiter;

import java.io.IOException;

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityAuthenticator;

/**
 * Logs in or sends a magic link by {@link SecurityAuthenticator} and prints the result and whether a rate limit refused it, prints the keys of
 * {@link RecordingRateLimiter} one per line, lets it refuse the keys which start with the request parameter {@code prefix}, or none without it, or lets it
 * forget its keys and refusal.
 */
@WebServlet({ "/login", "/send", "/keys", "/refuse", "/forget" })
public class RateLimiterServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    static final String ALICE = "alice@example.com";
    static final String PASSWORD = "secret";

    @Inject
    private SecurityAuthenticator authenticator;

    @Inject
    private RecordingRateLimiter rateLimiter;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.getWriter().print(String.join("\n", rateLimiter.getKeys()));
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        switch (request.getServletPath()) {
            case "/login" ->
                response.getWriter().print(authenticator.login(request.getParameter("email"), PASSWORD).name() + " " + authenticator.isRateLimited());
            case "/send" ->
                response.getWriter().print(authenticator.sendMagicLink(request.getParameter("email")) + " " + authenticator.isRateLimited());
            case "/refuse" -> rateLimiter.setRefusing(request.getParameter("prefix"));
            case "/forget" -> rateLimiter.forget();
            default -> throw new IllegalArgumentException(request.getServletPath());
        }
    }

}
