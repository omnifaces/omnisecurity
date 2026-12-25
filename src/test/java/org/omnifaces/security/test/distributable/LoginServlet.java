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
package org.omnifaces.security.test.distributable;

import java.io.IOException;
import java.util.Objects;
import java.util.concurrent.BrokenBarrierException;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import jakarta.inject.Inject;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.SecurityPasswords;
import org.omnifaces.security.test.app.UserService;

/**
 * {@code /create} creates the user of the {@code email} parameter, and a session. {@code /login} logs in once {@value #LOGINS} requests have that session, and
 * prints the outcome and the caller unique ID.
 */
@WebServlet({ "/create", "/login" })
public class LoginServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    static final int LOGINS = 2;
    private static final String PASSWORD = "secret";
    private static final long TIMEOUT_IN_SECONDS = 10;
    private static final CyclicBarrier BARRIER = new CyclicBarrier(LOGINS);

    @Inject
    private UserService userService;

    @Inject
    private SecurityPasswords passwords;

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        var email = request.getParameter("email");

        if ("/create".equals(request.getServletPath())) {
            userService.create(email, passwords.hash(PASSWORD));
            request.getSession();
        }
        else {
            Objects.requireNonNull(request.getSession(false), "No session");
            awaitOtherLogin();
            var status = authenticator.login(email, PASSWORD, false);
            response.getWriter().print(status + " " + request.getRemoteUser());
        }
    }

    private static void awaitOtherLogin() throws ServletException {
        try {
            BARRIER.await(TIMEOUT_IN_SECONDS, TimeUnit.SECONDS);
        }
        catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ServletException(e);
        }
        catch (BrokenBarrierException | TimeoutException e) {
            throw new ServletException(e);
        }
    }

}
