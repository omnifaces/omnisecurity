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
package org.omnifaces.security.test.magiclinkautologin;

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.test.app.User;
import org.omnifaces.security.test.app.UserService;

/**
 * Makes the user of the {@code email} parameter one who must have MFA, and may not set it up at login.
 */
@WebServlet("/forbidsetup")
public class ForbidSetupServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    @Inject
    private UserService userService;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) {
        var email = request.getParameter("email");
        userService.addGroup(email, User.MFA_GROUP);
        userService.addGroup(email, User.NO_MFA_SETUP_GROUP);
    }

}
