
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

import java.io.IOException;

import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Prints the caller unique ID on an unprotected path, or {@link #ANONYMOUS}.
 */
@WebServlet("/public")
public class PublicServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    /** What it prints when nobody is logged in. */
    public static final String ANONYMOUS = "anonymous";

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var name = request.getRemoteUser();
        response.getWriter().print(name == null ? ANONYMOUS : name);
    }

}
