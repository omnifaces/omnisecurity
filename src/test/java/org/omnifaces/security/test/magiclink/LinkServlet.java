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
package org.omnifaces.security.test.magiclink;

import java.io.IOException;
import java.net.URI;

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.internal.LinkKind;
import org.omnifaces.security.internal.TokenLinks;

/**
 * Creates a magic link for the {@code email} parameter, as {@code sendMagicLink} does without mailing it, and prints it, or nothing when no link is created.
 */
@WebServlet("/link")
public class LinkServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    @Inject
    private TokenLinks tokenLinks;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.getWriter().print(tokenLinks.create(LinkKind.MAGIC_LINK, request.getParameter("email")).map(URI::toString).orElse(""));
    }

}
