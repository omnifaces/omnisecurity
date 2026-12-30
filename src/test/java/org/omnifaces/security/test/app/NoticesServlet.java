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
package org.omnifaces.security.test.app;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityLoginChange;

/**
 * Prints and forgets the notices of a changed login which are mailed to the given email.
 */
@WebServlet("/notices")
public class NoticesServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    private static final Map<String, List<SecurityLoginChange>> NOTICES = new ConcurrentHashMap<>();

    /**
     * Mails the given notice to the given user.
     */
    public static void mail(User user, SecurityLoginChange change) {
        NOTICES.computeIfAbsent(user.getEmail(), email -> new CopyOnWriteArrayList<>()).add(change);
    }

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var notices = NOTICES.remove(request.getParameter("email"));
        response.getWriter().print(notices == null ? "" : String.join(",", notices.stream().map(Enum::name).toList()));
    }

}
