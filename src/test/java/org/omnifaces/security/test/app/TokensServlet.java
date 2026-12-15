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
import java.time.Duration;

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Prints the number of unexpired tokens; of all tokens with parameter {@code all}; the hashes of the unexpired tokens with parameter {@code hashes}. Expires
 * them all on POST; with parameter {@code ageRotated}, a {@link Duration}, it moves the expiry of the rotated tokens back by it instead.
 */
@WebServlet("/tokens")
public class TokensServlet extends HttpServlet {

    public static final String ALL = "all";
    public static final String HASHES = "hashes";
    public static final String AGE_ROTATED = "ageRotated";

    private static final long serialVersionUID = 1L;

    @Inject
    private TokenService tokenService;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (request.getParameter(ALL) != null) {
            response.getWriter().print(tokenService.countAll());
        }
        else if (request.getParameter(HASHES) != null) {
            response.getWriter().print(String.join(",", tokenService.findUnexpiredHashes()));
        }
        else {
            response.getWriter().print(tokenService.countUnexpired());
        }
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) {
        var ageRotated = request.getParameter(AGE_ROTATED);

        if (ageRotated != null) {
            tokenService.ageRotated(Duration.parse(ageRotated));
        }
        else {
            tokenService.expireAll();
        }
    }

}
