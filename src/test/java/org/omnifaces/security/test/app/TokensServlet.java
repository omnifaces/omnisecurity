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

import org.omnifaces.security.SecurityTokenType;

/**
 * Prints the number of unexpired tokens; of all tokens with parameter {@code all}; the hashes of the unexpired tokens with parameter {@code hashes}; when the
 * token with the hash of parameter {@code expires} expires. Expires them all on POST; with parameter {@code ageRotated} or {@code ageRememberMe}, a
 * {@link Duration}, it moves the expiry of the rotated tokens or of the remember me tokens back by it instead.
 */
@WebServlet("/tokens")
public class TokensServlet extends HttpServlet {

    public static final String ALL = "all";
    public static final String HASHES = "hashes";
    public static final String EXPIRES = "expires";
    public static final String AGE_ROTATED = "ageRotated";
    public static final String AGE_REMEMBER_ME = "ageRememberMe";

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
        else if (request.getParameter(EXPIRES) != null) {
            response.getWriter().print(tokenService.findExpires(request.getParameter(EXPIRES)));
        }
        else {
            response.getWriter().print(tokenService.countUnexpired());
        }
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) {
        if (request.getParameter(AGE_ROTATED) != null) {
            tokenService.age(SecurityTokenType.REMEMBER_ME_ROTATED, Duration.parse(request.getParameter(AGE_ROTATED)));
        }
        else if (request.getParameter(AGE_REMEMBER_ME) != null) {
            tokenService.age(SecurityTokenType.REMEMBER_ME, Duration.parse(request.getParameter(AGE_REMEMBER_ME)));
        }
        else {
            tokenService.expireAll();
        }
    }

}
