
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

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpFilter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * A declared filter which handles a request with the parameter {@link #PARAMETER} itself, as a framework deployed as filter does, and continues the chain for
 * another request.
 */
public class FrameworkFilter extends HttpFilter {

    private static final long serialVersionUID = 1L;

    /** The name of the request parameter which makes this filter handle the request. */
    public static final String PARAMETER = "framework";

    @Override
    protected void doFilter(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws IOException, ServletException {
        if (request.getParameter(PARAMETER) == null) {
            chain.doFilter(request, response);
        }
        else {
            response.getWriter().print(PARAMETER);
        }
    }

}
