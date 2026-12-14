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
package org.omnifaces.security.internal;

import java.io.IOException;

import jakarta.faces.context.FacesContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Redirects a request, also a Faces ajax request. Faces JavaScript cannot follow an HTTP redirect. It needs a partial response which tells where to go. Within
 * a Faces request, Faces redirects and completes its response, so a Faces action can redirect here. Its Faces types are only used when
 * {@link Expression#FACES_AVAILABLE}, so it loads without Faces too.
 */
public final class Redirects {

    private static final String FACES_REQUEST = "Faces-Request";
    private static final String PARTIAL_AJAX = "partial/ajax";
    private static final String PARTIAL_REDIRECT = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><partial-response><redirect url=\"%s\"/></partial-response>";

    private Redirects() {
        throw new AssertionError();
    }

    /**
     * Returns whether the given request is a Faces ajax request.
     *
     * @param request The request.
     * @return Whether the given request is a Faces ajax request.
     */
    public static boolean isAjax(HttpServletRequest request) {
        return PARTIAL_AJAX.equals(request.getHeader(FACES_REQUEST));
    }

    /**
     * Redirects a Faces ajax request to the given URL by a partial response, and commits it.
     *
     * @param response The current response.
     * @param url The URL to redirect to.
     * @throws IOException When the redirect fails.
     */
    public static void sendPartialRedirect(HttpServletResponse response, String url) throws IOException {
        response.setContentType("text/xml");
        response.setCharacterEncoding("UTF-8");
        response.getWriter().print(partialRedirect(url));
        response.flushBuffer();
    }

    /**
     * Redirects to the given URL: within a Faces request by Faces, else by a partial response when the request is a Faces ajax request, else by status 302.
     *
     * @param request The current request.
     * @param response The current response.
     * @param url The URL to redirect to.
     * @throws IOException When the redirect fails.
     */
    public static void redirect(HttpServletRequest request, HttpServletResponse response, String url) throws IOException {
        if (Expression.FACES_AVAILABLE && redirectByFaces(url)) {
            return;
        }

        if (isAjax(request)) {
            sendPartialRedirect(response, url);
        }
        else {
            response.sendRedirect(url);
        }
    }

    /**
     * Completes the response of the Faces request of the current thread, if any, so that Faces renders nothing: for a response which is written already.
     */
    public static void completeFacesResponse() {
        if (Expression.FACES_AVAILABLE) {
            var context = FacesContext.getCurrentInstance();

            if (context != null) {
                context.responseComplete();
            }
        }
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Redirects by the Faces request of the current thread, if any, which also completes the Faces response. Returns whether there is one.
     */
    private static boolean redirectByFaces(String url) throws IOException {
        var context = FacesContext.getCurrentInstance();

        if (context == null) {
            return false;
        }

        context.getExternalContext().redirect(url);
        return true;
    }

    /**
     * Returns the partial response which redirects a Faces ajax request to the given URL.
     */
    static String partialRedirect(String url) {
        return PARTIAL_REDIRECT.formatted(url.replace("&", "&amp;").replace("\"", "&quot;").replace("<", "&lt;"));
    }

}
