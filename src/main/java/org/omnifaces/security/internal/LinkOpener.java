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

import jakarta.enterprise.inject.spi.CDI;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityAuthenticator;

/**
 * Handles a request which opens a link with a token, see {@link TokenLinks#kindOf(HttpServletRequest)}. It keeps the token out of the {@code Referer} of other
 * sites, and forbids any page, also of the application, to show the page in a frame, so that its button cannot be clicked through a disguise. With a direct
 * magic link and a valid token, it logs in by {@link SecurityAuthenticator#loginByMagicLinkAndRedirect(String)}. With an invalid token, the page renders, and a
 * caller who is logged in stays logged in, unless the same link is used up at the same time. {@link CurrentExchange} calls it on every request, before the
 * declared filters, so it runs also when the caller is logged in already.
 */
final class LinkOpener {

    private static final String REFERRER_POLICY = "Referrer-Policy";
    private static final String NO_REFERRER = "no-referrer";
    private static final String CONTENT_SECURITY_POLICY = "Content-Security-Policy";
    private static final String NO_FRAME_ANCESTORS = "frame-ancestors 'none'";
    private static final String X_FRAME_OPTIONS = "X-Frame-Options";
    private static final String DENY = "DENY";
    private static final String CACHE_CONTROL = "Cache-Control";
    private static final String NO_STORE = "no-store";

    private LinkOpener() {
        throw new AssertionError();
    }

    /**
     * Handles the given request when it opens a link with a token, and returns whether the response is handled.
     *
     * @param request The request.
     * @param response The response.
     * @return Whether the response is handled: logged in by a direct magic link, and redirected.
     * @throws IOException When the redirect fails.
     */
    static boolean open(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var kind = TokenLinks.kindOf(request);

        if (kind.isEmpty()) {
            return false;
        }

        response.setHeader(REFERRER_POLICY, NO_REFERRER);
        response.addHeader(CONTENT_SECURITY_POLICY, NO_FRAME_ANCESTORS);
        response.setHeader(X_FRAME_OPTIONS, DENY);
        response.setHeader(CACHE_CONTROL, NO_STORE);

        var settings = SecuritySettings.of(request.getServletContext());

        if (kind.get() != LinkKind.MAGIC_LINK || !settings.isMagicLinkDirect()) {
            return false;
        }

        var token = request.getParameter(settings.getTokenParameter());
        var cdi = CDI.current();
        return cdi.select(TokenLinks.class).get().find(LinkKind.MAGIC_LINK, token).filter(user -> !UnverifiedLogin.refuses(request, user)).isPresent()
            && cdi.select(SecurityAuthenticator.class).get().loginByMagicLinkAndRedirect(token);
    }

}
