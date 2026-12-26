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
package org.omnifaces.security.test.handler;

import static jakarta.interceptor.Interceptor.Priority.APPLICATION;

import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Alternative;
import jakarta.inject.Inject;
import jakarta.security.enterprise.AuthenticationException;
import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.security.enterprise.authentication.mechanism.http.HttpAuthenticationMechanismHandler;
import jakarta.security.enterprise.authentication.mechanism.http.HttpMessageContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.internal.LinkCredential;
import org.omnifaces.security.internal.LocalAuthenticationMechanism;
import org.omnifaces.security.internal.TokenLinks;

@Alternative
@Priority(APPLICATION)
@ApplicationScoped
public class TestHandler implements HttpAuthenticationMechanismHandler {

    static final String INVOKED = "invoked";

    @Inject
    private TestMechanism mechanism;

    @Inject
    private LocalAuthenticationMechanism localMechanism;

    @Inject
    private TokenLinks tokenLinks;

    @Override
    public AuthenticationStatus validateRequest(HttpServletRequest request, HttpServletResponse response, HttpMessageContext context)
        throws AuthenticationException
    {
        request.setAttribute(TestHandler.class.getName(), INVOKED);

        if (context.getAuthParameters().getCredential() instanceof LinkCredential link && mustHaveMfa(link)) {
            localMechanism.validateRequest(request, response, context);
        }

        return mechanism.validateRequest(request, response, context);
    }

    /**
     * Returns whether OmniSecurity holds back the login by the given link, so that the test mechanism can write the response after it.
     */
    private boolean mustHaveMfa(LinkCredential link) {
        return tokenLinks.find(link.kind(), link.token()).filter(SecurityUser::isMfaRequired).isPresent();
    }

}
