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

import static java.util.logging.Level.FINE;

import java.lang.reflect.Proxy;
import java.util.logging.Logger;

import jakarta.faces.FactoryFinder;
import jakarta.faces.application.FacesMessage;
import jakarta.faces.context.FacesContext;
import jakarta.faces.event.PhaseEvent;
import jakarta.faces.event.PhaseId;
import jakarta.faces.event.PhaseListener;
import jakarta.faces.lifecycle.LifecycleFactory;
import jakarta.faces.webapp.FacesServlet;
import jakarta.servlet.Registration;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;

/**
 * Shows how a login by a provider ended on the next Faces page, as global messages: the callback of the provider is no Faces request. Only to be loaded when
 * {@link Expression#FACES_AVAILABLE}.
 */
final class ProviderMessages {

    private static final Logger logger = Logger.getLogger(ProviderMessages.class.getName());

    private ProviderMessages() {
        throw new AssertionError();
    }

    /**
     * Registers the phase listener which shows the messages. Call it after the context listeners ran: one of them starts Faces. It is registered by code and is
     * a proxy, because a Faces descriptor or a class which implements a Faces type in this JAR can make the server start Faces in an application without it. In
     * such an application it does nothing: looking for Faces there makes Mojarra log errors.
     */
    static void register(ServletContext context) {
        if (!hasFacesServlet(context)) {
            return;
        }

        try {
            var lifecycles = (LifecycleFactory) FactoryFinder.getFactory(FactoryFinder.LIFECYCLE_FACTORY);
            lifecycles.getLifecycle(LifecycleFactory.DEFAULT_LIFECYCLE).addPhaseListener(createListener());
        }
        catch (RuntimeException e) {
            logger.log(FINE, e, () -> "Faces is not active in " + context.getContextPath() + ", so it shows no messages of providers.");
        }
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns whether the given application has a {@link FacesServlet}.
     */
    static boolean hasFacesServlet(ServletContext context) {
        return context.getServletRegistrations().values().stream().map(Registration::getClassName).anyMatch(FacesServlet.class.getName()::equals);
    }

    private static PhaseListener createListener() {
        return (PhaseListener) Proxy.newProxyInstance(
            PhaseListener.class.getClassLoader(), new Class<?>[] { PhaseListener.class }, (proxy, method, args) -> switch (method.getName()) {
                case "getPhaseId" -> PhaseId.RENDER_RESPONSE;
                case "beforePhase" -> {
                    show(((PhaseEvent) args[0]).getFacesContext());
                    yield null;
                }
                case "equals" -> proxy == args[0];
                case "hashCode" -> System.identityHashCode(proxy);
                case "toString" -> ProviderMessages.class.getName();
                default -> null;
            }
        );
    }

    private static void show(FacesContext context) {
        if (context.getPartialViewContext().isPartialRequest() || !(context.getExternalContext().getRequest() instanceof HttpServletRequest request)) {
            return;
        }

        ProviderOutcome.consume(request).ifPresent(status -> {
            var severity = ActionMessage.isError(status) ? FacesMessage.SEVERITY_ERROR : FacesMessage.SEVERITY_INFO;
            var settings = SecuritySettings.of(request.getServletContext());
            ActionMessage.textsOf(status).forEach(text -> context.addMessage(null, new FacesMessage(severity, settings.getMessage(text), null)));
        });
    }

}
