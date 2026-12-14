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

import java.util.ArrayList;
import java.util.List;

import jakarta.el.ELContext;
import jakarta.el.ELResolver;
import jakarta.enterprise.context.spi.CreationalContext;
import jakarta.enterprise.inject.spi.BeanManager;
import jakarta.servlet.http.HttpServletRequest;

/**
 * Resolves the top-level identifiers of an EL expression to the CDI beans of the application with that {@code @Named} name. Only reads. It destroys the
 * {@code @Dependent} beans it created on {@link #release()}. The identifier {@code request} resolves to the current {@link HttpServletRequest}, as in Faces:
 * the {@code request} bean of Faces works only within a Faces request.
 * <p>
 * CDI 4.1 offers its own EL resolver only by {@code ELAwareBeanManager}, which OpenWebBeans, e.g. on TomEE, does not implement; and
 * {@code BeanManager#getELResolver()} is deprecated for removal. This resolver needs no more than {@code getBeans}, {@code resolve} and {@code getReference}.
 */
final class NamedBeanELResolver extends ELResolver {

    private static final String REQUEST = "request";

    private final BeanManager beanManager;
    private final List<CreationalContext<?>> creationalContexts = new ArrayList<>();

    NamedBeanELResolver(BeanManager beanManager) {
        this.beanManager = beanManager;
    }

    @Override
    public Object getValue(ELContext context, Object base, Object property) {
        if (base != null || !(property instanceof String name)) {
            return null;
        }

        var request = REQUEST.equals(name);
        var beans = request ? beanManager.getBeans(HttpServletRequest.class) : beanManager.getBeans(name);

        if (beans.isEmpty()) {
            return null;
        }

        var bean = beanManager.resolve(beans);
        var creationalContext = beanManager.createCreationalContext(bean);
        creationalContexts.add(creationalContext);
        context.setPropertyResolved(true);
        return beanManager.getReference(bean, request ? HttpServletRequest.class : Object.class, creationalContext);
    }

    @Override
    public Class<?> getType(ELContext context, Object base, Object property) {
        return null;
    }

    @Override
    public void setValue(ELContext context, Object base, Object property, Object value) {
        // Configuration only reads.
    }

    @Override
    public boolean isReadOnly(ELContext context, Object base, Object property) {
        return true;
    }

    @Override
    public Class<?> getCommonPropertyType(ELContext context, Object base) {
        return base == null ? String.class : null;
    }

    /**
     * Destroys the {@code @Dependent} beans which this resolver created.
     */
    void release() {
        creationalContexts.forEach(CreationalContext::release);
        creationalContexts.clear();
    }

}
