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
package org.omnifaces.security.test.refreshloginonuserchange;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Named;

/**
 * Holds the values of {@code preventPrivatePageCaching} and {@code staticResourcePaths}, so that a test can change them.
 */
@Named
@ApplicationScoped
public class Caching {

    static final String FACES_RESOURCES = "/jakarta.faces.resource/*";

    private volatile boolean prevented = true;
    private volatile String staticPath = FACES_RESOURCES;

    public boolean isPrevented() {
        return prevented;
    }

    public void setPrevented(boolean prevented) {
        this.prevented = prevented;
    }

    public String getStaticPath() {
        return staticPath;
    }

    public void setStaticPath(String staticPath) {
        this.staticPath = staticPath;
    }

}
