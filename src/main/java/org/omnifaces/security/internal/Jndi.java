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

import java.util.Optional;
import java.util.logging.Logger;

import javax.naming.InitialContext;
import javax.naming.NamingException;

/**
 * Looks up what the server offers by its JNDI name.
 */
final class Jndi {

    private static final Logger logger = Logger.getLogger(Jndi.class.getName());

    private Jndi() {
        throw new AssertionError();
    }

    /**
     * Returns the object with the given JNDI name, or empty when the server does not offer it, also because its type is missing.
     */
    static Optional<Object> find(String name) {
        try {
            var context = new InitialContext();

            try {
                return Optional.ofNullable(context.lookup(name));
            }
            finally {
                context.close();
            }
        }
        catch (NamingException | RuntimeException | LinkageError e) {
            logger.log(FINE, e, () -> "No " + name + ".");
            return Optional.empty();
        }
    }

}
