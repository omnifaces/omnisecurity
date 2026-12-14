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

import static org.junit.jupiter.api.Assertions.assertEquals;

import javax.xml.parsers.DocumentBuilderFactory;

import org.junit.jupiter.api.Test;

/**
 * The {@code web-fragment.xml} of OmniSecurity is {@code distributable}: the Servlet spec makes an application distributable only when all its fragments are.
 * So each session attribute of OmniSecurity must be {@code Serializable}.
 */
class WebFragmentTest {

    @Test
    void webFragmentIsDistributable() throws Exception {
        try (var input = SecurityInitializer.class.getResourceAsStream("/META-INF/web-fragment.xml")) {
            var document = DocumentBuilderFactory.newDefaultInstance().newDocumentBuilder().parse(input);
            assertEquals(1, document.getElementsByTagName("distributable").getLength());
        }
    }

}
