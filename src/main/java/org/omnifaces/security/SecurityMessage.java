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
package org.omnifaces.security;

/**
 * Tells the user how an action of {@link SecurityAuthenticator} ended, see {@link SecurityAuthenticator#getLastMessage()}.
 */
public final class SecurityMessage {

    private final String text;
    private final boolean error;

    /**
     * Creates the message.
     *
     * @param text The text.
     * @param error Whether the action failed.
     */
    public SecurityMessage(String text, boolean error) {
        this.text = text;
        this.error = error;
    }

    /**
     * Returns the text, as configured by {@link SecurityMessages}. Escape it as any other text when it goes into HTML.
     *
     * @return The text.
     */
    public String getText() {
        return text;
    }

    /**
     * Returns whether the action failed.
     *
     * @return Whether the action failed.
     */
    public boolean isError() {
        return error;
    }

}
