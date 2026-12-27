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
package org.omnifaces.security.test.emailchange;

import java.net.URI;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import jakarta.enterprise.context.ApplicationScoped;

import org.omnifaces.security.SecurityMailer;
import org.omnifaces.security.test.app.User;

@ApplicationScoped
public class TestMailer implements SecurityMailer<User> {

    static final String NOTICE = "notice:";
    static final String UNDONE = NOTICE + "undone";

    private final Map<String, URI> links = new ConcurrentHashMap<>();

    @Override
    public void sendEmailVerification(User user, URI link) {
        links.put(user.getEmail(), link);
    }

    @Override
    public void sendPasswordReset(User user, URI link) {
        links.put(user.getEmail(), link);
    }

    @Override
    public void sendMagicLink(User user, URI link) {
        links.put(user.getEmail(), link);
    }

    @Override
    public void sendEmailChange(User user, String newEmail, URI link) {
        links.put(newEmail, link);
    }

    /**
     * Mails the new email as a URI, after {@link #NOTICE}.
     */
    @Override
    public void sendEmailChangeNotice(User user, String newEmail) {
        links.put(user.getEmail(), URI.create(NOTICE + newEmail));
    }

    @Override
    public void sendEmailChangeUndo(User user, String oldEmail, URI link) {
        links.put(oldEmail, link);
    }

    @Override
    public void sendEmailChangeUndoNotice(User user, String undoneEmail) {
        links.put(undoneEmail, URI.create(UNDONE));
    }

    /**
     * Returns and forgets the last link or notice mailed to the given email.
     */
    public URI take(String email) {
        return links.remove(email);
    }

}
