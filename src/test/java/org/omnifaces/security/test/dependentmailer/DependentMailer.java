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
package org.omnifaces.security.test.dependentmailer;

import java.net.URI;
import java.util.concurrent.CountDownLatch;

import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.Dependent;

import org.omnifaces.security.SecurityLoginChange;
import org.omnifaces.security.SecurityMailer;
import org.omnifaces.security.test.app.User;

@Dependent
public class DependentMailer implements SecurityMailer<User> {

    static final CountDownLatch DESTROYED = new CountDownLatch(1);

    @Override
    public void sendEmailVerification(User user, URI link) {
        // Nothing to send: the test is about the lifecycle of the mailer.
    }

    @Override
    public void sendPasswordReset(User user, URI link) {
        // Nothing to send: the test is about the lifecycle of the mailer.
    }

    @Override
    public void sendLoginChangeNotice(User user, SecurityLoginChange change) {
        // Not under test here.
    }

    @Override
    public void sendMagicLink(User user, URI link) {
        // Nothing to send: the test is about the lifecycle of the mailer.
    }

    @PreDestroy
    void destroy() {
        DESTROYED.countDown();
    }

}
