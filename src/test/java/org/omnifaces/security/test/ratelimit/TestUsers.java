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
package org.omnifaces.security.test.ratelimit;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.context.Initialized;
import jakarta.enterprise.event.Observes;

import org.omnifaces.security.SecurityPasswords;
import org.omnifaces.security.test.app.UserService;

/**
 * Creates the users of the tests at startup: one per test, so that the limits per email of one test leave the others alone.
 */
@ApplicationScoped
public class TestUsers {

    public static final String PASSWORD = "secret";
    public static final String WRONG_PASSWORD = "wrong";
    public static final String ANN = "ann@example.com";
    public static final String RIA = "ria@example.com";
    public static final String BEN = "ben@example.com";
    public static final String CID = "cid@example.com";
    public static final String DAN = "dan@example.com";
    public static final String EVE = "eve@example.com";
    public static final String FAY = "fay@example.com";
    public static final String GUS = "gus@example.com";
    public static final String HAL = "hal@example.com";
    public static final String IVY = "ivy@example.com";
    public static final String JAY = "jay@example.com";
    public static final String KIM = "kim@example.com";
    public static final String LEO = "leo@example.com";
    public static final String MIA = "mia@example.com";
    public static final String NED = "ned@example.com";
    public static final String OLA = "ola@example.com";
    public static final String SAM = "sam@example.com";

    void create(@Observes @Initialized(ApplicationScoped.class) Object event, UserService userService, SecurityPasswords passwords) {
        for (var email : new String[] { ANN, BEN, CID, DAN, EVE, FAY, GUS, HAL, IVY, JAY, KIM, LEO, MIA, NED, OLA, RIA, SAM }) {
            userService.create(email, passwords.hash(PASSWORD));
        }
    }

}
