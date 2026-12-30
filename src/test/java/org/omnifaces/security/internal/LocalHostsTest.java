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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

class LocalHostsTest {

    @Test
    void localHostsAreLocal() {
        for (var host : List.of(
            "localhost", "LOCALHOST", "app.localhost", "machine.local", "127.0.0.1", "10.0.0.1", "192.168.1.10", "172.16.0.1", "172.31.255.255", "100.64.0.1",
            "100.127.0.1", "169.254.1.1", "[::1]", "::1", "[fe80::1]", "[fd12::1]", "localhost.", "0:0:0:0:0:0:0:1"
        )) {
            assertTrue(LocalHosts.isLocal(host), host);
        }
    }

    @Test
    void onlyHostsOfMachineItselfAreLoopback() {
        for (var host : List.of("localhost", "LOCALHOST", "localhost.", "app.localhost", "127.0.0.1", "127.1.2.3", "[::1]", "::1", "0:0:0:0:0:0:0:1")) {
            assertTrue(LocalHosts.isLoopback(host), host);
        }

        for (var host : List.of(
            "machine.local", "10.0.0.1", "192.168.1.10", "169.254.1.1", "[fe80::1]", "[fd12::1]", "example.com", "localhost.example.com",
            "127.0.0.1.example.com", "127.0.0.256"
        )) {
            assertFalse(LocalHosts.isLoopback(host), host);
        }
    }

    @Test
    void publicHostsAreNotLocal() {
        for (var host : List.of(
            "example.com", "10.0.0.1.example.com", "10.example.com", "010.0.0.1", "8.8.8.8", "172.15.0.1", "172.32.0.1", "100.63.0.1", "100.128.0.1",
            "192.169.0.1", "1.2.3", "256.0.0.1", "[2001:db8::1]", "localhost.example.com", "[::12]", "fcbarcelona.com", "fe80.example.com", "[fc::1]",
            "[fd:1::]", "[fe8::1]"
        )) {
            assertFalse(LocalHosts.isLocal(host), host);
        }
    }

}
