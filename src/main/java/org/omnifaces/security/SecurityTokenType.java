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
 * The type of a {@link SecurityToken}. A lookup names the type it accepts, so a token of another type is never accepted.
 */
public enum SecurityTokenType {

    /** Logs in again after the session expired, see {@link SecurityConfig#rememberMeMaxAge()}. Lives long and is used many times. */
    REMEMBER_ME,

    /** Logs in once by a link, see {@link SecurityAuthenticator#createMagicLink(String)}. Lives short and is deleted on use. */
    MAGIC_LINK;

}
