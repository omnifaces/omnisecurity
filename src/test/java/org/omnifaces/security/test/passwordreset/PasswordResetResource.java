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
package org.omnifaces.security.test.passwordreset;

import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.validation.constraints.NotNull;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.FormParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.Response.Status;

import org.omnifaces.security.SecurePassword;
import org.omnifaces.security.SecurityAuthenticator;

/**
 * Sets a new password over Jakarta REST, with the token of the link in the query string.
 */
@Path("")
@RequestScoped
@Consumes(MediaType.APPLICATION_FORM_URLENCODED)
public class PasswordResetResource {

    @Inject
    private SecurityAuthenticator authenticator;

    @POST
    @Path("reset-password")
    public Response reset(@QueryParam("token") String token, @FormParam("password") @NotNull @SecurePassword String password) {
        return authenticator.resetPassword(token, password) ? Response.noContent().build() : Response.status(Status.BAD_REQUEST).build();
    }

}
