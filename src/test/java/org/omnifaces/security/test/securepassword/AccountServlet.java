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
package org.omnifaces.security.test.securepassword;

import java.io.IOException;
import java.net.URI;
import java.util.stream.Collectors;

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.ValidationException;
import jakarta.validation.Validator;

import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.internal.LinkKind;
import org.omnifaces.security.internal.TokenLinks;

/**
 * Logs in, creates password reset links, and validates forms by the {@link Validator} of the container: {@code /validate} a {@link PasswordForm},
 * {@code /signup} a {@link SignUpForm}, {@code /broken} a {@link NoPasswordForm}. A validation prints its violations as {@code property=message}, sorted and
 * separated by {@code |}, or the simple name of the exception.
 */
@WebServlet({ "/login", "/link", "/validate", "/signup", "/broken" })
public class AccountServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    @Inject
    private SecurityAuthenticator authenticator;

    @Inject
    private TokenLinks tokenLinks;

    @Inject
    private Validator validator;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var email = request.getParameter("email");
        var password = request.getParameter("password");
        var writer = response.getWriter();

        switch (request.getServletPath()) {
            case "/login" -> writer.print(authenticator.login(email, password).name());
            case "/link" -> writer.print(tokenLinks.create(LinkKind.PASSWORD_RESET, email).map(URI::toString).orElse(""));
            case "/validate" -> {
                var form = new PasswordForm();
                form.setPassword(password);
                writer.print(validate(form));
            }
            case "/signup" -> {
                var form = new SignUpForm();
                form.setEmail(email);
                form.setName(request.getParameter("name"));
                form.setPassword(password);
                writer.print(validate(form));
            }
            default -> writer.print(validate(new NoPasswordForm()));
        }
    }

    private String validate(Object form) {
        try {
            return validator.validate(form).stream().map(AccountServlet::format).sorted().collect(Collectors.joining("|"));
        }
        catch (ValidationException e) {
            return e.getClass().getSimpleName();
        }
    }

    private static String format(ConstraintViolation<?> violation) {
        return violation.getPropertyPath() + "=" + violation.getMessage();
    }

}
