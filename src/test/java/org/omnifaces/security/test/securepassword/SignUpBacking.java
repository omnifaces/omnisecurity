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

import jakarta.enterprise.context.RequestScoped;
import jakarta.faces.application.FacesMessage;
import jakarta.faces.context.FacesContext;
import jakarta.inject.Named;

/**
 * The backing bean of the sign-up page. It holds the {@link SignUpForm} as a plain object, which {@code <o:validateBean>} copies: a copy of a CDI bean is a
 * copy of its proxy on TomEE, whose getters then fail.
 */
@Named
@RequestScoped
public class SignUpBacking {

    private final SignUpForm form = new SignUpForm();

    public void signUp() {
        FacesContext.getCurrentInstance().addMessage(null, new FacesMessage(PasswordForm.ACCEPTED));
    }

    public SignUpForm getForm() {
        return form;
    }

}
