# Links and notices by mail

[← Back to README](../README.md#documentation)

- [Links by mail](#links-by-mail)
- [Email verification](#email-verification)
  - [Automatic login by the verification link](#automatic-login-by-the-verification-link)
- [Password reset](#password-reset)
  - [What a password reset does](#what-a-password-reset-does)
  - [Automatic login by the password reset](#automatic-login-by-the-password-reset)
- [Email change](#email-change)
  - [Undo an email change](#undo-an-email-change)
- [Magic link](#magic-link)
  - [Automatic login by the magic link](#automatic-login-by-the-magic-link)
- [Notice of a changed login](#notice-of-a-changed-login)

## Links by mail

Email verification, password reset, email change, magic links and [account deletion](account-deletion.md) are links with a one-time token, which OmniSecurity mails to the user.
Configure the absolute URL of your application by `@SecurityConfig(baseURL)`; without it, no link can be sent, and OmniSecurity will log a warning when your application starts.
OmniSecurity builds the links from `baseURL`, never from the request URI.
Use `https` in production, because a link proves control of the email, and a magic link logs in; `http` on a host which is not local will log a warning.
Configuring `baseURL` also lets OmniSecurity refuse WebSocket handshakes from another site, and posts from there by an old browser, see also [Cross-site requests](cross-site-requests.md).

```java
@SecurityConfig(…, baseURL = "https://example.com")
public class YourApplicationConfig {
}
```

Sending links needs two CDI beans in your application:

- a [`SecurityTokenStore`](../src/main/java/org/omnifaces/security/SecurityTokenStore.java) implementation, which stores the hash of each token; its javadoc shows the recommended Jakarta Persistence based implementation
- a [`SecurityMailer`](../src/main/java/org/omnifaces/security/SecurityMailer.java) implementation, which mails the links and the [notices of a changed login](#notice-of-a-changed-login); its javadoc shows an example, and tells which methods you need only for magic links, [email changes](#email-change) and [account deletion](account-deletion.md)

When `baseURL` is set, your application does not start without a `SecurityTokenStore`.
There is one exception: a [login by a provider](providers.md) needs `baseURL` too, but no links.
So an application with `@SecurityConfig(oauthProviders)` and without a `SecurityMailer` starts without a `SecurityTokenStore`.

The `send...(email)` methods of the `#{security}` managed bean and of [`SecurityAuthenticator`](../src/main/java/org/omnifaces/security/SecurityAuthenticator.java) create and mail the link in the background, on the default `ManagedExecutorService`, so that the response time does not tell whether an email is registered.
The `#{security}` managed bean shows the same message whether the email is registered or not.
When creating or mailing fails, it will log a warning.
In the background there is no HTTP request, so `SecurityMailer`, `SecurityUserStore` and `SecurityTokenStore` may not be `@RequestScoped`, nor use a `@RequestScoped` bean.
Make them e.g. `@ApplicationScoped`.
The background work runs in a transaction of its own, which does not see a user who is not committed yet.
So call `signUp` and the `send...(email)` methods *outside* the transaction which stores the user, else no mail is sent.
Each call mails the user and replaces the earlier link of that kind, and counts for the [rate limits](rate-limits.md).

A link opens its page, by default the `@SecurityConfig(loginPage)`, except the links of an [email change](#email-change) and an [account deletion](account-deletion.md), whose pages have no default, with the token as request parameter `token`.
When the page has a request parameter `token` of its own, configure another name by `@SecurityConfig(tokenParameter)`, e.g. `code`, and read `param.code` on the page.
Configure the path on which the browser ends: with the extensionless URLs of [OmniFaces](https://omnifaces.org) that is e.g. `/reset`, not `/reset.xhtml`.
That page gets `Referrer-Policy: strict-origin` and `Cache-Control: no-store`, so the token does not leak to another site or stay in a cache.
It also forbids any page, also of your application itself, to show it in a frame, so that its button cannot be clicked through a disguise.
A link works only once, and stops working once the email of the user changes.
Only the link which [undoes an email change](#undo-an-email-change) works after that change, until the email changes again.

The page of a link needs the token on every submit, so the samples have it as a hidden input: `<h:form>` posts to the page without its query string.
With [OmniFaces](https://omnifaces.org), use `<o:form>` and leave the hidden input out: it posts to the URL with the token.

## Email verification

By default, a user cannot log in until the email is verified, see `isEmailVerified()` of `SecurityUser`.
That holds for every login: by password, magic link, provider, your own check and remember me.
So nobody can use an account with the email of another person.

You can turn it off with `@SecurityConfig(emailVerificationRequired = "false")`.
That is discouraged: anybody can then sign up with the email of another person, and use the account in the name of that person.
Your application then decides what such a user may do, by `isEmailVerified()` of the `SecurityUser`.
Only [turning MFA on](mfa.md#turn-mfa-on-and-off) still needs `true` from `isEmailVerified()`.

[Sign-up](sign-up.md) sends the link, and `sendEmailVerification(email)` sends a new one.
It sends nothing for an unknown email, or one which is verified already.
The link works for one day by default: configure it by `@SecurityConfig(emailVerificationMaxAge)`, from one minute to seven days.

The link opens the page of `@SecurityConfig(emailVerificationPage)`, by default the `@SecurityConfig(loginPage)`.
Configure a page of its own, e.g. `/verify.xhtml`, when the login page also handles another kind of link.
On that page:

- Show whose email the link verifies, by `getEmailVerificationUser(token)`, which does not use the link up.
- Ask only whoever signed up to verify, e.g. "Did you sign up? Then verify your email. Else ignore this link."
  Someone else may have signed up with that email.
- Verify by a button, which calls `verifyEmail(token)`.
  A mail scanner which opens the link then does not use it up.

The user then logs in as usual: the link itself neither logs in nor logs out.

<details open>
<summary><b>Faces</b></summary>

This form lets the user ask for a new link.
It shows `@SecurityMessages(emailVerificationSent)`, whether the email is registered or not, or `@SecurityMessages(tooManyAttempts)` when there are too many attempts, see also [Rate limits](rate-limits.md).

```xml
<h:form>
    <h:inputText id="email" value="#{yourSignUpBacking.form.email}" />
    <h:commandButton value="Send verification link" action="#{security.sendEmailVerification(yourSignUpBacking.form.email)}">
        <f:ajax execute="@form" render=":messages" />
    </h:commandButton>
</h:form>
<h:messages id="messages" />
```

The `@SecurityConfig(emailVerificationPage)` needs to have a button which verifies.
`getEmailVerificationUser(token)` of the `#{security}` managed bean returns `null` when the link is used or expired.
On success, `verifyEmail(token)` of the `#{security}` managed bean redirects to the `@SecurityConfig(loginPage)`, or, when the caller is logged in, to the page which needed login, else the `@SecurityConfig(landingPage)`, and shows `@SecurityMessages(emailVerified)` there.
The button also updates the `<h:panelGroup>` around the form, so that the page tells when the link was used up in the meantime.

```xml
<c:set var="verificationUser" value="#{security.getEmailVerificationUser(param.token)}" scope="request" />
<h:panelGroup id="link" layout="block">
    <c:if test="#{not empty param.token and empty verificationUser}">
        <p>This verification link is used or expired.</p>
    </c:if>
    <c:if test="#{not empty verificationUser}">
        <h:form>
            <p>Did you sign up with #{verificationUser.email}? Then verify your email. Else ignore this link.</p>
            <input type="hidden" name="token" value="#{param.token}" />
            <h:commandButton value="Verify" action="#{security.verifyEmail(param.token)}">
                <f:ajax execute="@form" render=":link :messages" />
            </h:commandButton>
        </h:form>
    </c:if>
</h:panelGroup>
<h:messages id="messages" />
```

A login by a user whose email is not verified shows `@SecurityMessages(emailNotVerified)` instead of `@SecurityMessages(loginFailed)`.
It does so only when the password matches, so it tells nothing to whoever does not know the password.

</details>

<details>
<summary><b>Servlet</b></summary>

This servlet sends a new link.
The message is the same whether the email is registered or not, unless a rate limit refuses it.

```java
@WebServlet("/send-verification")
public class YourSendVerificationServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        request.setAttribute("message", authenticator.getLastMessage().orElse(null));
        request.getRequestDispatcher("/WEB-INF/send-verification.jsp").forward(request, response);
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        var email = request.getParameter("email");
        authenticator.sendEmailVerification(email);
        doGet(request, response);
    }
}
```

This servlet is the page of the link, by `@SecurityConfig(emailVerificationPage = "/verify")`.
`getEmailVerificationUser(token)` returns an empty `Optional` when the link is used or expired, and `verifyEmail(token)` returns whether it verified the email.
Its JSP sends the token back by a hidden input, which escapes it: `<input type="hidden" name="token" value="${fn:escapeXml(param.token)}" />`.

```java
@WebServlet("/verify")
public class YourVerifyServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        var token = request.getParameter("token");
        request.setAttribute("user", authenticator.getEmailVerificationUser(token).orElse(null));
        request.setAttribute("message", authenticator.getLastMessage().orElse(null));
        request.getRequestDispatcher("/WEB-INF/verify.jsp").forward(request, response);
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        var token = request.getParameter("token");

        if (authenticator.verifyEmail(token)) {
            response.sendRedirect(request.getContextPath() + "/login");
        }
        else {
            doGet(request, response);
        }
    }
}
```

`loginAndRedirect` returns `false` for a user whose email is not verified, as for a wrong password.
`getLastMessage()` and `isEmailNotVerified()` then tell them apart; the latter returns `true` only when the password matches.

</details>

<details>
<summary><b>REST</b></summary>

A script in the page of the link posts the token to the endpoint.

```java
@Path("")
@RequestScoped
@Consumes(MediaType.APPLICATION_FORM_URLENCODED)
public class YourEmailVerificationResource {

    @Inject
    private SecurityAuthenticator authenticator;

    @POST
    @Path("send-verification")
    public Response send(@FormParam("email") String email) {
        return authenticator.sendEmailVerification(email)
            ? Response.accepted().build()
            : Response.status(Status.TOO_MANY_REQUESTS).build();
    }

    @POST
    @Path("verify")
    public Response verify(@FormParam("token") String token) {
        return authenticator.verifyEmail(token)
            ? Response.noContent().build()
            : Response.status(Status.BAD_REQUEST).build();
    }
}
```

`login` returns `SEND_FAILURE` for a user whose email is not verified, as for a wrong password.
`isEmailNotVerified()` then tells them apart, and returns `true` only when the password matches.

</details>

### Automatic login by the verification link

With `@SecurityConfig(emailVerificationAutoLogin = "true")`, verifying the email also logs in, without asking for the password.
That is discouraged, for two reasons:

- Whoever signed up with the email of another person knows the password, and that person would be logged in to that account.
- The login skips the login form, with any second factor which your application added there itself.

The [MFA](mfa.md) of OmniSecurity is not affected: a user who has it turned on still needs to enter the code, see also [Ask for the MFA code](mfa.md#ask-for-the-mfa-code).

## Password reset

A password reset link lets a user who forgot the password set a new one.
Send it by `sendPasswordReset(email)`.
It sends nothing for an unknown email, but does mail a user whose email is not verified: that is how such a user recovers.
The link works for one hour by default: configure it by `@SecurityConfig(passwordResetMaxAge)`, from one minute to one day.

The link opens the page of `@SecurityConfig(passwordResetPage)`, by default the `@SecurityConfig(loginPage)`.
Configure a page of its own, e.g. `/reset.xhtml`.
On that page:

- Show whose password the link resets, by `getPasswordResetUser(token)`, which does not use the link up.
- Let a form set the new password by `resetPassword(token, newPassword)`.
- Check the strength of the password in that form, e.g. by [`@SecurePassword`](passwords.md#password-strength).

The user then logs in with the new password, which also lets the browser offer to save it.

<details open>
<summary><b>Faces</b></summary>

This form sends the link.
It shows `@SecurityMessages(passwordResetSent)`, whether the email is registered or not, or `@SecurityMessages(tooManyAttempts)` when there are too many attempts, see also [Rate limits](rate-limits.md).

```xml
<h:form>
    <h:inputText id="email" value="#{yourForgotPasswordBacking.email}" />
    <h:commandButton value="Send password reset link" action="#{security.sendPasswordReset(yourForgotPasswordBacking.email)}">
        <f:ajax execute="@form" render=":messages" />
    </h:commandButton>
</h:form>
<h:messages id="messages" />
```

The page of the link has a form which sets the new password.
`getPasswordResetUser(token)` of the `#{security}` managed bean returns `null` when the link is used or expired.
On success, `resetPassword` of the `#{security}` managed bean redirects to the `@SecurityConfig(loginPage)`, or, when another user is logged in, to the page which needed login, else the `@SecurityConfig(landingPage)`, and shows `@SecurityMessages(passwordReset)` there.
The button also updates the `<h:panelGroup>` around the form, so that the page tells when the link was used up in the meantime.

```xml
<c:set var="resetUser" value="#{security.getPasswordResetUser(param.token)}" scope="request" />
<h:panelGroup id="link" layout="block">
    <c:if test="#{not empty param.token and empty resetUser}">
        <p>This password reset link is used or expired.</p>
    </c:if>
    <c:if test="#{not empty resetUser}">
        <h:form>
            <p>Set a new password for #{resetUser.email}.</p>
            <input type="hidden" name="token" value="#{param.token}" />
            <h:inputSecret id="password" value="#{yourResetPasswordBacking.password}" required="true" />
            <h:commandButton value="Reset" action="#{security.resetPassword(param.token, yourResetPasswordBacking.password)}">
                <f:ajax execute="@form" render=":link :messages" />
            </h:commandButton>
        </h:form>
    </c:if>
</h:panelGroup>
<h:messages id="messages" />
```

</details>

<details>
<summary><b>Servlet</b></summary>

This servlet sends the link.
The message is the same whether the email is registered or not, unless a rate limit refuses it.

```java
@WebServlet("/forgot-password")
public class YourForgotPasswordServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        request.setAttribute("message", authenticator.getLastMessage().orElse(null));
        request.getRequestDispatcher("/WEB-INF/forgot-password.jsp").forward(request, response);
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        var email = request.getParameter("email");
        authenticator.sendPasswordReset(email);
        doGet(request, response);
    }
}
```

This servlet is the page of the link, by `@SecurityConfig(passwordResetPage = "/reset-password")`.
`getPasswordResetUser(token)` returns an empty `Optional` when the link is used or expired, and `resetPassword(token, newPassword)` returns whether it reset the password.
Its JSP sends the token back by a hidden input, which escapes it: `<input type="hidden" name="token" value="${fn:escapeXml(param.token)}" />`.

```java
@WebServlet("/reset-password")
public class YourResetPasswordServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        var token = request.getParameter("token");
        request.setAttribute("user", authenticator.getPasswordResetUser(token).orElse(null));
        request.setAttribute("message", authenticator.getLastMessage().orElse(null));
        request.getRequestDispatcher("/WEB-INF/reset-password.jsp").forward(request, response);
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        var password = request.getParameter("password"); // Validate it first, see "Password strength".
        var token = request.getParameter("token");

        if (authenticator.resetPassword(token, password)) {
            response.sendRedirect(request.getContextPath() + "/login");
        }
        else {
            doGet(request, response);
        }
    }
}
```

</details>

<details>
<summary><b>REST</b></summary>

A script in the page of the link posts the new password to the endpoint, with the token in the query string: `/api/reset-password?token=…` when `/api` is the `@ApplicationPath`.
With the token in the form, some servers do not let [`@SecurePassword`](../src/main/java/org/omnifaces/security/SecurePassword.java) see it, so that it accepts the email of the user.

```java
@Path("")
@RequestScoped
@Consumes(MediaType.APPLICATION_FORM_URLENCODED)
public class YourPasswordResetResource {

    @Inject
    private SecurityAuthenticator authenticator;

    @POST
    @Path("forgot-password")
    public Response send(@FormParam("email") String email) {
        return authenticator.sendPasswordReset(email)
            ? Response.accepted().build()
            : Response.status(Status.TOO_MANY_REQUESTS).build();
    }

    @POST
    @Path("reset-password")
    public Response reset(@QueryParam("token") String token, @FormParam("password") @NotNull @SecurePassword String password) {
        return authenticator.resetPassword(token, password)
            ? Response.noContent().build()
            : Response.status(Status.BAD_REQUEST).build();
    }
}
```

</details>

### What a password reset does

The link proves that the user controls the email, so a reset takes the account back from anybody else:

- It stores the hash of the new password by `updatePasswordHash` of your `SecurityUserStore` implementation, and marks the email verified.
- It unblocks the password, when you [block it after too many failures](rate-limits.md#block-the-password-after-too-many-failures).
- It forgets every [remember me](remember-me.md) of the user, and deletes all its links, except the one which [undoes an email change](#undo-an-email-change).
- It unlinks every [login by a provider](providers.md), because whoever linked it need not be the one who controls the email.
  The user can link it again.
- It logs out a caller who is logged in as the user at once, and every other session of the user on its next request, see also [Logged-in sessions](sessions.md#logged-in-sessions).
- It mails the user a [notice](#notice-of-a-changed-login).

Your `Security*Store` implementations must commit by themselves, so do **not** call `resetPassword` of `SecurityAuthenticator` within a transaction.

### Automatic login by the password reset

By default, a reset does not log in, as the [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html) advises.
With `@SecurityConfig(passwordResetAutoLogin = "true")`, it does.
That is discouraged: the login skips the login form, with any second factor which your application added there itself, so whoever can read the mail could take over the account.

The [MFA](mfa.md) of OmniSecurity is not affected: a user who has it turned on still needs to enter the code, see also [Ask for the MFA code](mfa.md#ask-for-the-mfa-code).

## Email change

A logged-in user can change the email by `sendEmailChange(currentPassword, newEmail)` of `SecurityAuthenticator`.
OmniSecurity mails a link to the new email, see also [Links by mail](#links-by-mail).
The email changes only once the user opens that link and confirms it, so it is verified from the start.
Until then, the user logs in by the current email.
The link works for one hour by default: configure it by `@SecurityConfig(emailChangeMaxAge)`, from one minute to one day.

Right before the email changes, the old email gets a notice with a link which [undoes the change](#undo-an-email-change), for 7 days by default.
During that time, the user cannot change the email again.

Configure the page of the link to the new email by `@SecurityConfig(emailChangePage)`; it has no default, and `sendEmailChange` throws an exception without it.
The user must be logged in there, so protect it by a security constraint: on another device, the user then logs in first, and returns to the link by itself.

```java
@SecurityConfig(…, 
    baseURL = "https://example.com",
    emailChangePage = "/user/email.xhtml")
public class YourApplicationConfig {
}
```

By default, this also requires `emailChangeUndoPage`: when `baseURL` is set, your application does not start without it.
To turn the undo off, set `emailChangeUndoGracePeriod = "0"`, which is discouraged, see also [Undo an email change](#undo-an-email-change).

You need to implement these methods, whose javadoc shows an example:

- `updateEmail` of your [`SecurityUserStore`](../src/main/java/org/omnifaces/security/SecurityUserStore.java) implementation, which stores the new email as verified
- `updatePasswordHash` of your `SecurityUserStore` implementation, which stores the new password of an undo; only with an undo
- `persist` with an email of your [`SecurityTokenStore`](../src/main/java/org/omnifaces/security/SecurityTokenStore.java) implementation, and `getEmail` of your [`SecurityToken`](../src/main/java/org/omnifaces/security/SecurityToken.java) entity, which keep the new email in the optional `email` column of the token table, so that it is not in the link and your access log
- `sendEmailChange` of your [`SecurityMailer`](../src/main/java/org/omnifaces/security/SecurityMailer.java) implementation, which mails the link to the new email
- `sendEmailChangeNotice` of your `SecurityMailer` implementation, which mails a notice to the old email, so that the user knows of a change by somebody else; it gets the link which undoes the change, if there is one
- `sendEmailChangeUndoNotice` of your `SecurityMailer` implementation, which mails a notice to the email which an undo took away; only with an undo

When one of these is missing in a store or mailer, your application does not start.
It cannot check that for a store or mailer which a CDI producer creates, without a `baseURL`, or when the `emailChangePage` is a `#{...}` expression; with such an `emailChangeUndoPage`, it skips the methods which only an undo needs.
A missing `getEmail` shows only once the user opens the link.

Asking for the current password makes sure that a stolen session is not enough.
A user without a password cannot change the email this way: let such a user set a password by a [password reset](#password-reset) first.
When another user has the new email already, no mail goes out, and the user sees the same message, so it does not tell that the email is registered.

A user who has [MFA](mfa.md) on also needs a code: use `sendEmailChange(currentPassword, newEmail, code)`, with a code of the authenticator app or a recovery code.
So a thief who has the session and the password still cannot change the email.
This method ignores the code of a user without MFA, so you can use the same `sendEmailChange` method for all users.

Only the user who asked for the link can use it, and must be logged in.
So when the user made a typo, whoever receives the mail cannot take over the account.
The user stays logged in, and keeps the password, MFA, remember me and linked providers.
A password change, a password reset and `revokeLogins(yourUser)` make the link stop working.

When your application lets `getCallerUniqueId` return the email, it cannot use this, because the caller unique ID of a user may never change.
So first let `getCallerUniqueId` return an ID which never changes, such as the primary key, as its [javadoc](../src/main/java/org/omnifaces/security/SecurityUser.java) recommends.

<details open>
<summary><b>Faces</b></summary>

A form on the account page sends the link:

```xml
<p>Your current email is #{security.user.email}.</p>
<h:form rendered="#{security.emailChangeAllowed}">
    <h:inputSecret value="#{yourAccountBacking.currentPassword}" required="true" />
    <h:inputText value="#{yourAccountBacking.newEmail}" required="true" />
    <h:inputText value="#{yourAccountBacking.code}" required="true" autocomplete="one-time-code" rendered="#{security.mfaEnabled}" />
    <h:commandButton value="Change email" action="#{security.sendEmailChange(yourAccountBacking.currentPassword, yourAccountBacking.newEmail, yourAccountBacking.code)}">
        <f:ajax execute="@form" render=":messages" />
    </h:commandButton>
</h:form>
<h:messages id="messages" />
```

The form is hidden as long as the user cannot change the email again, or has no password.
The undo link in the notice can then still change it back.
The field for the code shows only for a user who has [MFA](mfa.md) on.
Without MFA in your application, leave it and the third argument out.

Put `@Email` of Jakarta Validation on `newEmail`: `sendEmailChange` throws an exception for a malformed email.

The page of the link shows the new email and has a button.
The button also updates the `<h:panelGroup>` around the form, so that the page tells when the link was used up in the meantime.

```xml
<c:set var="newEmail" value="#{security.getEmailChange(param.token)}" scope="request" />
<h:panelGroup id="link" layout="block">
    <c:if test="#{not empty param.token and empty newEmail}">
        <p>This link is used or expired, or it is for another user.</p>
    </c:if>
    <c:if test="#{not empty newEmail}">
        <h:form>
            <p>Change your email to #{newEmail}?</p>
            <input type="hidden" name="token" value="#{param.token}" />
            <h:commandButton value="Change" action="#{security.changeEmail(param.token)}">
                <f:ajax execute="@form" render=":link :messages" />
            </h:commandButton>
        </h:form>
    </c:if>
</h:panelGroup>
<h:messages id="messages" />
```

After the change, the user goes to the `@SecurityConfig(landingPage)`.
Configure the messages by `@SecurityMessages(emailChangeSent)`, `emailChanged`, `emailChangeFailed` and `emailChangeTooSoon`.

</details>

<details>
<summary><b>Servlet and REST</b></summary>

Use the same methods of `SecurityAuthenticator`.
Call `changeEmail` only on a POST request, because a mail scanner may open the link before the user does.

```java
authenticator.sendEmailChange(currentPassword, newEmail); // Returns false when the password is wrong, a code is needed, the last change is too recent, or a rate limit refuses it.
authenticator.sendEmailChange(currentPassword, newEmail, code); // The same, for a user who has MFA on.
authenticator.isEmailChangeAllowed(); // Returns false when the last change is too recent, or the user has no password.
authenticator.getEmailChange(token); // Returns the new email, or empty when the link does not work for this user.
authenticator.changeEmail(token); // Returns whether the email is changed.
authenticator.getLastMessage(); // Returns the message which tells the user how the last of the above ended.
```

</details>

### Undo an email change

Somebody who took over a session and knows the password can change the email at once, and then a password reset by the old email no longer helps.
So the notice to the old email has an undo link, by which the user takes the account back.
When your `SecurityMailer` implementation throws while sending that notice, the user keeps the old email, and can use the link in the mail to the new email again.

Configure the page of the undo link by `@SecurityConfig(emailChangeUndoPage)`.
It is required when `emailChangePage` is set, and has no default: when `baseURL` is set, your application does not start without it.
To turn the undo off, set `emailChangeUndoGracePeriod = "0"` and no `emailChangeUndoPage`: the notice then has no link, and the user can change the email again at once.
That is discouraged: a user whose email was changed by a thief can then not take the account back without your help.

```java
@SecurityConfig(…, 
    baseURL = "https://example.com",
    emailChangeUndoPage = "/recover-my-email.xhtml")
public class YourApplicationConfig {
}
```

The `emailChangeUndoPage` must be public, because the user cannot log in at that moment.
On that page:

- Show the old email by `getEmailChangeUndo(token)`, which does not use the link up.
- Let a form set a new password by `undoEmailChange(token, newPassword)`, and check its strength, e.g. by [`@SecurePassword`](passwords.md#password-strength).

An undo restores the old email, and further does [what a password reset does](#what-a-password-reset-does).
It does not log in.
The user can change the email again at once, which starts a new period.
A notice goes to the email which the user had until then.

The link works for the `@SecurityConfig(emailChangeUndoGracePeriod)`, by default `P7D`, from one day to 30 days.
In that time:

- The user cannot change the email again, so there is never more than one such link.
  Changing back to the old email is always allowed, and ends the link.
  To disallow another change for a longer time, implement your own check: store the time of the change in `updateEmail` of your `SecurityUserStore` implementation, and check it before you call `sendEmailChange`.
- The user gets no link to [delete the account](account-deletion.md).
  With `emailChangeUndoGracePeriod = "0"`, a thief who changed the email can also delete the account.
- Nobody else gets the old email by `signUp`, by a [login by a provider](providers.md) or by an email change.
  That includes the email with another `+tag`, but no other ways to write it, such as with other dots.
  When several users share one mailbox by such tags, the other tags are free again once the first change is over; each user keeps the own old email.
  When your application signs up users by itself, it can still give the old email to another user, and the undo then fails.
- Whoever can read the old mailbox can take the account back, so do not choose it longer than needed.
- A password change, a password reset and `revokeLogins(yourUser)` do not end the link, because a thief can do these too.

A change of an email which was never verified has no undo and no limit either, because that email may be of somebody else.

An undo does not change MFA, so that whoever controls the old mailbox does not get past it.
When the user had no MFA and the thief turned it on, the undo gives back the email and sets a new password, but the login then asks for a code which only the thief has.
So tell the user in the mail and on the page whom to contact, and let an administrator turn MFA off by `deleteTotpSecret` of your `SecurityUserStore` implementation.

<details open>
<summary><b>Faces</b></summary>

```xml
<c:set var="oldEmail" value="#{security.getEmailChangeUndo(param.token)}" scope="request" />
<h:panelGroup id="link" layout="block">
    <c:if test="#{not empty param.token and empty oldEmail}">
        <p>This link is used or expired.</p>
    </c:if>
    <c:if test="#{not empty oldEmail}">
        <h:form>
            <p>Change your email back to #{oldEmail}, and set a new password.</p>
            <input type="hidden" name="token" value="#{param.token}" />
            <h:inputSecret value="#{yourUndoBacking.newPassword}" required="true" />
            <h:commandButton value="Undo" action="#{security.undoEmailChange(param.token, yourUndoBacking.newPassword)}">
                <f:ajax execute="@form" render=":link :messages" />
            </h:commandButton>
        </h:form>
    </c:if>
</h:panelGroup>
<h:messages id="messages" />
```

After the undo, the user goes to the `@SecurityConfig(loginPage)`, with the `@SecurityMessages(emailChangeUndone)`.

</details>

<details>
<summary><b>Servlet and REST</b></summary>

Use the same methods of `SecurityAuthenticator`, and call `undoEmailChange` only on a POST request.
In a REST endpoint, take the token by `@QueryParam`, as in [Password reset](#password-reset).

```java
authenticator.getEmailChangeUndo(token); // Returns the old email, or empty when the link does not work.
authenticator.undoEmailChange(token, newPassword); // Returns whether the change is undone.
authenticator.getLastMessage(); // Returns the message which tells the user that it is undone, or that a rate limit refused it.
```

</details>

## Magic link

A magic link logs in without password.
Send it by `sendMagicLink(email)`.
It sends nothing for an unknown email, nor for one which is not verified, unless `@SecurityConfig(emailVerificationRequired)` is `false`, see also [Email verification](#email-verification).
The link works for 15 minutes by default: configure it by `@SecurityConfig(magicLinkMaxAge)`, from one minute to one day.
It also works in another browser than the one which asked for it.

[NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#ooba) and level 3 of [OWASP ASVS 5.0](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md#v63-general-authentication-security) do not accept email as a way to log in, because a password may be all which protects the mailbox.
When you want to follow either, do not offer magic links in your application at all.

The link opens the page of `@SecurityConfig(magicLinkPage)`, by default the `@SecurityConfig(loginPage)`.
On that page:

- Show whom the link logs in, by `getMagicLinkUser(token)`, which does not use the link up.
  Also tell a caller who is logged in already, because the login logs out first.
- Log in by a button.
  A mail scanner which opens the link then does not use it up.

It logs in without remember me.
A link which is used or expired leaves an existing login alone, unless it is used up at the same time.

<details open>
<summary><b>Faces</b></summary>

This form sends the link.
It shows `@SecurityMessages(magicLinkSent)`, whether the email is registered or not, or `@SecurityMessages(tooManyAttempts)` when there are too many attempts, see also [Rate limits](rate-limits.md).
`yourLoginBacking` validates the email itself, e.g. by `@NotBlank @Email` on its `email` property.
A message about its format tells nothing about whether the email is registered.

```xml
<h:form id="magicLink">
    <h:inputText id="email" value="#{yourLoginBacking.email}" />
    <h:commandButton id="sendMagicLink" value="Send login link" action="#{security.sendMagicLink(yourLoginBacking.email)}">
        <f:ajax execute="@form" render=":messages" />
    </h:commandButton>
</h:form>
<h:messages id="messages" />
```

The page of the link has a button which logs in.
`getMagicLinkUser(token)` of the `#{security}` managed bean returns `null` when the link is used or expired.
On failure, `loginByMagicLink(token)` shows the login failed message, or why it was refused, as the login by password does.
A link which is used up between showing the page and clicking the button logs nobody in: the button also updates the `<h:panelGroup>` around the form, which then shows "used or expired".

```xml
<c:set var="linkUser" value="#{security.getMagicLinkUser(param.token)}" scope="request" />
<h:panelGroup id="link" layout="block">
    <c:if test="#{not empty param.token and empty linkUser}">
        <p>This login link is used or expired.</p>
    </c:if>
    <c:if test="#{not empty linkUser}">
        <h:form>
            <c:if test="#{not empty security.user}">
                <p>You are logged in as #{security.user.email}. Logging in logs you out first.</p>
            </c:if>
            <p>Log in as #{linkUser.email}?</p>
            <input type="hidden" name="token" value="#{param.token}" />
            <h:commandButton value="Login" action="#{security.loginByMagicLink(param.token)}">
                <f:ajax execute="@form" render=":link :messages" />
            </h:commandButton>
        </h:form>
    </c:if>
</h:panelGroup>
<h:messages id="messages" />
```

</details>

<details>
<summary><b>Servlet</b></summary>

This servlet sends the link.
The message is the same whether the email is registered or not, unless a rate limit refuses it.

```java
@WebServlet("/send-magic-link")
public class YourSendMagicLinkServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        request.setAttribute("message", authenticator.getLastMessage().orElse(null));
        request.getRequestDispatcher("/WEB-INF/send-magic-link.jsp").forward(request, response);
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        var email = request.getParameter("email");
        authenticator.sendMagicLink(email);
        doGet(request, response);
    }
}
```

This servlet is the page of the link, by `@SecurityConfig(magicLinkPage = "/magic-link")`.
`getMagicLinkUser(token)` returns an empty `Optional` when the link is used or expired, and `loginByMagicLinkAndRedirect(token)` redirects as `loginAndRedirect` does.
Its JSP sends the token back by a hidden input, which escapes it: `<input type="hidden" name="token" value="${fn:escapeXml(param.token)}" />`.

```java
@WebServlet("/magic-link")
public class YourMagicLinkServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        var token = request.getParameter("token");
        request.setAttribute("user", authenticator.getMagicLinkUser(token).orElse(null));
        request.setAttribute("message", authenticator.getLastMessage().orElse(null));
        request.getRequestDispatcher("/WEB-INF/magic-link.jsp").forward(request, response);
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        var token = request.getParameter("token");

        if (!authenticator.loginByMagicLinkAndRedirect(token)) {
            doGet(request, response);
        }
    }
}
```

</details>

<details>
<summary><b>REST</b></summary>

A script in the page of the link posts the token to the endpoint.

```java
@Path("")
@RequestScoped
@Consumes(MediaType.APPLICATION_FORM_URLENCODED)
public class YourMagicLinkResource {

    @Inject
    private SecurityAuthenticator authenticator;

    @POST
    @Path("send-magic-link")
    public Response send(@FormParam("email") String email) {
        return authenticator.sendMagicLink(email)
            ? Response.accepted().build()
            : Response.status(Status.TOO_MANY_REQUESTS).build();
    }

    @POST
    @Path("magic-link")
    public Response login(@FormParam("token") String token) {
        return authenticator.loginByMagicLink(token) == AuthenticationStatus.SUCCESS
            ? Response.noContent().build()
            : Response.status(Status.UNAUTHORIZED).build();
    }
}
```

</details>

### Automatic login by the magic link

With `@SecurityConfig(magicLinkAutoLogin = "true")`, opening the link logs in by itself, and redirects as the login does.
That is discouraged, for two reasons, which the button avoids:

- A mail scanner which opens the link uses it up before the user does.
- One click on a link which an attacker sends, to the account of the attacker, logs the victim in as the attacker (login CSRF).

Do not give the session cookie `SameSite=Strict` then.
After a click on another site, such as webmail, the browser leaves the cookie out of the redirect, so the user looks logged out while the link is used up.

The [MFA](mfa.md) of OmniSecurity is not affected: a user who has it turned on still needs to enter the code, see also [Ask for the MFA code](mfa.md#ask-for-the-mfa-code).

The page of the link still renders when the login fails, so let it tell why:

| Reason | Faces | Without Faces |
|---|---|---|
| The link is used or expired | `#{not empty param.token and empty security.getMagicLinkUser(param.token)}` | `getMagicLinkUser(token)` is empty |
| The user must [log in by your own check](login.md#required-mfa-and-your-own-check) | `#{security.mfaSetupRefused}` | `isMfaSetupRefused()` |
| The user must verify the email to [set up MFA](mfa.md#require-mfa) | `#{security.emailNotVerified}` | `isEmailNotVerified()` |

In the last two cases, the link is used up as well, so check them first.
Without Faces, `getLastMessage()` returns the message for the reason, which is the `@SecurityMessages(loginFailed)` for a link which is used or expired.

## Notice of a changed login

When your application has a [`SecurityMailer`](../src/main/java/org/omnifaces/security/SecurityMailer.java) implementation, OmniSecurity lets it mail the user a notice of each change in how the user logs in, so that the user knows of a change by somebody else:

```java
@Override
public void sendLoginChangeNotice(YourUser user, SecurityLoginChange change) {
    mailService.send(user.getEmail(), "Your login is changed", "What changed: " + change + ". Was this not you? Contact us.");
}
```

[`SecurityLoginChange`](../src/main/java/org/omnifaces/security/SecurityLoginChange.java) tells what changed:

- `PASSWORD_CHANGED` and `PASSWORD_RESET`
- `MFA_ENABLED`, `MFA_DISABLED` and `RECOVERY_CODES_REPLACED`
- `PROVIDER_LINKED` and `PROVIDER_UNLINKED`

It mails in the background, after the change is stored.
When mailing fails, it will log a warning, and the change stays.
Without a `SecurityMailer`, no notice is sent.
An [email change](#email-change) has its own notice, which goes to the old email.
A change which your application makes itself in its user service, such as an administrator who turns MFA off, sends no notice.

[← Back to README](../README.md#documentation)
