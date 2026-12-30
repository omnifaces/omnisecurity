[![logo](https://raw.githubusercontent.com/omnifaces/omnisecurity/refs/heads/main/logo-96x96.png)](https://github.com/omnifaces/omnisecurity)

# OmniSecurity

Utilities on top of [Jakarta Security](https://jakarta.ee/specifications/security/).

OmniSecurity builds on Jakarta Security and does not replace it.
Your application keeps its own user entity and its own user service.
Let them implement two interfaces, and OmniSecurity does the rest of the login by password: the redirect to the login page, the return to the page which asked for login, the hashing of passwords, and the password change.
Implement six for its full potential: also sign-up, remember me, email verification, password reset, email change, magic links, MFA and login by an OIDC/OAuth provider such as Google.

So your application needs no `HttpAuthenticationMechanism`, `IdentityStore`, `RememberMeIdentityStore`, nor `@OpenIdAuthenticationMechanismDefinition` of its own.
Nor does it need to reinvent the security measures around them, which are easy to forget or to get wrong:

- Passwords are hashed as OWASP advises, and their strength can be checked as NIST advises, see [Password hasher](#password-hasher) and [Password strength](#password-strength).
- Tokens of remember me and of links are stored only as a hash, and a link works only once, see [Remember me](#remember-me) and [Links by mail](#links-by-mail).
- Sign-up and the sending of links do not tell whether an email is registered, see [Sign-up](#sign-up).
- Attempts are limited per client, per email and per user, see [Rate limits](#rate-limits).
- A login changes the session ID, and a password change logs out the other sessions, see [Logged-in sessions](#logged-in-sessions).
- A user whose email was changed by somebody else can take the account back, see [Undo an email change](#undo-an-email-change).
- Posts and WebSocket handshakes from another site are refused, see [Cross-site requests](#cross-site-requests).

**Status: under development.**
Nothing has been released yet.
OmniSecurity 0.x for Java EE 7 was the precursor of [Soteria](https://github.com/eclipse-ee4j/soteria), the reference implementation of Jakarta Security.
Its core concepts were standardized as JSR 375, later Jakarta Security, and the code moved on as Soteria.
Its archived code is on the [`archive`](https://github.com/omnifaces/omnisecurity/tree/archive) branch.

## Contents

- [Requirements](#requirements)
- [Concepts](#concepts)
- [Usage](#usage)
  - [Configuration](#configuration)
  - [Login](#login)
  - [Password hasher](#password-hasher)
  - [Password change](#password-change)
  - [Password strength](#password-strength)
  - [Logged-in sessions](#logged-in-sessions)
  - [Private pages and the back button](#private-pages-and-the-back-button)
  - [Blocked users](#blocked-users)
  - [Remember me](#remember-me)
  - [Links by mail](#links-by-mail)
  - [Sign-up](#sign-up)
  - [Email verification](#email-verification)
  - [Password reset](#password-reset)
  - [Email change](#email-change)
  - [Magic link](#magic-link)
  - [Login by a provider](#login-by-a-provider)
  - [MFA](#mfa)
  - [Notice of a changed login](#notice-of-a-changed-login)
  - [Login by your own check](#login-by-your-own-check)
  - [Rate limits](#rate-limits)
  - [Cross-site requests](#cross-site-requests)
  - [Development stage](#development-stage)
- [Server configuration](#server-configuration)
- [License](#license)

## Requirements

- Java 17 or newer
- Jakarta EE 11 or newer (Jakarta Security 4.0)
- The OmniSecurity JAR in `WEB-INF/lib` of the web application, not in a shared library
- When `web.xml` has `<absolute-ordering>`: `<name>omnisecurity</name>` or `<others/>` in it

## Concepts

| Application | Uses | Purpose |
|---|---|---|
| Configuration class | [`@SecurityConfig`](src/main/java/org/omnifaces/security/SecurityConfig.java) | login, landing and logout pages, messages, login refresh, rate limits, remember me, email verification, password reset, email change, magic link, provider and MFA settings; optional |
| User entity | [`SecurityUser`](src/main/java/org/omnifaces/security/SecurityUser.java) | caller unique ID (never changed and never reused, e.g. the primary key), groups, email, whether the email is verified, password hash; for MFA also the secret, whether it is required, and whether it may be set up at login |
| User service | [`SecurityUserStore`](src/main/java/org/omnifaces/security/SecurityUserStore.java) | find users by caller unique ID and by email, tell whether an email is in use, replace password hashes; for links by mail also mark emails verified, and set the password hash after a reset; for `sendEmailChange` also change the email; for MFA also change the secret and the last used time step |
| Sign-up | [`SecurityUserCreator`](src/main/java/org/omnifaces/security/SecurityUserCreator.java) | store a new user, usually by a lambda; only for `signUp` |
| Password hash | [`SecurityPasswords`](src/main/java/org/omnifaces/security/SecurityPasswords.java) | hash a password to store; only when your application stores a password without `SecurityUserCreator` |
| Password hasher | [`SecurityPasswordHasher`](src/main/java/org/omnifaces/security/SecurityPasswordHasher.java) | fully optional: hash and verify passwords by another algorithm than the built-in PBKDF2 |
| Password strength | [`@SecurePassword`](src/main/java/org/omnifaces/security/SecurePassword.java) | Jakarta Validation of a password, based on [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#passwordver); optional |
| Token entity | [`SecurityToken`](src/main/java/org/omnifaces/security/SecurityToken.java) | user and expiry of a stored token, for `sendEmailChange` also an email; only for remember me, email verification, password reset, email change, magic links and MFA |
| Token service | [`SecurityTokenStore`](src/main/java/org/omnifaces/security/SecurityTokenStore.java) | persist, find, update and delete tokens by their hash; only for remember me, email verification, password reset, email change, magic links and MFA |
| Mailer | [`SecurityMailer`](src/main/java/org/omnifaces/security/SecurityMailer.java) | mail email verification, password reset, email change and magic links, and a [notice of a changed login](#notice-of-a-changed-login); only for `signUp`, `sendEmailVerification`, `sendPasswordReset`, `sendEmailChange` and `sendMagicLink`, and recommended for the notice |
| External login service | [`SecurityExternalLoginStore`](src/main/java/org/omnifaces/security/SecurityExternalLoginStore.java) | link logins by a provider to users, sign users up by one; only for login by a provider |
| Provider user finder | [`SecurityOAuthUserFinder`](src/main/java/org/omnifaces/security/SecurityOAuthUserFinder.java) | fully optional: read the user info of a provider which is no plain JSON object |
| Rate limiter | [`SecurityRateLimiter`](src/main/java/org/omnifaces/security/SecurityRateLimiter.java) | fully optional: count attempts in a store which every node of a cluster shares, else each node counts in memory |
| Faces pages | [`#{security}`](src/main/java/org/omnifaces/security/SecurityFacade.java) | log in and out, change the password, forget remember me, email verification, password reset, email change, magic links, login by a provider, MFA, current user, messages; renamed by `@SecurityConfig(beanName)` |
| Without Faces | [`SecurityAuthenticator`](src/main/java/org/omnifaces/security/SecurityAuthenticator.java) | sign up, log in and out, change the password, remember me, email verification, password reset, email change, magic links, login by a provider or by your own check, MFA; for servlets, REST and filters |

## Usage

### Configuration

Configure OmniSecurity by [`@SecurityConfig`](src/main/java/org/omnifaces/security/SecurityConfig.java) on one class of your application.
A second class with it fails the deployment.
Every attribute has a default, see its javadoc.
The default `loginPage` is `/login`.
In a Faces application, that reaches `/login.xhtml` only with extensionless URLs: by the context parameter `jakarta.faces.AUTOMATIC_EXTENSIONLESS_MAPPING`, or by [OmniFaces](https://omnifaces.org).
Else configure it, as here:

```java
@SecurityConfig(
    loginPage = "/login.xhtml",
    landingPage = "/user/")
public class ApplicationConfig {
}
```

The attributes take EL expressions too, e.g. a landing page by role.
Declare the role, by `<security-role>` in `web.xml` or by `@DeclareRoles`.

```java
@SecurityConfig(
    loginPage = "/login.xhtml",
    landingPage = "#{request.isUserInRole('ADMIN') ? '/admin/' : '/user/'}")
public class ApplicationConfig {
}
```

Or let it depend on a property of your `SecurityUser` implementation, such as `isAdmin()`.
That needs no declared role, and it works without Faces too.

```java
@SecurityConfig(
    loginPage = "/login.xhtml",
    landingPage = "#{security.user.admin ? '/admin/' : '/user/'}")
public class ApplicationConfig {
}
```

Every string attribute takes these expressions:

- `${config:some.key}`: MicroProfile Config, when the server provides it
- `${env:SOME_VARIABLE}`: an environment variable
- `${sys:some.property}`: a system property
- `${bean.property}`: EL by the CDI beans of your application
- `#{bean.property}`: EL, evaluated on every use, so it can follow the request; within a Faces request it can name a resource bundle, e.g. `#{i18n.loginFailed}`

A `${...}` expression is resolved once, at the latest when your application starts, and cached in application scope, so a missing value fails the deployment.
Use `#{...}` to evaluate it on every access instead.
Only `@SecurityConfig(beanName)` and `@SecurityConfig(oauthCallbackPath)` do not support all of these.
`beanName` supports neither `${bean.property}` nor `#{bean.property}`, because CDI needs the name before any bean exists.
`oauthCallbackPath` does not support `#{bean.property}`, because the redirect URI must be the same in each request to the provider and in its registration there.

OmniSecurity only calls the interfaces below, and never the database, so implement them by the persistence framework of your choice: Jakarta Persistence (JPA) is not required.
Their javadocs use Jakarta Persistence as an example.

Let your user entity implement [`SecurityUser`](src/main/java/org/omnifaces/security/SecurityUser.java); its javadoc shows the recommended tables and example Jakarta Persistence entities.
Provide a custom implementation of [`SecurityUserStore`](src/main/java/org/omnifaces/security/SecurityUserStore.java) as a CDI bean so OmniSecurity can find users, change their password hashes and emails, and mark their emails verified; its javadoc shows the recommended Jakarta Persistence based implementation.

**Note: when using Jakarta Persistence in `SecurityUserStore` methods, do not use `merge` to manage the user entity.**

The user which OmniSecurity passes to `SecurityUserStore` methods may be stale: a password reset changes the password hash and marks the email verified, at the same time, while they need to be updated separately.
`merge` would write the stale state back, and undo those changes.
Update only the asked column by the ID instead.
This is not specific to OmniSecurity, the same goes for the saves of your own application beyond `SecurityUserStore` methods.
When you keep the credentials in a separate table, as the javadoc of `SecurityUser` shows, an existing user may lack a row in it, e.g. one without a password.
Let `updatePasswordHash` and `createTotpSecret` of `SecurityUserStore` insert it, as its javadoc shows, and let `getPasswordHash` return `null` meanwhile.
When `updatePasswordHash` stores nothing, let it throw an exception, else a password reset reports success while the password is not changed.

<details>
<summary><b>Hibernate notes</b></summary>

Hibernate by default writes all columns of a changed entity, so when you save e.g. a new name while the user changes the password, the save would write the old password hash back.
So keep the password hash and the MFA columns in a separate table, as the javadoc of `SecurityUser` shows: a save of the user does not write them.
It's recommended to annotate the user entity with Hibernate-specific `@DynamicUpdate`, so that it writes *only* the changed columns; else such a save can make an email unverified again which the user verified meanwhile.
With that annotation, the credential columns can also stay in your user table instead of a separate credentials table as seen in the Jakarta Persistence example in the javadoc of `SecurityUser`.

</details>

Protect pages the usual way, e.g. in `web.xml`.
A request for a protected page then goes to the `@SecurityConfig(loginPage)`.

```xml
<security-constraint>
    <web-resource-collection>
        <web-resource-name>user</web-resource-name>
        <url-pattern>/user/*</url-pattern>
    </web-resource-collection>
    <auth-constraint>
        <role-name>**</role-name>
    </auth-constraint>
</security-constraint>
```

### Login

A login needs a verified email by default, see also [Email verification](#email-verification).
To quickly start/test without verified email, set `@SecurityConfig(emailVerificationRequired = "false")`; for production, this is [discouraged](#email-verification).
When your application verifies the email by itself before it stores the user, or never mails a link, then let `isEmailVerified()` of your `SecurityUser` implementation return a hardcoded `true`.

<details open>
<summary><b>Faces</b></summary>

The OmniSecurity-provided `#{security}` managed bean does the login, the logout and the current user.
After login, it returns to the restricted page which triggered the login, else to the `@SecurityConfig(landingPage)`.
A failed login shows the login failed message as a global `FacesMessage`.
Every message which the `#{security}` managed bean shows is a setting of [`@SecurityMessages`](src/main/java/org/omnifaces/security/SecurityMessages.java), e.g. `@SecurityMessages(loginFailed)`.
You can localize them using e.g. `@SecurityConfig(messages = @SecurityMessages(loginFailed = "#{i18n.loginFailed}"))`.
`yourLoginBacking` is a `@Named @RequestScoped` bean of your application with `email` and `password` properties; later examples add `rememberMe` and `code`.
For brevity, the Faces examples show all messages by one `<h:messages>`.
Next to `h` and `f`, they use the namespaces `c` for `jakarta.tags.core`, `ui` for `jakarta.faces.facelets`, and `o` for `omnifaces` of [OmniFaces](https://omnifaces.org).

```xml
<f:view transient="true">
    <h:form>
        <h:inputText value="#{yourLoginBacking.email}" />
        <h:inputSecret value="#{yourLoginBacking.password}" />
        <h:commandButton value="Login" action="#{security.login(yourLoginBacking.email, yourLoginBacking.password)}">
            <f:ajax execute="@form" render=":messages" />
        </h:commandButton>
    </h:form>
    <h:messages id="messages" />
</f:view>
```

It's recommended to use `<f:view transient="true">` to make the login page stateless, so that the login still works when the page stays open longer than the session.
Without it, Faces throws a `ViewExpiredException`, and the button seems to do nothing.
Note that a stateless view cannot use a `@ViewScoped` bean, so `yourLoginBacking` must stay `@RequestScoped`.
For your other pages, the [`FullAjaxExceptionHandler`](https://showcase.omnifaces.org/exceptionhandlers/FullAjaxExceptionHandler) of OmniFaces shows an error page for such an exception.

```xml
<p>Logout #{security.user.email}</p>
<h:form>
    <h:commandButton value="Logout" action="#{security.logout}">
        <f:ajax />
    </h:commandButton>
</h:form>
```

To give the bean another name, e.g. because your application has a `#{security}` managed bean of its own, set `@SecurityConfig(beanName)`.
The `beanName` does not support bean expressions such as `${bean.property}` or `#{bean.property}`, see also [Configuration](#configuration).

```java
@SecurityConfig(…, beanName = "sec")
public class ApplicationConfig {
}
```

Then use `#{sec.…}` instead of `#{security.…}`, e.g. `#{sec.user.email}`.

</details>

<details>
<summary><b>Servlet</b></summary>

Without Faces, e.g. in a servlet, inject [`SecurityAuthenticator`](src/main/java/org/omnifaces/security/SecurityAuthenticator.java).
It finds the current request and response by itself, so you can call it from a filter, a servlet, a Jakarta REST resource, or any code which they call on the request thread.
It does **not** work in a request listener, an authentication mechanism which the container calls before the filter chain, a `#{...}` value of `@SecurityConfig` which is evaluated before the login of the request, such as `refreshLoginOnUserChange`, or another thread.
`loginAndRedirect` of `SecurityAuthenticator` redirects after login, as the `#{security}` managed bean does, and returns `false` when the login failed.
The example servlet below is at `/login`, the default `@SecurityConfig(loginPage)`.

```java
@WebServlet("/login")
public class LoginServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        request.setAttribute("message", authenticator.getLastMessage().orElse(null));
        request.getRequestDispatcher("/WEB-INF/login.jsp").forward(request, response);
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        var email = request.getParameter("email");
        var password = request.getParameter("password");

        if (!authenticator.loginAndRedirect(email, password)) {
            doGet(request, response);
        }
    }
}
```

`getLastMessage()` returns the message which the `#{security}` managed bean would show on a Faces page: why the login failed, or how another action ended.
It is empty when there is nothing to tell, such as on the first visit, so the JSP can always show it by `<c:out value="${message.text}" />`.
`isError()` of the message tells whether the action failed, e.g. for its color.
The texts are the same settings of [`@SecurityMessages`](src/main/java/org/omnifaces/security/SecurityMessages.java), e.g. `@SecurityMessages(loginFailed)`.
To localize them without Faces, let the expression name a CDI bean of your application, e.g. `#{yourMessages.loginFailed}`: a resource bundle of `faces-config.xml` only works within a Faces request.
The message belongs to the current request, so when you redirect, keep its text in the session to show it on the next page.

`logoutAndRedirect` of `SecurityAuthenticator` logs out and redirects to the page of `@SecurityConfig(logoutPage)`.

```java
@WebServlet("/logout")
public class LogoutServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        authenticator.logoutAndRedirect();
    }
}
```

</details>

<details>
<summary><b>REST</b></summary>

A REST endpoint answers by status code and not by redirect.
So it uses `login` of the injected [`SecurityAuthenticator`](src/main/java/org/omnifaces/security/SecurityAuthenticator.java), which returns the `AuthenticationStatus`.
Its `logout` logs out without redirect.
Use it instead of `HttpServletRequest#logout`: it also invalidates the session.

```java
@Path("")
@RequestScoped
public class LoginResource {

    @Inject
    private SecurityAuthenticator authenticator;

    @POST
    @Path("login")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response login(@FormParam("email") String email, @FormParam("password") String password) {
        return authenticator.login(email, password) == AuthenticationStatus.SUCCESS
            ? Response.noContent().build()
            : Response.status(Status.UNAUTHORIZED).build();
    }

    @POST
    @Path("logout")
    public Response logout() {
        authenticator.logout();
        return Response.noContent().build();
    }
}
```

When the client shows a text to the user, return the one of `getLastMessage()`, as the servlet above does.
Let the client decide by the status code and not by the text, because the text can be localized.

A REST endpoint only gets `SUCCESS` or `SEND_FAILURE`, unless your application adds a mechanism which writes the response itself.

</details>

Do **not** call within a transaction a method of `SecurityAuthenticator` which signs up, logs in, sends a link or changes a user: your `Security*Store` implementations must commit by themselves.
Methods which only read, such as `getUser()`, are fine to be called within a transaction.
Within a transaction of Jakarta Transactions (JTA), such as in a `@Transactional` or `@Stateless` bean, each method which may not be called there throws an `IllegalStateException` [during development](#development-stage), and else logs a warning.
This check only works for Jakarta Transactions: a transaction of a `RESOURCE_LOCAL` persistence unit goes unnoticed.

To know who the caller is in a service, call `getUser()` of the injected `SecurityAuthenticator`: it returns the logged-in user, or empty when nobody is logged in.
When you need only the caller unique ID, you can also inject `jakarta.security.enterprise.SecurityContext` from Jakarta Security: its `getCallerPrincipal().getName()` is the `SecurityUser#getCallerUniqueId()`.
When nobody is logged in, the principal is `null`, but on WildFly it is one with the name `anonymous`, so check for that before you parse the name when you expect a numeric value.

### Password hasher

OmniSecurity provides a default password hasher out of the box, using `jakarta.security.enterprise.identitystore.Pbkdf2PasswordHash` of Jakarta Security.
`signUp`, `changePassword`, `resetPassword` and `undoEmailChange` of `SecurityAuthenticator` hash the password for you.
Only when your application stores a password by itself, hash it by the injected `SecurityPasswords`:

```java
@Inject
private SecurityPasswords passwords;

public void yourMethodWhichNeedsPasswordHash() {
    var passwordHash = passwords.hash(form.getPassword());
    // ...
}
```

The built-in PBKDF2 hashes have by default 600,000 iterations, as the [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) advises.
You can configure it by `@SecurityConfig(passwordHashIterations)`.
Fewer than the default is discouraged: it makes passwords quicker to guess for whoever steals the hashes.
A login replaces a stored hash which has fewer iterations.

You can provide a custom implementation of [`SecurityPasswordHasher`](src/main/java/org/omnifaces/security/SecurityPasswordHasher.java) as a CDI bean in case you wish to hash and verify passwords by another algorithm than the built-in PBKDF2.
Its javadoc shows an Argon2 based example.
`SecurityPasswords` will automatically delegate to the custom implementation.

OmniSecurity normalizes every password to NFC before hashing and verifying, so that the same characters typed on another device give the same hash.
A password hash has a fixed length, whatever the length of the password: 117 characters by default, so the recommended `VARCHAR(255)` column has room for other algorithms too.
Limit the length of a new password by [`@SecurePassword`](#password-strength), by default 64 characters, and not by `maxlength` on the input: the browser then silently cuts off a longer pasted password.
OmniSecurity itself refuses only an empty password, and one of more than 1,024 characters, because normalizing it can take very long, which allows a DoS attack.

### Password change

A logged-in user can change the password by `changePassword(currentPassword, newPassword)` of `SecurityAuthenticator`.
Your `SecurityUserStore` implementation must commit the new password hash by itself, so do **not** call `changePassword` of `SecurityAuthenticator` within a transaction.
Check the strength of the new password in the form, e.g. by [`@SecurePassword`](#password-strength).

A password change logs out every other login of the user: each other session on its next request, see also [Logged-in sessions](#logged-in-sessions), and each remember me.
That includes the remember me of the current device, because its cookie may be copied: the user ticks it again at the next login.
It also deletes any pending magic links, password reset links and email change links of the user, and verification links when the email is verified already.
The current session stays logged in, with a new session ID.
The user gets a [notice](#notice-of-a-changed-login) by mail.
With `@SecurityConfig(refreshLoginOnUserChange = "false")`, the other sessions stay logged in until they expire, which is [discouraged](#logged-in-sessions).
It counts as a password login for the [rate limits](#rate-limits).

<details open>
<summary><b>Faces</b></summary>

`changePassword` of the `#{security}` managed bean shows `@SecurityMessages(passwordChanged)`, or `@SecurityMessages(wrongPassword)` when the current password is wrong, or `@SecurityMessages(tooManyAttempts)` when there are too many attempts, see also [Rate limits](#rate-limits).
The form below lets the user type the new password twice, and checks that both are equal by `<o:validateEqual>` of [OmniFaces](https://omnifaces.org).

```xml
<h:form>
    <h:inputSecret id="currentPassword" value="#{yourChangePasswordBacking.currentPassword}" required="true" />
    <h:inputSecret id="newPassword" value="#{yourChangePasswordBacking.newPassword}" required="true" />
    <h:inputSecret id="confirmPassword" required="true" />
    <o:validateEqual components="newPassword confirmPassword" showMessageFor="confirmPassword" message="The new passwords are not equal." />
    <h:commandButton value="Change password" action="#{security.changePassword(yourChangePasswordBacking.currentPassword, yourChangePasswordBacking.newPassword)}">
        <f:ajax execute="@form" render=":messages" />
    </h:commandButton>
</h:form>
<h:messages id="messages" />
```

Without OmniFaces, bind the confirmation to a property too, and compare both by a class-level constraint and `<f:validateWholeBean>`, see [Sign-up](#sign-up) for its setup.

</details>

<details>
<summary><b>Servlet</b></summary>

`changePassword` of `SecurityAuthenticator` returns whether it changed the password, and `getLastMessage()` then tells it to the user.
It throws an exception when nobody is logged in, so protect the URL of the servlet, e.g. by the `/user/*` above.

```java
@WebServlet("/user/change-password")
public class ChangePasswordServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        request.setAttribute("message", authenticator.getLastMessage().orElse(null));
        request.getRequestDispatcher("/WEB-INF/change-password.jsp").forward(request, response);
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        var currentPassword = request.getParameter("currentPassword");
        var newPassword = request.getParameter("newPassword"); // Validate it first, see "Password strength".
        authenticator.changePassword(currentPassword, newPassword);
        doGet(request, response);
    }
}
```

</details>

<details>
<summary><b>REST</b></summary>

Protect the URL here as well, e.g. `/api/user/*` when `/api` is the `@ApplicationPath`.

```java
@Path("")
@RequestScoped
@Consumes(MediaType.APPLICATION_FORM_URLENCODED)
public class PasswordResource {

    @Inject
    private SecurityAuthenticator authenticator;

    @POST
    @Path("user/password")
    public Response changePassword(
        @FormParam("currentPassword") String currentPassword, @FormParam("newPassword") @NotNull @SecurePassword String newPassword
    ) {
        return authenticator.changePassword(currentPassword, newPassword)
            ? Response.noContent().build()
            : Response.status(Status.FORBIDDEN).build();
    }
}
```

</details>

### Password strength

OmniSecurity offers [`@SecurePassword`](src/main/java/org/omnifaces/security/SecurePassword.java) as a Jakarta Validation constraint for a new password, designed based on section 3.1.1.2 of [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#passwordver).
It has no composition rules, such as a minimum of digits, capital letters or special characters, because NIST forbids them.
It refuses a password which:

- has fewer than `@SecurePassword(min)` Unicode code points, by default 8, or more than `@SecurePassword(max)`, by default 64 and at most 256;
- is made of repeats, sequences or keyboard walks on QWERTY, AZERTY, QWERTZ, ЙЦУКЕН or the numeric keypad, such as `passwordpassword`, `123456789`, `qwerty123456`, `azerty` or `789456123`, unless switched off by `@SecurePassword(rejectRepeats = false)`, `@SecurePassword(rejectSequences = false)` and `@SecurePassword(rejectKeyboardWalks = false)`;
- is made of default common words in many languages of Europe, the Middle East, Asia and Africa, such as `password`, `p4ssw0rd`, `Welcome2024!`, `iloveyoudragon` or `woaini520`, unless switched off by `@SecurePassword(rejectCommonWords = false)`;
- is made of additional common words which you can specify in `@SecurePassword(additionalCommonWords)`;
- is made of the email of the logged-in user, or of the user of the password reset link or [undo link](#undo-an-email-change) whose token is in the request, or the part of that email before the `@`;
- is made of the host of `@SecurityConfig(baseURL)`, or one of its labels but the last.

It checks the entire password, without regard to case, after NFC normalization.
It also refuses a password made of several of these in a row, such as `password123456`: a common word and a sequence.
Words match without regard to accents, and also with common look-alike characters, such as `0` for `o` or `@` for `a`.
Adding up to 5 characters other than letters to a word, before and after together, does not help: `password2024!` is refused as well.
Each reason has its own message: change it by `@SecurePassword(tooShortMessage)`, `@SecurePassword(tooLongMessage)`, and `@SecurePassword(message)` for a password which is too easy to guess.

A `null` password is valid, so add `@NotNull` when it is required.
`@SecurePassword` refuses an empty password as too short, so `@NotNull` is enough next to it.

```java
@NotNull @SecurePassword
private String newPassword;
```

In Faces, an empty input by default gives an empty string, which `@NotNull` accepts, so it is strongly recommended to set the context parameter `jakarta.faces.INTERPRET_EMPTY_STRING_SUBMITTED_VALUES_AS_NULL` to `true` in `web.xml`.

NIST also asks to compare the password with a blocklist of breached passwords and dictionary words.
OmniSecurity does not provide such a blocklist.
Create a custom Jakarta Validation constraint for it, e.g. a check against a breach service.

The default `@SecurePassword(min)` of 8 is what NIST allows when you use [MFA](#mfa), which OmniSecurity supports.
Set `@SecurePassword(min = 15)`, as NIST requires, when you don't use MFA, or when it is [not required](#require-mfa) for every user.
Use it on the forms which set a password: sign-up, password change, password reset and [undo of an email change](#undo-an-email-change), never on the login form.

NIST also asks to guide the user to a strong password.
Say next to the field that a long phrase of several unrelated words works well, and let password managers fill it in: no `autocomplete="off"`, and no block on paste.

The constraint runs as any other of Jakarta Validation:

- Faces runs it on the property to which the input is bound.
- In a servlet, run it by the injected `Validator`: `validator.validateValue(YourSignUpForm.class, "password", password)`.
- Jakarta REST runs it on a parameter: `@FormParam("password") @NotNull @SecurePassword String password`.
  On TomEE, the resource must be a CDI bean, e.g. `@RequestScoped`, else it validates no constraint at all.
  Take the token of a password reset link or an undo link by `@QueryParam`: with `@FormParam`, some servers do not let `@SecurePassword` see it, and the email of the user is then accepted as password.

[Sign-up](#sign-up) shows an example of an entire form, whose password must not be made of the other values of the form either.
`@SecurePassword` is fully optional: you are free to use a constraint of your own.

### Logged-in sessions

Every request of a logged-in session finds the user again by `findByCallerUniqueId` of your `SecurityUserStore` implementation.

- A change of the groups applies from the next request of each session, on every device.
- A change of the password or of MFA logs out the other sessions of the user.
- Every session is also logged out when the user is gone, see also [Blocked users](#blocked-users), has an email which is no longer verified while that is required, or must have MFA and has none.
  That last reason does not apply to a login by [your own check](#login-by-your-own-check).

Return the primary key by `getCallerUniqueId` of your `SecurityUser` implementation, and find by it in `findByCallerUniqueId` of your `SecurityUserStore` implementation, as the javadocs of [`SecurityUser`](src/main/java/org/omnifaces/security/SecurityUser.java) and [`SecurityUserStore`](src/main/java/org/omnifaces/security/SecurityUserStore.java) recommend.
The caller unique ID must never change, and never be given to another user.
An email is unique too, but a user can change it, which logs out every session of the user when it is the caller unique ID.
Another user can then get that email, and a session of the earlier user could go on as the new one when both have no password.
Only when your application never lets a user change the email, and never gives the email of a deleted user to a new one, you can delegate `getCallerUniqueId` to `getEmail`, and `findByCallerUniqueId` to `findByEmail`.

With `@SecurityConfig(refreshLoginOnUserChange = "false")`, a session keeps the groups of its login until it is logged out or expires, and none of the above is checked.
That is discouraged: a thief who is logged in then stays so after a password change, a password reset or a block of the user.

Finding the user costs one lookup per request of a logged-in session; the primary key has an index already, any other column needs one.
Faces resources cost none when the user was found less than a minute ago, so the images, scripts and stylesheets of a page do not add up.
A change of the user, such as another password, applies to those within a minute, and to everything else at once.
Configure your other static files by `@SecurityConfig(staticResourcePaths)`, and repeat the default, which it replaces:

```java
@SecurityConfig(…, staticResourcePaths = { "/jakarta.faces.resource/*", "/static/*", "*.png" })
public class ApplicationConfig {
}
```

Name only static files: a page or a servlet would show the earlier groups for up to a minute.
When you cache the lookup, use a cache which all nodes of a cluster share or clear together.
Otherwise, a node with an old entry does not see a password change until that entry expires: old sessions stay logged in there, and a login with the new password fails.

A session ends when it is not used for the time of `<session-timeout>` in `web.xml`.
A session which stays in use ends 30 days after the login, as [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/aal/#aal1reauth) advises when one factor is enough.
Configure it by `@SecurityConfig(sessionMaxAge)`, from one minute to one year.
When your application [needs two factors for everyone](#require-mfa), NIST advises [at most 24 hours](https://pages.nist.gov/800-63-4/sp800-63b/aal/#aal2reauth): set `sessionMaxAge = "P1D"` then.
A [remember me](#remember-me) cookie logs in again after it, so do not set `rememberMeMaxAge` longer.
A session which the cookie logged in ends together with the remember me, unless that is sliding.
`0` turns the maximum off, which is discouraged: a thief of a session could then use it without end.

A login needs cookies: OmniSecurity automatically turns off session IDs in URLs, such as `;jsessionid=...`, because they leak, and does not start when your application turns them on again.
Do **not** call `changeSessionId` yourself: OmniSecurity already does.

### Private pages and the back button

After a logout, the back button of the browser must not show the private pages again, e.g. on a shared computer.
So each response of a logged-in session gets `Cache-Control: no-store`, and a logout sets a cookie which expires at once.
That cookie is needed for Chrome: it keeps pages in memory for its back button in spite of `no-store`, until a cookie changes.

In some browsers, the back button within your application then also loads the page again, and what the user typed there is lost.
The browser also loads your static files again for each page.
By default, Faces resources are excluded; exclude your other static files by `@SecurityConfig(staticResourcePaths)`, see [Logged-in sessions](#logged-in-sessions).
Your own filter or servlet can still set another `Cache-Control` header, e.g. for a download.

When the session expires, or is logged out from another device, no logout reaches the browser, and Chrome may still show the last pages for some minutes.
To prevent that too, map the [`CacheControlFilter`](https://showcase.omnifaces.org/filters/CacheControlFilter) of OmniFaces to your private pages: it sets such a cookie on each page, so Chrome never keeps one.
The back button then always loads the page again, and what the user typed there is lost.

When something else in your application does all of this, turn it off by `@SecurityConfig(preventPrivatePageCaching = "false")`.

### Blocked users

OmniSecurity has no flag for a blocked user: your `SecurityUserStore` and `SecurityExternalLoginStore` implementations must ensure that their `find...(...)` methods do not return one.
That goes for `findByEmail` and `findByCallerUniqueId`, and for a [login by a provider](#login-by-a-provider) also for `findByExternalLogin`.
When your application blocks a user, first commit the block, then call `revokeLogins(user)` of `SecurityAuthenticator`: it deletes every remember me of the user, and every link which was mailed already, except the one which [undoes an email change](#undo-an-email-change).
The user can then no longer log in, and each session is logged out on its next request, unless you set `@SecurityConfig(refreshLoginOnUserChange = "false")`, which is [discouraged](#logged-in-sessions).

Do not block a user by letting `isEmailVerified()` return `false`: a password reset verifies the email again.

Override `isEmailInUse` of your `SecurityUserStore` implementation by a query which finds blocked users too.
[Sign-up](#sign-up) then stores nothing for the email of a blocked user, mails nothing, and shows the same message as always.
A [login by a provider](#login-by-a-provider) with that email is refused, and signs nobody up.
A user who asks to [change the email](#email-change) to that one gets no link, but sees the same message as always.
Without that override, the sign-up or the email change fails on the unique constraint of the email, because `findByEmail` hides that user.
The example Jakarta Persistence implementation below assumes a boolean `blocked` column on your user table for simplicity, but any other approach is fine too, such as an enum status column.

```java
@Override
public Optional<User> findByCallerUniqueId(String callerUniqueId) { // This must exclude blocked users.
    return Optional.ofNullable(entityManager.find(User.class, Long.valueOf(callerUniqueId))).filter(user -> !user.isBlocked());
}

@Override
public Optional<User> findByEmail(String email) { // This must exclude blocked users.
    return entityManager.createQuery("SELECT u FROM User u WHERE u.email = :email AND u.blocked = FALSE", User.class)
        .setParameter("email", email)
        .getResultStream()
        .findFirst();
}

@Override
public boolean isEmailInUse(String email) { // This must include blocked users.
    return entityManager.createQuery("SELECT COUNT(u) FROM User u WHERE u.email = :email", Long.class)
        .setParameter("email", email)
        .getSingleResult() > 0;
}
```

### Remember me

A login with remember me lasts beyond the session.
Pass the value of a checkbox as `rememberMe`, see the examples below.

OmniSecurity then sets a cookie with a random token, and stores the hash of the token by the [`SecurityTokenStore`](src/main/java/org/omnifaces/security/SecurityTokenStore.java) implementation of your application.
When the session expired, the cookie logs in again.
Each such login replaces the token by a new one.

When the user leaves a page with a `@ViewScoped` bean of [OmniFaces](https://omnifaces.org), the request which destroys that bean does not log in by the cookie, because the browser may close before it stores the new token.
This needs OmniFaces 5.5.5, 4.7.15 or 3.14.26, or newer.
When the application saves the view state at the client, or the browser is an old one without `fetch` with `keepalive`, it needs 5.5.9, 4.7.20 or 3.14.30, or newer.

The old token logs in for one more minute, for requests which were sent with it at the same time.
When it is used after that, it is taken as stolen, and all remember me tokens of the user are deleted.
That also happens when the response with the new token did not reach the browser, e.g. because the user navigated away: the user then logs in again by password.

The old token stays in the token store until it expires, for this detection.
Logout deletes the token; its cookie is removed on logout or on its next use.
When another request replaced the token of that cookie already, a thief may have the new one, so logout then deletes all remember me tokens of the user.

A login with remember me lasts 30 days by default, counted from the login itself: a login by the cookie does not extend it.
A session which the cookie logged in ends at that moment as well.
When a browser sends several requests with the same cookie at the same time, e.g. when it restores its tabs, that session may end after 8 hours, and the cookie then logs in again.
Configure it by `@SecurityConfig(rememberMeMaxAge)`, as `java.time.Duration` takes it, from one day to one year, e.g. 14 days.

```java
@SecurityConfig(…, rememberMeMaxAge = "P14D")
public class ApplicationConfig {
}
```

With `@SecurityConfig(rememberMeSliding = "true")`, each login by the cookie starts that time again.
Whoever comes back in time then stays logged in, without an absolute maximum, and so does a thief of the cookie until it is noticed.
[NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/aal/#aal1reauth) advises a new login after at most 30 days when one factor is enough, so leave it off, and configure at most 30 days, when you want to follow that.
When your application [needs two factors for everyone](#require-mfa), NIST advises [at most 24 hours](https://pages.nist.gov/800-63-4/sp800-63b/aal/#aal2reauth): set `rememberMeMaxAge = "P1D"` then.

Let your token entity implement [`SecurityToken`](src/main/java/org/omnifaces/security/SecurityToken.java); its javadoc shows the recommended table and Jakarta Persistence entity.
Provide a custom implementation of [`SecurityTokenStore`](src/main/java/org/omnifaces/security/SecurityTokenStore.java) as a CDI bean; its javadoc shows the recommended Jakarta Persistence based implementation.
When using Jakarta Persistence, refer to the user by `getReference` and not by `merge`, which would write its stale state back.

To make every remember me of a user stop working, e.g. when the user asks to forget all devices, call `forgetRememberMe(user)` of `SecurityAuthenticator`, or `forgetRememberMe()` of the `#{security}` managed bean for the logged-in user.
A session which is logged in already stays logged in, see also [Logged-in sessions](#logged-in-sessions).
A password reset, an [undo of an email change](#undo-an-email-change), a password change by `changePassword` and [turning MFA on](#turn-mfa-on-and-off) forget every remember me by themselves, the one of the current device included.
When your application changes the password hash by itself, call `revokeLogins(user)` after it: a session which is logged out because of the new password hash would else log in again by its remember me cookie, and a link which was mailed before would still work.

OmniSecurity provides its own `RememberMeIdentityStore` and your application must not have its own, else its deployment fails.
The cookie is `JREMEMBERMEID`, `HttpOnly`, and `Secure` on a secure request.
Behind a proxy which terminates TLS, configure the server to take the forwarded protocol, else the cookie goes out without `Secure`.
Jakarta Security offers no `SameSite` for it, so the default of the browser applies.

<details open>
<summary><b>Faces</b></summary>

```xml
<h:selectBooleanCheckbox value="#{yourLoginBacking.rememberMe}" />
<h:commandButton value="Login" action="#{security.login(yourLoginBacking.email, yourLoginBacking.password, yourLoginBacking.rememberMe)}">
    <f:ajax execute="@form" render=":messages" />
</h:commandButton>
```

`forgetRememberMe` of the `#{security}` managed bean lets the logged-in user forget all devices, the current one included.
The user stays logged in.
It shows `@SecurityMessages(rememberMeForgotten)`, and throws an exception when nobody is logged in.

```xml
<h:form>
    <h:commandButton value="Forget all devices" action="#{security.forgetRememberMe}">
        <f:ajax render=":messages" />
    </h:commandButton>
</h:form>
<h:messages id="messages" />
```

</details>

<details>
<summary><b>Servlet</b></summary>

In the `doPost` of the `LoginServlet` above, pass it to `loginAndRedirect`.
A checkbox which is not checked sends no parameter.

```java
var email = request.getParameter("email");
var password = request.getParameter("password");
var rememberMe = request.getParameter("rememberMe") != null;

if (!authenticator.loginAndRedirect(email, password, rememberMe)) {
```

</details>

<details>
<summary><b>REST</b></summary>

In the `LoginResource` above, pass it to `login`.
The client sends `rememberMe=true`, and must keep the cookies.

```java
public Response login(@FormParam("email") String email, @FormParam("password") String password, @FormParam("rememberMe") boolean rememberMe) {
    return authenticator.login(email, password, rememberMe) == AuthenticationStatus.SUCCESS
```

</details>

### Links by mail

Email verification, password reset, email change and magic links are links with a one-time token, which OmniSecurity mails to the user.
Configure the absolute URL of your application by `@SecurityConfig(baseURL)`; without it, no link can be sent, and OmniSecurity will log a warning when your application starts.
OmniSecurity builds the links from `baseURL`, never from the request URI.
Use `https` in production, because a link proves control of the email, and a magic link logs in; `http` on a host which is not local will log a warning.
Configuring `baseURL` also lets OmniSecurity refuse WebSocket handshakes from another site, and posts from there by an old browser, see also [Cross-site requests](#cross-site-requests).

```java
@SecurityConfig(…, baseURL = "https://example.com")
public class ApplicationConfig {
}
```

Sending links needs two CDI beans in your application:

- a [`SecurityTokenStore`](src/main/java/org/omnifaces/security/SecurityTokenStore.java) implementation, which stores the hash of each token; its javadoc shows the recommended Jakarta Persistence based implementation
- a [`SecurityMailer`](src/main/java/org/omnifaces/security/SecurityMailer.java) implementation, which mails the links and the [notices of a changed login](#notice-of-a-changed-login); its javadoc shows an example, and tells which methods you need only for magic links and [email changes](#email-change)

When `baseURL` is set, your application does not start without a `SecurityTokenStore`.
There is one exception: a [login by a provider](#login-by-a-provider) needs `baseURL` too, but no links.
So an application with `@SecurityConfig(oauthProviders)` and without a `SecurityMailer` starts without a `SecurityTokenStore`.

The `send...(email)` methods of the `#{security}` managed bean and of `SecurityAuthenticator` create and mail the link in the background, on the default `ManagedExecutorService`, so that the response time does not tell whether an email is registered.
The `#{security}` managed bean shows the same message whether the email is registered or not.
When creating or mailing fails, it will log a warning.
In the background there is no HTTP request, so `SecurityMailer`, `SecurityUserStore` and `SecurityTokenStore` may not be `@RequestScoped`, nor use a `@RequestScoped` bean.
Make them e.g. `@ApplicationScoped`.
The background work runs in a transaction of its own, which does not see a user who is not committed yet.
So call `signUp` and the `send...(email)` methods *outside* the transaction which stores the user, else no mail is sent.
Each call mails the user and replaces the earlier link of that kind, and counts for the [rate limits](#rate-limits).

A link opens its page, by default the `@SecurityConfig(loginPage)`, except the links of an [email change](#email-change), whose pages have no default, with the token as request parameter `token`.
When the page has a request parameter `token` of its own, configure another name by `@SecurityConfig(tokenParameter)`, e.g. `code`, and read `param.code` on the page.
Configure the path on which the browser ends: with the extensionless URLs of [OmniFaces](https://omnifaces.org) that is e.g. `/reset`, not `/reset.xhtml`.
That page gets `Referrer-Policy: strict-origin` and `Cache-Control: no-store`, so the token does not leak to another site or stay in a cache.
It also forbids any page, also of your application itself, to show it in a frame, so that its button cannot be clicked through a disguise.
A link works only once, and stops working once the email of the user changes.
Only the link which [undoes an email change](#undo-an-email-change) works after that change, until the email changes again.

The page of a link needs the token on every submit, so the samples have it as a hidden input: `<h:form>` posts to the page without its query string.
With [OmniFaces](https://omnifaces.org), use `<o:form>` and leave the hidden input out: it posts to the URL with the token.

### Sign-up

You can sign up a user by `signUp(email, password, creator)` of `SecurityAuthenticator`.
OmniSecurity hashes the password and sends the link which verifies the email for you, see also [Links by mail](#links-by-mail).
Your application only needs to store the user, by a lambda.
It can also pass other fields of the form, such as the name:

```java
authenticator.signUp(form.getEmail(), form.getPassword(),
    (normalizedEmail, passwordHash) -> yourUserService.create(normalizedEmail, passwordHash, form.getName()));
```

The lambda gets the normalized email and the password hash, and returns whether it stored the user.
Let `yourUserService.create(...)` return `false` only to refuse an email, e.g. because of its domain: no mail is sent then, and `signUp` still returns `true`, so that an attacker learns nothing.
When anybody may sign up, always return `true`.
An email which is in use already never gets there, and when storing fails, let the exception through.

```java
@ApplicationScoped
@Transactional
public class YourUserService implements SecurityUserStore<User> {

    @PersistenceContext
    private EntityManager entityManager;

    public boolean create(String normalizedEmail, String passwordHash, String name) {
        if (!normalizedEmail.endsWith("@example.com")) {
            return false; // Only employees may sign up.
        }

        var user = new User();
        user.setEmail(normalizedEmail);
        user.setName(name);
        user.setPasswordHash(passwordHash);
        entityManager.persist(user);
        return true;
    }

    // The methods of SecurityUserStore.
}
```

When the email is in use already, the lambda is not called, and the owner of the email gets a password reset link.
The owner then gets in by a new password, also when another person signed up with that email before.
`signUp` returns `true` in both cases, so show the same message: the page then does not tell whether the email is registered.
It returns `false` only when a [rate limit](#rate-limits) refuses the sign-up.
`getLastMessage()` then returns the `@SecurityMessages(tooManyAttempts)`; it is empty when `signUp` returns `true`, because that text is yours.

Mind this:

- Do **not** call `signUp` of `SecurityAuthenticator` within a transaction: the user must be committed when the lambda returns, because the link is made in another thread.
- Put a unique constraint on the email.
  When two requests sign up the same email at the same time, one of them fails on it, and `signUp` then handles the email as in use.
- Validate all fields before you call `signUp`.
  The lambda is called only for a new email, so an exception by e.g. a name which is longer than its column tells that the email is not registered.
  `signUp` itself throws an `IllegalArgumentException` for an email of more than 254 characters, or with a space or a second `@` in quotes, which `@Email` accepts.
- When your application can [block a user](#blocked-users), override `isEmailInUse` of your `SecurityUserStore` implementation, so that it also finds blocked users.

Until the user verified the email, a login fails by default, see also [Email verification](#email-verification).

Optionally, check the strength of the password by [`@SecurePassword`](#password-strength).
When using it, you can register the properties of your sign-up form whose values the password must not be made of by `@SecurePassword.Context` on the class, so that e.g. `Alice1985!` is refused for the name `Alice`.

```java
@SecurePassword.Context(words = { "email", "name" })
public class YourSignUpForm {

    @NotBlank @Email @Size(max = 254)
    private String email;

    @NotBlank @Size(max = 255) // The length of the column.
    private String name;

    @NotNull @SecurePassword
    private String password;

    // Getters and setters.
}
```

<details open>
<summary><b>Faces</b></summary>

OmniFaces `<o:validateBean value="#{yourSignUpBacking.form}">` validates the entire form, anywhere in the `<h:form>`.
`<o:validateEqual>` checks the confirmation of the password.
Add `showMessageFor="@violating"` to `<o:validateBean>` to show its message in an `<h:message>` of the field which is wrong.

```xml
<h:form>
    <h:inputText id="email" value="#{yourSignUpBacking.form.email}" required="true" />
    <h:inputText id="name" value="#{yourSignUpBacking.form.name}" required="true" />
    <h:inputSecret id="password" value="#{yourSignUpBacking.form.password}" required="true" />
    <h:inputSecret id="confirm" required="true" />
    <o:validateEqual components="password confirm" message="Repeat the same password." showMessageFor="confirm" />
    <o:validateBean value="#{yourSignUpBacking.form}" />
    <h:commandButton value="Sign up" action="#{yourSignUpBacking.signUp}">
        <f:ajax execute="@form" render=":messages" />
    </h:commandButton>
</h:form>
<h:messages id="messages" />
```

```java
@Named
@RequestScoped
public class YourSignUpBacking {

    private final YourSignUpForm form = new YourSignUpForm();

    @Inject
    private YourUserService yourUserService;

    @Inject
    private SecurityAuthenticator authenticator;

    public void signUp() {
        authenticator.signUp(form.getEmail(), form.getPassword(),
            (normalizedEmail, passwordHash) -> yourUserService.create(normalizedEmail, passwordHash, form.getName()));
        var message = authenticator.getLastMessage()
            .orElseGet(() -> new SecurityMessage("Open the link in the mail to finish the sign-up.", false));
        var severity = message.isError() ? FacesMessage.SEVERITY_ERROR : FacesMessage.SEVERITY_INFO;
        FacesContext.getCurrentInstance().addMessage(null, new FacesMessage(severity, message.getText(), null));
    }

    public YourSignUpForm getForm() {
        return form;
    }
}
```

Without OmniFaces, `<f:validateWholeBean>` validates it, after the inputs, with the context parameter `jakarta.faces.validator.ENABLE_VALIDATE_WHOLE_BEAN` set to `true` in `web.xml`.
MyFaces skips it unless the constraint, `<f:validateWholeBean>` and an `<f:validateBean>` around the inputs share a validation group other than `Default`.

</details>

<details>
<summary><b>Servlet</b></summary>

Validate the form by the `Validator` of Jakarta Validation.

```java
@WebServlet("/signup")
public class SignUpServlet extends HttpServlet {

    @Inject
    private Validator validator;

    @Inject
    private YourUserService yourUserService;

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        request.getRequestDispatcher("/WEB-INF/signup.jsp").forward(request, response);
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        var form = new YourSignUpForm();
        form.setEmail(request.getParameter("email"));
        form.setName(request.getParameter("name"));
        form.setPassword(request.getParameter("password"));
        var violations = validator.validate(form);

        if (!violations.isEmpty()) {
            request.setAttribute("violations", violations);
            doGet(request, response);
            return;
        }

        authenticator.signUp(form.getEmail(), form.getPassword(),
            (normalizedEmail, passwordHash) -> yourUserService.create(normalizedEmail, passwordHash, form.getName()));
        request.setAttribute("message", authenticator.getLastMessage()
            .orElseGet(() -> new SecurityMessage("Open the link in the mail to finish the sign-up.", false)));
        doGet(request, response);
    }
}
```

</details>

<details>
<summary><b>REST</b></summary>

Jakarta REST validates the form by `@Valid`, e.g. on a `@BeanParam`, and answers a violation by status 400.
The fields of `YourSignUpForm` then also have `@FormParam`.

```java
@Path("")
@RequestScoped
public class SignUpResource {

    @Inject
    private YourUserService yourUserService;

    @Inject
    private SecurityAuthenticator authenticator;

    @POST
    @Path("signup")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response signUp(@Valid @BeanParam YourSignUpForm form) {
        var allowed = authenticator.signUp(form.getEmail(), form.getPassword(),
            (normalizedEmail, passwordHash) -> yourUserService.create(normalizedEmail, passwordHash, form.getName()));
        return allowed
            ? Response.accepted().build()
            : Response.status(Status.TOO_MANY_REQUESTS).build();
    }
}
```

On TomEE, the resource must be a CDI bean, e.g. `@RequestScoped`, else it validates no constraint at all.

</details>

### Email verification

By default, a user cannot log in until the email is verified, see `isEmailVerified()` of `SecurityUser`.
That holds for every login: by password, magic link, provider, your own check and remember me.
So nobody can use an account with the email of another person.

You can turn it off with `@SecurityConfig(emailVerificationRequired = "false")`.
That is discouraged: anybody can then sign up with the email of another person, and use the account in the name of that person.
Your application then decides what such a user may do, by `isEmailVerified()` of the `SecurityUser`.
Only [turning MFA on](#turn-mfa-on-and-off) still needs `true` from `isEmailVerified()`.

[Sign-up](#sign-up) sends the link, and `sendEmailVerification(email)` sends a new one.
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
It shows `@SecurityMessages(emailVerificationSent)`, whether the email is registered or not, or `@SecurityMessages(tooManyAttempts)` when there are too many attempts, see also [Rate limits](#rate-limits).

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
public class SendVerificationServlet extends HttpServlet {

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
public class VerifyServlet extends HttpServlet {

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
public class EmailVerificationResource {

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

#### Automatic login by the verification link

With `@SecurityConfig(emailVerificationAutoLogin = "true")`, verifying the email also logs in, without asking for the password.
That is discouraged, for two reasons:

- Whoever signed up with the email of another person knows the password, and that person would be logged in to that account.
- The login skips the login form, with any second factor which your application added there itself.

The [MFA](#mfa) of OmniSecurity is not affected: a user who has it turned on still needs to enter the code, see also [Ask for the MFA code](#ask-for-the-mfa-code).

### Password reset

A password reset link lets a user who forgot the password set a new one.
Send it by `sendPasswordReset(email)`.
It sends nothing for an unknown email, but does mail a user whose email is not verified: that is how such a user recovers.
The link works for one hour by default: configure it by `@SecurityConfig(passwordResetMaxAge)`, from one minute to one day.

The link opens the page of `@SecurityConfig(passwordResetPage)`, by default the `@SecurityConfig(loginPage)`.
Configure a page of its own, e.g. `/reset.xhtml`.
On that page:

- Show whose password the link resets, by `getPasswordResetUser(token)`, which does not use the link up.
- Let a form set the new password by `resetPassword(token, newPassword)`.
- Check the strength of the password in that form, e.g. by [`@SecurePassword`](#password-strength).

The user then logs in with the new password, which also lets the browser offer to save it.

<details open>
<summary><b>Faces</b></summary>

This form sends the link.
It shows `@SecurityMessages(passwordResetSent)`, whether the email is registered or not, or `@SecurityMessages(tooManyAttempts)` when there are too many attempts, see also [Rate limits](#rate-limits).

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
public class ForgotPasswordServlet extends HttpServlet {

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
public class ResetPasswordServlet extends HttpServlet {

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
With the token in the form, some servers do not let `@SecurePassword` see it, so that it accepts the email of the user.

```java
@Path("")
@RequestScoped
@Consumes(MediaType.APPLICATION_FORM_URLENCODED)
public class PasswordResetResource {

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

#### What a password reset does

The link proves that the user controls the email, so a reset takes the account back from anybody else:

- It stores the hash of the new password by `updatePasswordHash` of your `SecurityUserStore` implementation, and marks the email verified.
- It unblocks the password, when you [block it after too many failures](#block-the-password-after-too-many-failures).
- It forgets every [remember me](#remember-me) of the user, and deletes all its links, except the one which [undoes an email change](#undo-an-email-change).
- It unlinks every [login by a provider](#login-by-a-provider), because whoever linked it need not be the one who controls the email.
  The user can link it again.
- It logs out a caller who is logged in as the user at once, and every other session of the user on its next request, see also [Logged-in sessions](#logged-in-sessions).
- It mails the user a [notice](#notice-of-a-changed-login).

Your `Security*Store` implementations must commit by themselves, so do **not** call `resetPassword` of `SecurityAuthenticator` within a transaction.

#### Automatic login by the password reset

By default, a reset does not log in, as the [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html) advises.
With `@SecurityConfig(passwordResetAutoLogin = "true")`, it does.
That is discouraged: the login skips the login form, with any second factor which your application added there itself, so whoever can read the mail could take over the account.

The [MFA](#mfa) of OmniSecurity is not affected: a user who has it turned on still needs to enter the code, see also [Ask for the MFA code](#ask-for-the-mfa-code).

### Email change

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
public class ApplicationConfig {
}
```

By default, this also requires `emailChangeUndoPage`: when `baseURL` is set, your application does not start without it.
To turn the undo off, set `emailChangeUndoGracePeriod = "0"`, which is discouraged, see also [Undo an email change](#undo-an-email-change).

You need to implement these methods, whose javadoc shows an example:

- `updateEmail` of your [`SecurityUserStore`](src/main/java/org/omnifaces/security/SecurityUserStore.java) implementation, which stores the new email as verified
- `updatePasswordHash` of your `SecurityUserStore` implementation, which stores the new password of an undo; only with an undo
- `persist` with an email of your [`SecurityTokenStore`](src/main/java/org/omnifaces/security/SecurityTokenStore.java) implementation, and `getEmail` of your [`SecurityToken`](src/main/java/org/omnifaces/security/SecurityToken.java) entity, which keep the new email in the optional `email` column of the token table, so that it is not in the link and your access log
- `sendEmailChange` of your [`SecurityMailer`](src/main/java/org/omnifaces/security/SecurityMailer.java) implementation, which mails the link to the new email
- `sendEmailChangeNotice` of your `SecurityMailer` implementation, which mails a notice to the old email, so that the user knows of a change by somebody else; it gets the link which undoes the change, if there is one
- `sendEmailChangeUndoNotice` of your `SecurityMailer` implementation, which mails a notice to the email which an undo took away; only with an undo

When one of these is missing in a store or mailer, your application does not start.
It cannot check that for a store or mailer which a CDI producer creates, without a `baseURL`, or when the `emailChangePage` is a `#{...}` expression; with such an `emailChangeUndoPage`, it skips the methods which only an undo needs.
A missing `getEmail` shows only once the user opens the link.

Asking for the current password makes sure that a stolen session is not enough.
A user without a password cannot change the email this way: let such a user set a password by a [password reset](#password-reset) first.
When another user has the new email already, no mail goes out, and the user sees the same message, so it does not tell that the email is registered.

A user who has [MFA](#mfa) on also needs a code: use `sendEmailChange(currentPassword, newEmail, code)`, with a code of the authenticator app or a recovery code.
So a thief who has the session and the password still cannot change the email.
This method ignores the code of a user without MFA, so you can use the same `sendEmailChange` method for all users.

Only the user who asked for the link can use it, and must be logged in.
So when the user made a typo, whoever receives the mail cannot take over the account.
The user stays logged in, and keeps the password, MFA, remember me and linked providers.
A password change, a password reset and `revokeLogins(user)` make the link stop working.

When your application lets `getCallerUniqueId` return the email, it cannot use this, because the caller unique ID of a user may never change.
So first let `getCallerUniqueId` return an ID which never changes, such as the primary key, as its [javadoc](src/main/java/org/omnifaces/security/SecurityUser.java) recommends.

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
The field for the code shows only for a user who has [MFA](#mfa) on.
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

#### Undo an email change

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
public class ApplicationConfig {
}
```

The `emailChangeUndoPage` must be public, because the user cannot log in at that moment.
On that page:

- Show the old email by `getEmailChangeUndo(token)`, which does not use the link up.
- Let a form set a new password by `undoEmailChange(token, newPassword)`, and check its strength, e.g. by [`@SecurePassword`](#password-strength).

An undo restores the old email, and further does [what a password reset does](#what-a-password-reset-does).
It does not log in.
The user can change the email again at once, which starts a new period.
A notice goes to the email which the user had until then.

The link works for the `@SecurityConfig(emailChangeUndoGracePeriod)`, by default `P7D`, from one day to 30 days.
In that time:

- The user cannot change the email again, so there is never more than one such link.
  Changing back to the old email is always allowed, and ends the link.
  To disallow another change for a longer time, implement your own check: store the time of the change in `updateEmail` of your `SecurityUserStore` implementation, and check it before you call `sendEmailChange`.
- Nobody else gets the old email by `signUp`, by a [login by a provider](#login-by-a-provider) or by an email change.
  That includes the email with another `+tag`, but no other ways to write it, such as with other dots.
  When several users share one mailbox by such tags, the other tags are free again once the first change is over; each user keeps the own old email.
  When your application signs up users by itself, it can still give the old email to another user, and the undo then fails.
- Whoever can read the old mailbox can take the account back, so do not choose it longer than needed.
- A password change, a password reset and `revokeLogins(user)` do not end the link, because a thief can do these too.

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

### Magic link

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
It shows `@SecurityMessages(magicLinkSent)`, whether the email is registered or not, or `@SecurityMessages(tooManyAttempts)` when there are too many attempts, see also [Rate limits](#rate-limits).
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
public class SendMagicLinkServlet extends HttpServlet {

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
public class MagicLinkServlet extends HttpServlet {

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
public class MagicLinkResource {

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

#### Automatic login by the magic link

With `@SecurityConfig(magicLinkAutoLogin = "true")`, opening the link logs in by itself, and redirects as the login does.
That is discouraged, for two reasons, which the button avoids:

- A mail scanner which opens the link uses it up before the user does.
- One click on a link which an attacker sends, to the account of the attacker, logs the victim in as the attacker (login CSRF).

Do not give the session cookie `SameSite=Strict` then.
After a click on another site, such as webmail, the browser leaves the cookie out of the redirect, so the user looks logged out while the link is used up.

The [MFA](#mfa) of OmniSecurity is not affected: a user who has it turned on still needs to enter the code, see also [Ask for the MFA code](#ask-for-the-mfa-code).

The page of the link still renders when the login fails, so let it tell why:

| Reason | Faces | Without Faces |
|---|---|---|
| The link is used or expired | `#{not empty param.token and empty security.getMagicLinkUser(param.token)}` | `getMagicLinkUser(token)` is empty |
| The user must [log in by your own check](#required-mfa-and-your-own-check) | `#{security.mfaSetupRefused}` | `isMfaSetupRefused()` |
| The user must verify the email to [set up MFA](#require-mfa) | `#{security.emailNotVerified}` | `isEmailNotVerified()` |

In the last two cases, the link is used up as well, so check them first.
Without Faces, `getLastMessage()` returns the message for the reason, which is the `@SecurityMessages(loginFailed)` for a link which is used or expired.

### Login by a provider

A user can log in with an account elsewhere, such as Google, by OAuth 2.0.
OmniSecurity supports Google, GitHub, LinkedIn, Microsoft and Facebook out of the box: they need only the client ID and secret which you get there, because they already have a default name and predefined URLs.
Any other provider has the type `CUSTOM`, and needs an explicit `name` and its URLs; `userInfoURL` only without a `SecurityOAuthUserFinder`.
You can use `@SecurityConfig(oauthProviders)` to set multiple `@SecurityOAuthProvider` configurations.
`@SecurityConfig(baseURL)` is required: without it, your application fails to start.
The provider types are in the enum [`SecurityOAuthProviderType`](src/main/java/org/omnifaces/security/SecurityOAuthProviderType.java); import them statically for the short form below.

```java
@SecurityConfig(
    baseURL = "https://example.com",
    oauthProviders = {
        @SecurityOAuthProvider(
            type = GOOGLE,
            clientId = "${config:google.id}",
            clientSecret = "${config:google.secret}"),
        @SecurityOAuthProvider(
            type = CUSTOM, name = "acme",
            clientId = "${config:acme.id}",
            clientSecret = "${config:acme.secret}",
            authorizationURL = "https://acme.example/authorize",
            tokenURL = "https://acme.example/token",
            userInfoURL = "https://acme.example/userinfo")
    })
public class ApplicationConfig {
}
```

Each provider has a unique name, by which your pages and your code refer to it, such as `loginByProvider('google')` of the `#{security}` managed bean.
The built-in providers have their `type` in lower case as default `name`, e.g. `google` for `GOOGLE`.
You can explicitly set a different `name` in order to have two providers of the same `type`, such as two tenants of Microsoft.
The name consists of at most 32 lower case letters, digits and hyphens, and does not support expressions.
Choose it with care: your [`SecurityExternalLoginStore`](#store-the-external-logins) implementation stores it with each link between a user and a provider, and it is part of the redirect URI which you register at the provider.
Changing it later requires an update of the database, see also [Rename a provider](#rename-a-provider).

Register the redirect URI at the provider: `baseURL`, `/oauth/` and the name, such as `https://example.com/oauth/google`.
With `baseURL`, OmniSecurity also refuses WebSocket handshakes from another site, and posts from there by an old browser, see also [Cross-site requests](#cross-site-requests).
For another path, set `@SecurityConfig(oauthCallbackPath)`, by default `/oauth/{name}`; it must contain `{name}`.
For example `oauthCallbackPath = "/foo/{name}/bar"` changes it to `https://example.com/foo/google/bar`.
OmniSecurity listens on that path by itself, so your application needs no page nor servlet there.
Keep the path out of the security constraints of `web.xml`, and do not give the session cookie `SameSite=Strict`, because the browser then leaves the session out when the provider sends the user back.

A custom provider takes the client ID and secret in the body of the token request.
Its user info is a JSON object with the claims `sub`, `email` and `email_verified`; name others by `subjectClaim`, `emailClaim` and `emailVerifiedClaim`.
For any other user info, provide a [`SecurityOAuthUserFinder`](src/main/java/org/omnifaces/security/SecurityOAuthUserFinder.java) implementation as a CDI bean.
It gets the access token; its javadoc shows an example.

To log in users whom your application verifies by itself, e.g. by a passkey, see [Login by your own check](#login-by-your-own-check).

#### Store the external logins

Provide a custom implementation of [`SecurityExternalLoginStore`](src/main/java/org/omnifaces/security/SecurityExternalLoginStore.java) as a CDI bean, which links a login by a provider to a user.
Its javadoc shows the recommended table, and a Jakarta Persistence entity and implementation.
A user is found by the ID at the provider, never by the email, because an email can change or be given to another person.

When nobody is linked to the login yet, this happens:

| Email of the provider | User with that email | Result |
|---|---|---|
| none | | refused |
| verified | none | `createUser` signs the user up, who is then logged in |
| not verified | none | the same, but the user gets a verification link, and logs in after that |
| verified | exists | the user first logs in another way, and then confirms the link |
| not verified | exists | refused; the user can link the login from an account page, see also [Link and unlink a provider](#link-and-unlink-a-provider) |

By default, `createUser` of `SecurityExternalLoginStore` returns nothing, and nobody can sign up by a provider; implement it when you want that.
Google, GitHub and LinkedIn tell in the JSON response whether the email is verified; Microsoft and Facebook do not, so theirs counts as not verified.
When a user with that email exists, OmniSecurity does not offer to link a login whose email is not verified: that email may be of somebody else, and one wrong click would give a stranger the account.

#### Trigger a login by a provider

You can use `loginByProvider(name)` of `SecurityAuthenticator` to redirect to the login provider.
After the login there, the browser goes to the page which asked for login, as after any login.
When the user has [MFA](#mfa) on, it asks for the code first.
`loginByProvider(name, true)` also remembers the login, see also [Remember me](#remember-me).
When the login fails, or the user cancels it, it goes back to the `@SecurityConfig(loginPage)`.

When the login is not linked yet, but a user with the same email exists, and the provider verified that email, then the login page asks to log in as usual, such as by password.
After that login, in the same session and within 10 minutes, OmniSecurity goes to the page of `@SecurityConfig(providerLinkPage)`, by default the `@SecurityConfig(loginPage)`, which asks whether to link the login by the provider.
Show the provider and the email on that page, because on a shared computer it may be the login of somebody else.

<details open>
<summary><b>Faces</b></summary>

The login page shows by itself why a login by a provider failed, in `<h:messages>`.
When the login is linked to no user, it shows `@SecurityMessages(providerNotLinked)`.

```xml
<c:if test="#{empty security.providerLink}">
    <h:form>
        <h:commandButton value="Login with Google" action="#{security.loginByProvider('google')}">
            <f:ajax render=":messages" />
        </h:commandButton>
    </h:form>
</c:if>
<c:if test="#{not empty security.providerLink}">
    <h:form>
        <p>
            A moment ago you tried to log in by #{security.providerLink.provider} as #{security.providerLink.email}, which is not linked to your account.
            Do you want to link it, so that you can log in by it from now on?
        </p>
        <h:commandButton value="Link" action="#{security.confirmProviderLink}">
            <f:ajax />
        </h:commandButton>
        <h:commandButton value="Not now" action="#{security.cancelProviderLink}">
            <f:ajax />
        </h:commandButton>
    </h:form>
</c:if>
<h:messages id="messages" />
```

</details>

<details>
<summary><b>Servlet</b></summary>

```java
@WebServlet("/login-by-provider")
public class ProviderLoginServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        authenticator.loginByProvider("google");
    }
}
```

The login page asks `consumeProviderStatus()` why a login by a provider failed; see [`SecurityProviderStatus`](src/main/java/org/omnifaces/security/SecurityProviderStatus.java) for the reasons.
Call it in the `doGet` of the `LoginServlet` above, before `getLastMessage()`, which then returns the message for it.
This servlet is the page which asks whether to link the login, by `@SecurityConfig(providerLinkPage = "/link-provider")`.
`confirmProviderLink` throws an exception when nobody is logged in, e.g. once the session expired, so protect this URL as well.

```java
@WebServlet("/link-provider")
public class ProviderLinkServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        request.setAttribute("link", authenticator.getProviderLink().orElse(null));
        request.setAttribute("message", authenticator.getLastMessage().orElse(null));
        request.getRequestDispatcher("/WEB-INF/link-provider.jsp").forward(request, response);
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        if (request.getParameter("confirm") == null) {
            authenticator.cancelProviderLink();
        }
        else if (!authenticator.confirmProviderLink()) {
            doGet(request, response);
            return;
        }

        response.sendRedirect(authenticator.consumeContinueURL());
    }
}
```

</details>

<details>
<summary><b>REST</b></summary>

The browser itself must go to the provider, so the script opens the URI which this resource returns, by `window.location`.
The provider sends the browser back to your application, which is then logged in by its session.
`confirm` throws an exception when nobody is logged in, so protect its URL, e.g. `/api/provider/confirm` when `/api` is the `@ApplicationPath`, and leave the others public.

```java
@Path("provider")
@RequestScoped
public class ProviderResource {

    @Inject
    private SecurityAuthenticator authenticator;

    @POST
    @Path("login")
    @Produces(MediaType.TEXT_PLAIN)
    public String login() {
        return authenticator.createProviderLoginURI("google", false).toString();
    }

    @GET
    @Path("status")
    @Produces(MediaType.TEXT_PLAIN)
    public String status() {
        return authenticator.consumeProviderStatus().map(Enum::name).orElse("");
    }

    @GET
    @Path("link")
    @Produces(MediaType.APPLICATION_JSON)
    public SecurityProviderLink link() {
        return authenticator.getProviderLink().orElse(null);
    }

    @POST
    @Path("confirm")
    public Response confirm() {
        return authenticator.confirmProviderLink()
            ? Response.noContent().build()
            : Response.status(Status.CONFLICT).build();
    }
}
```

</details>

#### Link and unlink a provider

A logged-in user can also link a login by a provider from an account page, with any email.
It asks for the current password, so that a stolen session cannot add a login of the thief.
The user gets a [notice](#notice-of-a-changed-login) of a new link, and of a removed one.
A user without a password, e.g. one who signed up by a provider, cannot link another one this way: let such a user set a password by a [password reset](#password-reset) first.
That also works after unlinking the last provider.
The reset unlinks every provider, so the user links them again afterwards, by the new password.
Unlinking a provider also forgets every [remember me](#remember-me) of the user, except the one of the current device.
A session which is logged in already stays logged in; to log out every other session as well, change the password.

<details open>
<summary><b>Faces</b></summary>

```xml
<h:form>
    <h:panelGroup id="google" layout="block">
        <h:commandButton value="Unlink Google" action="#{security.unlinkProvider('google')}"
            rendered="#{security.linkedProviders.contains('google')}">
            <f:ajax render="google :messages" />
        </h:commandButton>
        <ui:fragment rendered="#{security.isProviderLinkable('google')}">
            <h:inputSecret value="#{yourAccountBacking.password}" autocomplete="current-password" />
            <h:commandButton value="Link Google" action="#{security.linkProvider('google', yourAccountBacking.password)}">
                <f:ajax execute="@form" render=":messages" />
            </h:commandButton>
        </ui:fragment>
    </h:panelGroup>
</h:form>
<h:messages id="messages" />
```

After linking, the page shows `@SecurityMessages(providerLinked)`, or `@SecurityMessages(providerLinkFailed)` when it failed.
After unlinking, it shows `@SecurityMessages(providerUnlinked)`.

</details>

<details>
<summary><b>Servlet</b></summary>

After linking, the browser returns to the page with the form, where `consumeProviderStatus()` tells whether it is linked, and `getLastMessage()` has the message for it.

```java
@WebServlet("/user/providers")
public class ProvidersServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        authenticator.consumeProviderStatus(); // After it, getLastMessage() tells how the linking ended.
        request.setAttribute("message", authenticator.getLastMessage().orElse(null));
        request.setAttribute("linked", authenticator.getLinkedProviders());
        request.getRequestDispatcher("/WEB-INF/providers.jsp").forward(request, response);
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        if (request.getParameter("unlink") != null) {
            authenticator.unlinkProvider("google");
        }
        else if (authenticator.linkProvider("google", request.getParameter("password"))) {
            return;
        }

        doGet(request, response);
    }
}
```

</details>

<details>
<summary><b>REST</b></summary>

Protect the URL here as well, e.g. `/api/user/*` when `/api` is the `@ApplicationPath`.

```java
@Path("user/providers")
@RequestScoped
public class ProvidersResource {

    @Inject
    private SecurityAuthenticator authenticator;

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    public List<String> linked() {
        return authenticator.getLinkedProviders();
    }

    @POST
    @Path("google")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Produces(MediaType.TEXT_PLAIN)
    public Response link(@FormParam("password") String password) {
        return authenticator.createProviderLinkURI("google", password)
            .map(uri -> Response.ok(uri.toString()).build())
            .orElseGet(() -> Response.status(Status.FORBIDDEN).build());
    }

    @DELETE
    @Path("google")
    public void unlink() {
        authenticator.unlinkProvider("google");
    }
}
```

</details>

#### Rename a provider

When you change the name of a provider, the stored links must change with it, else its users can no longer log in by it.
For example, from `acme` to `acme-eu`:

1. Register the new redirect URI at the provider, such as `https://example.com/oauth/acme-eu`, next to the old one.
2. Change the name in `@SecurityOAuthProvider`, and in your pages and code, such as `loginByProvider('acme')`.
3. Stop the application, and rename the stored links.
   With the recommended table, and `external_login` as its name:

   ```sql
   UPDATE external_login SET provider = 'acme-eu' WHERE provider = 'acme';
   ```

4. Start the new version, and remove the old redirect URI at the provider.

Keep the same client ID: some providers give a user another ID for another client, and the stored links then match nobody.
Never give the old name to another provider while links with that name are still stored: an ID of the one could then log in as a user of the other.

### MFA

A user can protect its login by a second step: a 6-digit code of an authenticator app, such as [Google Authenticator](https://support.google.com/accounts/answer/1066447), by TOTP, time-based one-time password ([RFC 6238](https://www.rfc-editor.org/rfc/rfc6238)).
A login by password, link or provider then asks for a code; a login by [your own check](#login-by-your-own-check) does not.
A [change of the email](#email-change) asks for a code too.
Ten recovery codes stand in for the app when the phone is lost, each once.

There is no single setting which enables MFA.
Your application supports it once it has all of these:

1. a `SecurityUser` which is fully implemented as its [javadoc](src/main/java/org/omnifaces/security/SecurityUser.java) shows, including the default method `getTotpSecret`;
2. a `SecurityUserStore` which is fully implemented as its [javadoc](src/main/java/org/omnifaces/security/SecurityUserStore.java) shows, including the default methods `createTotpSecret`, `updateTotpTimeStep` and `deleteTotpSecret`;
3. a `SecurityTokenStore` which is fully implemented as its [javadoc](src/main/java/org/omnifaces/security/SecurityTokenStore.java) shows, including the default method `replace`, for the recovery codes;
4. an application-wide key configured in `@SecurityConfig(totpSecretKey)`;
5. a page where a logged-in user turns MFA on, usually an account page;
6. the page of `@SecurityConfig(mfaPage)`, by default the `@SecurityConfig(loginPage)`, which asks for the code.

The sections below explain parts 4 to 6.
By default, each user is then free to turn MFA on; you can also [require it](#require-mfa).

When a part of 1 to 4 is missing, turning MFA on fails with an exception, and the user keeps logging in without MFA.
Only a missing `deleteTotpSecret` fails later: when the user turns MFA off, or when turning it on fails halfway, which then leaves the secret stored.
OmniSecurity does not check parts 5 and 6; those are up to your application.
Without a page which asks for the code, a user with MFA cannot log in.

#### Configure the TOTP secret key

The server must be able to read the secret, so it cannot be hashed.
OmniSecurity encrypts it, so that a leaked database does not leak it, and your `SecurityUserStore` implementation stores the encrypted text as is.
MFA needs a key for that: 32 random bytes as Base64, e.g. of `openssl rand -base64 32`.

```java
@SecurityConfig(…, totpSecretKey = "${config:totp.key}")
```

Keep the key out of the database and the source code, and make a backup of it.
With another key, the stored secrets cannot be decrypted any more: a code of the authenticator app then fails with an exception, and only recovery codes work.

When the key is lost or leaked, reset MFA for all users: clear their secrets and delete their recovery codes, together with the change of the key.
With the recommended tables, and `credentials` and `login_token` as their names:

```sql
UPDATE credentials SET totp_secret = NULL;
DELETE FROM login_token WHERE type = 'RECOVERY_CODE';
```

Do this while the application is down, so that no second-level cache keeps the old secrets.
Each user who had MFA is then logged out, logs in without a code, and can turn MFA on again with a new QR code.
Until then, the password alone is enough, also for an attacker who knows it, so tell your users.

#### Turn MFA on and off

On a page for logged-in users, let the user turn MFA on and off for their own login.
To turn it on, the user scans a QR code with the authenticator app, and enters the first code of the app together with the current password.
The password is needed so that a stolen session cannot lock out the user.
The user gets a [notice](#notice-of-a-changed-login) when MFA is turned on or off, and when the recovery codes are replaced.
A user without a password cannot turn MFA on this way: let such a user set a password by a [password reset](#password-reset) first.
When your application has no passwords at all, [require MFA](#require-mfa): the user then sets it up during the login, without password.

The `isEmailVerified()` of `SecurityUser` also needs to return `true`, even with `@SecurityConfig(emailVerificationRequired = "false")`.
Else someone could sign up with the email of another person, turn MFA on, and so lock out that person.
[Login](#login) tells when `isEmailVerified()` may return a hardcoded `true`.

`getTotpSetup()` of `SecurityAuthenticator`, or `#{security.totpSetup}` in Faces, returns the `uri` for the QR code, and the `secret` to type when the user cannot scan it.
It returns nothing when the user has MFA already, has no verified email, or has no password.
`isMfaSetupAvailable()` of `SecurityAuthenticator`, or `#{security.mfaSetupAvailable}` in Faces, tells the same without making a secret, so that the page can hide the form.
The app shows the codes under the host of `@SecurityConfig(baseURL)`, or of the request when that is not set.
Set `@SecurityConfig(totpIssuer = "My Shop")` to show the name of your application.

Whoever has the `uri` or the `secret` can make valid codes from then on, so keep both private:

- Draw the QR code in the page or on the server: in Faces by `<o:qrCode>` of [OmniFaces](https://omnifaces.org) 5.6 or newer, elsewhere by its `QrCodes.toSvg` or any other library.
  Never send the `uri` to a web service which draws QR codes.
- Do not keep the `uri` or the `secret` in the session, also not by a `@SessionScoped` or `@ViewScoped` bean: the server may store sessions on disk or share them in a cluster.
  OmniSecurity removes its own copy from the session once MFA is on.
- Hide both until the user asks for them, e.g. in a closed `<details>`, because somebody may look along or see a shared screen.
  Tell the user to turn MFA off and on again when somebody may have seen them.

Turning MFA on returns the recovery codes.
They show once, in the response of the request which made them.
Each response with the `uri`, the `secret` or the recovery codes gets `Cache-Control: no-store`.
When you [turn that off for logged-in sessions](#private-pages-and-the-back-button), a servlet or REST endpoint must call `getTotpSetup()`, `enableMfa` and `replaceRecoveryCodes` before it writes the response.

<details open>
<summary><b>Faces</b></summary>

Do not draw the QR code by `<p:barcode type="qr">` of PrimeFaces: it keeps the `uri` in the session until the session ends.
Turning MFA off shows `@SecurityMessages(mfaDisabled)`.

```xml
<h:panelGroup id="mfa" layout="block">
    <h:form>
        <ui:fragment rendered="#{security.mfaSetupAvailable}">
            <p>Show the QR code when you're ready to scan it, and make sure no other person or camera can see it.</p>
            <details>
                <summary>Show the QR code</summary>
                <o:qrCode value="#{security.totpSetup.uri}" alt="QR code for your authenticator app" />
                <p>Or type this key: #{security.totpSetup.secret}</p>
            </details>
            <h:inputSecret value="#{yourMfaBacking.password}" />
            <h:inputText value="#{yourMfaBacking.enableCode}" autocomplete="one-time-code" />
            <h:commandButton value="Turn on" action="#{security.enableMfa(yourMfaBacking.password, yourMfaBacking.enableCode)}">
                <f:ajax execute="@form" render=":mfa :messages" />
            </h:commandButton>
        </ui:fragment>
        <ui:fragment rendered="#{security.mfaEnabled}">
            <h:inputText value="#{yourMfaBacking.code}" autocomplete="one-time-code" />
            <h:commandButton value="Turn off" action="#{security.disableMfa(yourMfaBacking.code)}">
                <f:ajax execute="@form" render=":mfa :messages" />
            </h:commandButton>
            <h:commandButton value="New recovery codes" action="#{security.replaceRecoveryCodes(yourMfaBacking.code)}">
                <f:ajax execute="@form" render=":mfa :messages" />
            </h:commandButton>
        </ui:fragment>
    </h:form>
    <ui:fragment rendered="#{not empty security.recoveryCodes}">
        <p>Store these recovery codes in a safe place. Each works once when you do not have your phone. They are not shown again.</p>
        <ui:repeat value="#{security.recoveryCodes}" var="recoveryCode">
            <code>#{recoveryCode}</code><br />
        </ui:repeat>
    </ui:fragment>
</h:panelGroup>
<h:messages id="messages" />
```

OmniSecurity sets the `Cache-Control` header before the page renders, unless you [turn that off](#private-pages-and-the-back-button).
On a long page, it can then be too late for the header when the secret shows: OmniSecurity throws an exception for that [during development](#development-stage), and else logs a warning.
In that case, map the [`CacheControlFilter`](https://showcase.omnifaces.org/filters/CacheControlFilter) of OmniFaces to the page.

</details>

<details>
<summary><b>Servlet</b></summary>

Protect the URL of this servlet, because `disableMfa` and `replaceRecoveryCodes` throw an exception when nobody is logged in.
`enableMfa` and `replaceRecoveryCodes` return an empty list on failure, and `disableMfa` returns `false`.

```java
@WebServlet("/user/mfa")
public class UserMfaServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        request.setAttribute("setup", authenticator.getTotpSetup().orElse(null));
        request.setAttribute("message", authenticator.getLastMessage().orElse(null));
        request.getRequestDispatcher("/WEB-INF/user-mfa.jsp").forward(request, response);
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        var password = request.getParameter("password");
        var code = request.getParameter("code");

        switch (String.valueOf(request.getParameter("action"))) {
            case "enable" -> request.setAttribute("recoveryCodes", authenticator.enableMfa(password, code));
            case "disable" -> authenticator.disableMfa(code);
            case "replace" -> request.setAttribute("recoveryCodes", authenticator.replaceRecoveryCodes(code));
            default -> throw new IllegalArgumentException("action");
        }

        doGet(request, response);
    }
}
```

</details>

<details>
<summary><b>REST</b></summary>

Protect the URLs of `user/mfa/recovery-codes` and `user/mfa/disable`, e.g. by `/api/user/*` when `/api` is the `@ApplicationPath`.
The other two must stay open when you [require MFA](#require-mfa), because the user then sets it up during the login.

```java
@Path("")
@RequestScoped
@Consumes(MediaType.APPLICATION_FORM_URLENCODED)
public class MfaResource {

    @Inject
    private SecurityAuthenticator authenticator;

    @GET
    @Path("mfa/setup")
    @Produces(MediaType.APPLICATION_JSON)
    public Response setup() {
        return authenticator.getTotpSetup()
            .map(setup -> Response.ok(Map.of("secret", setup.getSecret(), "uri", setup.getUri().toString())).build())
            .orElseGet(() -> Response.status(Status.NOT_FOUND).build());
    }

    @POST
    @Path("mfa/enable")
    @Produces(MediaType.APPLICATION_JSON)
    public Response enable(@FormParam("password") String password, @FormParam("code") String code) {
        return respond(authenticator.enableMfa(password, code));
    }

    @POST
    @Path("user/mfa/recovery-codes")
    @Produces(MediaType.APPLICATION_JSON)
    public Response replaceRecoveryCodes(@FormParam("code") String code) {
        return respond(authenticator.replaceRecoveryCodes(code));
    }

    @POST
    @Path("user/mfa/disable")
    public Response disable(@FormParam("code") String code) {
        return authenticator.disableMfa(code)
            ? Response.noContent().build()
            : Response.status(Status.FORBIDDEN).build();
    }

    private static Response respond(List<String> recoveryCodes) {
        return recoveryCodes.isEmpty()
            ? Response.status(Status.FORBIDDEN).build()
            : Response.ok(recoveryCodes).build();
    }
}
```

</details>

Turning MFA on or off logs out the other sessions of the user, see also [Logged-in sessions](#logged-in-sessions).
Turning it on also forgets every remember me, the one of the current device included.

To move to another phone, the user turns MFA off and on again.
When a user lost both the phone and the recovery codes, let an administrator check who it is, and let your application call `deleteTotpSecret(user)` of your `SecurityUserStore` implementation.

A change of the email does not turn MFA off, and neither does its [undo](#undo-an-email-change).
So never store a new email which is not verified yet: the user could else give the account the email of another person, who is then locked out.
Let the user [change the email](#email-change) by `sendEmailChange`, which stores it only once it is verified.

#### Ask for the MFA code

After the password, the link or the provider, OmniSecurity goes to the page of `@SecurityConfig(mfaPage)`.
Nobody is logged in yet: the login waits in the session, for 10 minutes by default, see `@SecurityConfig(mfaMaxAge)`.
A recovery code goes in the same field as a code of the app.
After the code, the browser goes to the page which asked for login, as after any login.

A login by remember me cookie asks for no code, because the cookie only comes with a login by code or by [your own check](#login-by-your-own-check).
A password reset leaves MFA on.
With `@SecurityConfig(passwordResetAutoLogin = "true")` or `@SecurityConfig(emailVerificationAutoLogin = "true")`, the link asks for the code, or for the setup, as well.
The `#{security}` managed bean then goes to the page of `@SecurityConfig(mfaPage)` by itself.
Without Faces, `resetPassword` and `verifyEmail` return `true`, also when nobody is logged in yet, so check `isMfaPending()`, `isMfaSetupPending()` and `isMfaSetupRefused()` of `SecurityAuthenticator` after them.
The `getUser()` of `SecurityAuthenticator` tells whether the user is logged in.

The codes have a limit of their own, `@SecurityConfig(mfaRateLimit)`, see also [Rate limits](#rate-limits).
This limit slows down guessing.
To stop it after a number of failures in a row, [block the password](#block-the-password-after-too-many-failures); that does not stop the codes of a login by magic link or by a provider.
Whoever knows the password can keep the user out by using up the limit; a password reset ends that.

<details open>
<summary><b>Faces</b></summary>

Let the page ask for the code when `#{security.mfaPending}`.
A refused code shows `@SecurityMessages(mfaFailed)`, or `@SecurityMessages(tooManyAttempts)` when there are too many attempts.

```xml
<c:if test="#{security.mfaPending}">
    <h:form>
        <h:inputText value="#{yourLoginBacking.code}" autocomplete="one-time-code" />
        <h:commandButton value="Login" action="#{security.loginByCode(yourLoginBacking.code)}">
            <f:ajax execute="@form" render=":messages" />
        </h:commandButton>
    </h:form>
</c:if>
<h:messages id="messages" />
```

</details>

<details>
<summary><b>Servlet</b></summary>

This servlet is the page of `@SecurityConfig(mfaPage = "/mfa")`, to which `loginAndRedirect` and `loginByMagicLinkAndRedirect` go as well.
It asks for the code, or offers the setup to a user who [must have MFA](#require-mfa).
Its JSP uses four request attributes: it shows the `message`, and `setup` as QR code when present, else the field for the code.
After the setup, it shows `recoveryCodes` and a link to `continueURL`.
Without a [login by a provider](#login-by-a-provider), that URL is always `consumeContinueURL()`.

```java
@WebServlet("/mfa")
public class MfaServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        request.setAttribute("setup", authenticator.getTotpSetup().orElse(null));
        request.setAttribute("message", authenticator.getLastMessage().orElse(null));
        request.getRequestDispatcher("/WEB-INF/mfa.jsp").forward(request, response);
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        var code = request.getParameter("code");

        if (authenticator.isMfaSetupPending()) {
            var recoveryCodes = authenticator.enableMfa(code);

            if (!recoveryCodes.isEmpty()) {
                request.setAttribute("recoveryCodes", recoveryCodes);
                request.setAttribute("continueURL", authenticator.getProviderLink().isPresent()
                    ? request.getContextPath() + "/link-provider"
                    : authenticator.consumeContinueURL());
                request.getRequestDispatcher("/WEB-INF/mfa.jsp").forward(request, response);
                return;
            }
        }
        else if (authenticator.loginByCodeAndRedirect(code)) {
            return;
        }

        doGet(request, response);
    }
}
```

</details>

<details>
<summary><b>REST</b></summary>

`login` and `loginByMagicLink` return `SEND_FAILURE` while the login waits for its second step.
`isMfaPending()` then tells that a code is needed, and `isMfaSetupPending()` that the user must set up MFA first.
When no login waits, `isMfaSetupRefused()` tells that the user must log in by your own check, see also [Required MFA and your own check](#required-mfa-and-your-own-check).
The login waits in the session, so the client must keep the session cookie.
This resource takes the place of the `LoginResource` of [Login](#login), and answers status 401 with the next step.

```java
@Path("")
@RequestScoped
@Consumes(MediaType.APPLICATION_FORM_URLENCODED)
public class MfaLoginResource {

    @Inject
    private SecurityAuthenticator authenticator;

    @POST
    @Path("login")
    public Response login(@FormParam("email") String email, @FormParam("password") String password) {
        return respond(authenticator.login(email, password));
    }

    @POST
    @Path("login/code")
    public Response loginByCode(@FormParam("code") String code) {
        return respond(authenticator.loginByCode(code));
    }

    private Response respond(AuthenticationStatus status) {
        if (status == AuthenticationStatus.SUCCESS) {
            return Response.noContent().build();
        }

        return Response.status(Status.UNAUTHORIZED).type(MediaType.TEXT_PLAIN).entity(findNextStep()).build();
    }

    private String findNextStep() {
        if (authenticator.isMfaPending()) {
            return "code";
        }

        if (authenticator.isMfaSetupPending()) {
            return "setup";
        }

        return authenticator.isMfaSetupRefused() ? "other" : "login"; // "other": your own check, e.g. a passkey.
    }
}
```

</details>

#### Require MFA

To require MFA, let your `SecurityUser` implementation return `true` for `isMfaRequired()`, or e.g. only for administrators:

```java
@Override
public boolean isMfaRequired() {
    return getCallerGroups().contains("ADMIN");
}
```

A user who must have MFA, but has none, sets it up during the next login, after the password, the link or the provider.
That login fails with `@SecurityMessages(emailNotVerified)` when the email is not verified.
It cannot be finished when a part of 1 to 4 of [MFA](#mfa) is missing.

Let the page of `@SecurityConfig(mfaPage)` show the setup when `#{security.mfaSetupPending}`, and finish it by `#{security.enableMfa(code)}`, without password.
The user is then logged in, and sees the recovery codes; the "Continue" button goes to the page which asked for login.

```xml
<h:panelGroup id="mfa" layout="block">
    <c:if test="#{security.mfaSetupPending}">
        <h:form rendered="#{empty security.recoveryCodes}">
            <p>Show the QR code when you're ready to scan it, and make sure no other person or camera can see it.</p>
            <details>
                <summary>Show the QR code</summary>
                <o:qrCode value="#{security.totpSetup.uri}" alt="QR code for your authenticator app" />
                <p>Or type this key: #{security.totpSetup.secret}</p>
            </details>
            <h:inputText value="#{yourLoginBacking.code}" autocomplete="one-time-code" />
            <h:commandButton value="Turn on" action="#{security.enableMfa(yourLoginBacking.code)}">
                <f:ajax execute="@form" render=":mfa :messages" />
            </h:commandButton>
        </h:form>
    </c:if>
    <h:form rendered="#{not empty security.recoveryCodes or not empty security.user}">
        <ui:fragment rendered="#{not empty security.recoveryCodes}">
            <p>Store these recovery codes in a safe place. Each works once when you do not have your phone. They are not shown again.</p>
            <ui:repeat value="#{security.recoveryCodes}" var="recoveryCode">
                <code>#{recoveryCode}</code><br />
            </ui:repeat>
        </ui:fragment>
        <h:commandButton value="Continue" action="#{security.redirectAfterLogin}">
            <f:ajax execute="@form" render="@none" />
        </h:commandButton>
    </h:form>
</h:panelGroup>
<h:messages id="messages" />
```

Without Faces, the `MfaServlet` of [Ask for the MFA code](#ask-for-the-mfa-code) and the `MfaResource` of [Turn MFA on and off](#turn-mfa-on-and-off) offer this setup as well.

Until the user has set up MFA, whoever knows the password can set up an authenticator app of their own.
For a user whom your application verifies by itself, e.g. by a passkey, prevent that by returning `false` from `isMfaSetupAllowedAtLogin()`, see also [Required MFA and your own check](#required-mfa-and-your-own-check).

When MFA becomes required for a user who has none, its remember me stops working.
Its sessions end on their next request as well, unless `@SecurityConfig(refreshLoginOnUserChange)` is `false`, which is [discouraged](#logged-in-sessions).
A user who must have MFA is also logged out by turning it off, e.g. to move to another phone, and sets it up again at the next login.
A session which was started by [your own check](#login-by-your-own-check) stays logged in either way.

[Remember me](#remember-me) tells how long a login may last when you require MFA for everyone.

### Notice of a changed login

When your application has a [`SecurityMailer`](src/main/java/org/omnifaces/security/SecurityMailer.java) implementation, OmniSecurity lets it mail the user a notice of each change in how the user logs in, so that the user knows of a change by somebody else:

```java
@Override
public void sendLoginChangeNotice(User user, SecurityLoginChange change) {
    mailService.send(user.getEmail(), "Your login is changed", "What changed: " + change + ". Was this not you? Contact us.");
}
```

[`SecurityLoginChange`](src/main/java/org/omnifaces/security/SecurityLoginChange.java) tells what changed:

- `PASSWORD_CHANGED` and `PASSWORD_RESET`
- `MFA_ENABLED`, `MFA_DISABLED` and `RECOVERY_CODES_REPLACED`
- `PROVIDER_LINKED` and `PROVIDER_UNLINKED`

It mails in the background, after the change is stored.
When mailing fails, it will log a warning, and the change stays.
Without a `SecurityMailer`, no notice is sent.
An [email change](#email-change) has its own notice, which goes to the old email.
A change which your application makes itself in its user service, such as an administrator who turns MFA off, sends no notice.

### Login by your own check

Your application can verify a user by itself, e.g. by a passkey, a client certificate or an old single sign-on, and let OmniSecurity do the rest of the login.
Pass the user to `loginVerifiedUser(user, rememberMe)` of the injected [`SecurityAuthenticator`](src/main/java/org/omnifaces/security/SecurityAuthenticator.java), or to `loginVerifiedUserAndRedirect(user, rememberMe)`, which also returns to the page which asked for login.
They change the session ID, support remember me, and refuse a user who is gone, whose password changed since you found the user, or whose email is not verified while that is required.
They ask for no second step: your check stands for the whole login, also for a user who has [MFA](#mfa).

**These methods trust you: they log in whichever user you pass, and check no password and no code.**
Call them only right after your own check, when it is as strong as the whole login must be, and with the user whom that check proved, never with one whom a request parameter names.
That is why the `#{security}` managed bean does not have them: call them from a bean of your own.
They count for no [rate limit](#rate-limits), so limit the attempts of your own check.

#### Passkeys

OmniSecurity does not verify passkeys itself.
To verify a new passkey, the server must read CBOR, a binary format, with the public key in COSE, a key format on top of that.
Neither Java SE nor Jakarta EE has a parser for these, and OmniSecurity has no dependencies.
A parser of its own would read input which an attacker can choose, which is better left to a library made for it.
The browser also offers passkeys only to JavaScript, so your page needs a script of its own.

So use a library, such as [WebAuthn4J](https://github.com/webauthn4j/webauthn4j), and log in the user whom it verified:

1. Let the user log in again right before adding a passkey, so that a stolen session cannot add one of the thief.
   Mark the session when that login succeeded, let the server refuse a passkey without a recent mark, and remove the mark once it is used.
   While the user is logged in, a script on the page registers a passkey by `navigator.credentials.create()`, with a random challenge.
   Ask for `residentKey: "required"`, so that the login page needs no email, and for `userVerification: "required"`, so that the device asks for a fingerprint, face or PIN.
   Let the library verify the answer, and then store the public key and the credential ID with the user.
2. On the login page, a script asks the browser to sign a new random challenge by `navigator.credentials.get()`, also with `userVerification: "required"`, and posts the answer.
   Keep each challenge in the session, and let it work once.
3. Let the library verify the answer against the challenge, the origin of your application and the stored public key, and require that the device verified the user.
4. The credential ID tells which user it is: log that one in.

```java
@WebServlet("/login/passkey")
public class PasskeyLoginServlet extends HttpServlet {

    @Inject
    private YourPasskeyService yourPasskeyService; // Of your application: does step 3 and 4.

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var user = yourPasskeyService.verify(request); // An empty Optional when the answer is not valid.

        if (user.isEmpty() || !authenticator.loginVerifiedUserAndRedirect(user.get(), false)) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED);
        }
    }
}
```

This servlet redirects, so let the script post the answer by a form.
When the script calls `fetch`, use `loginVerifiedUser`, which returns the `AuthenticationStatus` as `login` does.

A password reset does not delete passkeys, because OmniSecurity does not know them.
Delete those of the user in `updatePasswordHash` of your `SecurityUserStore` implementation, which OmniSecurity calls only for a password reset and an [undo of an email change](#undo-an-email-change): whoever added them need not be the one who controls the email.
The user can add them again.

Such a passkey is two factors by itself: the device, and the fingerprint, face or PIN.
That is why step 3 must require that the device verified the user.

#### Required MFA and your own check

This matters only when you also [require MFA](#require-mfa).

A user who must have MFA, and has no authenticator app, normally sets one up at the next login, after the password.
Until then, whoever has the password can do that with an app of their own.
For most users, that ends once they set up the app.
But a user who logs in by a passkey never needs an app, so for that user it would never end, and the passkey would protect nothing.

Close that by `isMfaSetupAllowedAtLogin()` of your `SecurityUser` implementation: return `false` for a user who has a passkey.

```java
@OneToMany(mappedBy = "user", fetch = FetchType.EAGER)
private Set<Passkey> passkeys; // Of your application.

@Override
public boolean isMfaSetupAllowedAtLogin() {
    return passkeys.isEmpty();
}
```

OmniSecurity calls it outside the transaction of your `SecurityUserStore` implementation, so what it reads must be loaded already: that is why the collection is eager here.

It must also be up to date.
A persistence provider with a second-level cache, such as EclipseLink, may keep the user with this collection across requests.
When you then only `persist` a passkey, the collection stays empty, and whoever has the password can still set up an app.
So add the passkey to the collection as well:

```java
@Transactional
public void addPasskey(User user, Passkey passkey) {
    var managed = entityManager.find(User.class, user.getId());
    passkey.setUser(managed);
    entityManager.persist(passkey);
    managed.getPasskeys().add(passkey);
}
```

When you delete a passkey, remove it from the collection as well: do not delete it by a query alone.

This is what a login by password, link or provider then does for a user who must have MFA:

| The user has | `isMfaSetupAllowedAtLogin()` | Login by password, link or provider |
|---|---|---|
| an authenticator app | has no effect | asks for the code |
| no app and no passkey | `true`, the default | asks to set up an app, when the email is verified |
| no app, but a passkey | `false` | fails, with a hint to use the passkey |

The hint shows only when the password, magic link or login by a provider is valid, so it tells nothing to whoever does not know the password.
`login` and `loginByMagicLink` of the `#{security}` managed bean show `@SecurityMessages(mfaSetupRefused)`, by default "You cannot log in this way. Use your other way to log in, such as a passkey."
Without Faces, `login` and `loginByMagicLink` return `SEND_FAILURE`, `isMfaSetupRefused()` of `SecurityAuthenticator` then returns `true`, and `getLastMessage()` returns the same message.
After a login by a provider, a Faces page shows the same message, and without Faces, `consumeProviderStatus()` returns `MFA_SETUP_REFUSED`.
With `@SecurityConfig(magicLinkAutoLogin = "true")`, the page of the link must show the hint itself, see also [Magic link](#magic-link).
A password reset or email verification which logs in shows no hint either: it goes to the `@SecurityConfig(loginPage)`.

Do not let `isMfaRequired()` return `false` for a user who has a passkey: a login by password would then need no second step at all.

When a user without an app loses the passkey, let an administrator check who it is, and delete the passkey: the user then sets up an app at the next login.
To prevent that, let the user add an app on a page for logged-in users, see also [Turn MFA on and off](#turn-mfa-on-and-off).
A user who must have MFA and has no app gets no remember me, also when you ask for it.

### Rate limits

OmniSecurity limits the attempts per client, per email and per user, so that a script cannot try passwords and codes or flood a mailbox.
Configure the limits by these settings of `@SecurityConfig`:

| Setting | Default | Counts |
|---|---|---|
| `clientRateLimit` | `20/PT1M` | every password login, password change, email change request, turning on of MFA, linking of a provider, code, sign-up, sending of a link, use of a link and return from a provider to a login which waits for it, together, per IP address of the client |
| `loginRateLimit` | `10/PT1M` | every password login, password change, email change request, and turning on of MFA or linking of a provider by password, per email |
| `mfaRateLimit` | `5/PT15M` | every code of an authenticator app and recovery code, the valid ones included and also for an email change, per user |
| `linkRateLimit` | `3/PT15M` | every sending of a link, per email and per kind: email verification together with sign-up, password reset, email change, and magic link; an email change counts by the new email, and also by the current one |
| `rateLimitMaxCounters` | `100000` | the most counters in the memory of each node |

A limit is a number of attempts, a slash, and a duration of at least one second and at most one day, e.g. `20/PT1M` for 20 per minute.
The number of attempts is at most 1000; for more, set `0` and limit in front of your application.
`0` turns a limit off.
That is discouraged, unless something in front of your application limits the same: a script can otherwise try passwords and codes, or flood a mailbox, without end.

The limit per email stops an attacker who tries many passwords for one account from many IP addresses.
It does not stop an attacker who goes on for weeks: [block the password](#block-the-password-after-too-many-failures) for that.
The limit per client caps the work which one client causes, since hashing or checking a password costs a lot of CPU on purpose.
Users behind one router share one IP address, so keep that one generous.

The limits do not count a sign-up which your application does by itself, so limit it there or in front of it.
Unknown emails count as well, so a limit tells nothing about whether an email is registered.
An IPv6 client counts by its `/56` network prefix, which one client usually has as a whole, and an IPv4-mapped or NAT64 address by its IPv4 address.
A `+tag` in the local part of an email does not count, so that `john+shop@example.com` counts as `john@example.com`; the user is still found by the email with its tag, unless `findByEmail` of your `SecurityUserStore` implementation drops it.
A limit per email counts by the email as given, and also by the email of the user which your `SecurityUserStore` implementation finds, so that every spelling which finds one user counts together, also when its database ignores accents.
A refusal by the latter looks like a wrong password, and for a link nothing is sent, so that it tells nothing about whether an email is registered either.

When a limit refuses an attempt, the `#{security}` managed bean shows `@SecurityMessages(tooManyAttempts)`.
Without Faces, `login` and `loginByCode` return `SEND_FAILURE` as for a wrong password or code, `changePassword` and `disableMfa` return `false`, `enableMfa` and `replaceRecoveryCodes` return an empty list, and `signUp` and the `send...` methods return `false`.
The methods which use a link then fail as for a used or expired link, but the link stays usable: `loginByMagicLink` returns `SEND_FAILURE`, and `verifyEmail`, `resetPassword`, `changeEmail` and `undoEmailChange` return `false`.
`isRateLimited()` of `SecurityAuthenticator` then returns `true`, e.g. to answer a REST client with status 429, and `getLastMessage()` returns the same message.
The limit per email refuses only the password login: a login by remember me, by magic link, by a provider or by your own check goes on, so whoever exhausts it cannot lock the user out.
The links have a limit of their own, so the sending of links cannot block the password login, nor the other way round.
Each kind of link has its own count, so whoever exhausts it for a user does not block the other kinds.
Whoever exhausts the one of the password reset or the magic link does not lock the user out either: the last link is in the mailbox of the user, and works.

The IP address of the client is `getRemoteAddr()` of the request.
OmniSecurity never reads `X-Forwarded-For` itself, because the client chooses it.
Behind a reverse proxy, let the server take the IP address of the client from that header, e.g. by `proxy-address-forwarding` on the HTTP listener of WildFly, or else all clients share the address of the proxy.
Then let the proxy overwrite the header rather than append to it.
The usual `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` of nginx and the default `ProxyAddHeaders On` of Apache append the address of the client to whatever the client sent, and the server takes the first address, which the client wrote itself.
So in nginx:

```
proxy_set_header X-Forwarded-For $remote_addr;
```

And in Apache:

```
ProxyAddHeaders Off
RequestHeader set X-Forwarded-For "expr=%{REMOTE_ADDR}"
```

Each node counts in its own memory, so with several nodes a client gets each limit once per node.
It keeps at most `@SecurityConfig(rateLimitMaxCounters)` counters, at least 1000: one per client, per email, per user and per limit, and a password login or the sending of a link may take two per email.
When they are all in use and none has expired, an attempt which needs a new counter is refused, so that filling them does not bypass a limit, while the clients and emails which have a counter go on as usual.
Whoever has many IP addresses can so lock out new clients until the counters expire, at most the longest window.
To count in a store which every node shares, provide a CDI bean of [`SecurityRateLimiter`](src/main/java/org/omnifaces/security/SecurityRateLimiter.java).
An email or caller unique ID in its keys is hashed by unsalted SHA-256: pseudonymized, not anonymous, so treat the keys as personal data.

#### Block the password after too many failures

A rate limit starts again after its window, so it slows guessing down but never stops it.
[NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#throttle) asks to disable a password after at most 100 failures in a row.
In OmniSecurity, it is off by default, but you can optionally configure that as follows:

```java
@SecurityConfig(…, maxLoginFailures = 100)
public class ApplicationConfig {
}
```

Wrong passwords and wrong MFA codes of a user count together.
A code which confirms the setup of MFA does not count.
The right password of a user without MFA sets the count back to zero, and so does a right MFA code of a user who has MFA.

**Only a password reset unblocks the password; waiting does not.**
So offer a [password reset](#password-reset), and tell the user about it where the login fails, e.g. "Is your password right? Then reset it."
An [undo of an email change](#undo-an-email-change) sets a new password too, so it also unblocks it.
To let an administrator unblock it, call `resetLoginFailures(user)` of your `SecurityUserStore` implementation.

A blocked password is refused as a wrong one, also when it is right, so that it does not tell whether the email is registered.
A login by magic link, by a provider, by remember me or by your own check goes on, its MFA code included: that one has only the rate limit.
A login by password which waits for its MFA code ends when the password gets blocked.
A session which is logged in already goes on, but it cannot turn MFA off or replace the recovery codes until the password reset.

Before you turn it on, consider this:

- Whoever knows the email of a user can block the password by wrong ones, with the default `loginRateLimit` within 10 minutes.
- It needs a column `login_failures`, `getLoginFailures()` of your `SecurityUser` implementation, and `addLoginFailure` and `resetLoginFailures` of your `SecurityUserStore` implementation, as their javadocs show.
  When one is missing, the application does not start, and the exception names it.
  When a producer method creates your `SecurityUserStore` implementation, or its user type is an interface or abstract, the first call of the missing method throws it.
- A wrong password for a registered email costs a write to the database, and one for an unknown email does not.
  Who measures the response time of many logins may so learn whether an email is registered.

### Cross-site requests

Another site can let the browser of a logged-in user post a form to your application, e.g. to log out or to unlink a provider (CSRF).
Faces refuses such a post of a form by its view state, unless the view is stateless (`<f:view transient="true">`), or the application saves the state at the client (`jakarta.faces.STATE_SAVING_METHOD` is `client`): that state is not bound to a session, so an attacker can use one of their own.
Such a view or application, a servlet and a REST endpoint have no such protection, also those in the examples above, and neither has the login itself.
OmniSecurity refuses such requests: each `POST`, `PUT`, `PATCH`, `DELETE` and the like from another site gets status 403, before any filter of your application runs.
Without further configuration, it goes by the `Sec-Fetch-Site` header, which every current browser sends over `https` and at `localhost`.
Configure the URL of your application to also refuse such requests of an old browser, and over `http`, by the `Origin` header:

```java
@SecurityConfig(…, baseURL = "https://example.com")
public class ApplicationConfig {
}
```

To allow such requests, set `refuseCrossSiteRequests = "false"`.
That is discouraged: another site can then post to a servlet or a REST endpoint in the name of a logged-in user.
When only some sites have to post, allow those by `additionalAllowedOrigins`, as below.
With `baseURL`, your application also needs a `SecurityTokenStore`, unless it only has it for its external login providers, see also [Links by mail](#links-by-mail).
The origin of `baseURL` is always allowed.
A subdomain is another origin, so when you have a frontend on another host, allow it on top of `baseURL`.
Do the same for another site which has to post to your application via the browser, such as the payment page of a provider:

```java
@SecurityConfig(…,
    baseURL = "https://example.com",
    additionalAllowedOrigins = { "https://app.example.com", "https://pay.example.org" })
public class ApplicationConfig {
}
```

Whoever controls such an origin can act for each logged-in user, so allow only your own, or one which you trust to do so.
A page which sends the `Origin` header `null`, e.g. by `Referrer-Policy: no-referrer`, cannot be allowed.

A browser tells by the `Sec-Fetch-Site` header whether a request comes from your application itself, so it also works at `localhost` during development.
An old browser does not send it, and no browser does over `http` on another host than `localhost`; with `baseURL`, the `Origin` header must then be one of the allowed origins.
So when you test over `http` on the address of your computer, e.g. with a phone, allow that origin as well, or let `baseURL` be that address.
Do not send `Referrer-Policy: no-referrer` with your own pages: such a browser then sends `Origin: null`, which is refused.
`same-origin` and `strict-origin` work.
A request without both headers comes from another client than a browser, such as `curl` or a native app, and is let through.

Faces takes a `GET` with the request parameter `jakarta.faces.ViewState` as a submit of the view, so a link could run an action.
A form of Faces always posts, so OmniSecurity refuses each such `GET` with status 403, also one which comes from your application itself.

It does not protect any other `GET`, so never let a `GET` change anything.
The one exception is the handshake of a WebSocket: it is a `GET`, but it lets a page read and send messages in the name of the user.
OmniSecurity refuses it as it does a `POST`, unless its `Origin` header has the same host and port as its `Host` header.
Over `https`, it also refuses one from the `http` address of the same host; behind a proxy which terminates TLS, that needs a server which takes the forwarded protocol.
Chrome sends no `Sec-Fetch-Site` header with it, so set `baseURL` when your application has a `@ServerEndpoint`: without it, such a handshake is let through.
When a proxy in front changes the `Host` header, only `baseURL` and `additionalAllowedOrigins` tell which origins are allowed.
Some servers forward a refused `POST` as a `POST` to your own error page for status 403; the response is then empty, without that page.
On most servers, that also holds for a refused `GET`.
`SameSite=Lax` on the session cookie is not enough with [remember me](#remember-me), because Jakarta Security offers no `SameSite` for its cookie, which then logs in instead.

### Development stage

Some mistakes in how your application calls OmniSecurity throw an exception during development, so that you notice them, and only log a warning in production, so that your users can go on.
OmniSecurity takes it that your application is under development in one of these cases:

- the context parameter `jakarta.faces.PROJECT_STAGE` in `web.xml` is `Development`, also when your application does not use Faces
- that parameter is not set, and the host of `@SecurityConfig(baseURL)` is your own machine, such as `http://localhost:8080/app`

A private network address does not count, and neither does a `baseURL` with a `#{...}` expression.
OmniSecurity never looks at the host of the request for this: behind a reverse proxy, that may be `localhost` in production too.

## Server configuration

Declare UTF-8 for requests in `web.xml`:

```xml
<request-character-encoding>UTF-8</request-character-encoding>
```

Browsers do not tell the encoding of a form, and without this a server may read it as ISO-8859-1 in a servlet or REST endpoint, while Faces reads UTF-8.
A password with e.g. `é`, which was set on a Faces page, then fails there.

Send the session cookie only over HTTPS in production, also by `web.xml`:

```xml
<session-config>
    <cookie-config>
        <secure>true</secure>
    </cookie-config>
</session-config>
```

Some servers, such as WildFly, otherwise leave out `Secure`, also over HTTPS, and the browser then sends the cookie over `http` as well.
Leave it out during development over `http` on another host than `localhost`: the login does not work there with it.
OmniSecurity itself always makes the session cookie `HttpOnly`, so that no script can read it.

GlassFish, Payara and TomEE need no server change.
TomEE has OpenJPA, for which the samples of the entities and stores need a small change: see the javadoc of [`SecurityToken`](src/main/java/org/omnifaces/security/SecurityToken.java) and [`SecurityTokenStore`](src/main/java/org/omnifaces/security/SecurityTokenStore.java).
Open Liberty needs the feature `concurrent` for `signUp`, `sendEmailVerification`, `sendPasswordReset`, `sendEmailChange` and `sendMagicLink`, next to the features of your application.

WildFly checks the caller of a Jakarta Security login against its own Elytron security domain as well, which knows nothing about the users of your application.
The login then fails with `ELY01177: Authorization failed`.
Turn off `integrated-jaspi` with the WildFly CLI, and reload:

```
/subsystem=undertow/application-security-domain=other:write-attribute(name=integrated-jaspi, value=false)
reload
```

With `<distributable/>` in `web.xml`, WildFly answers status 500 to the second of two logins at the same time in one session, such as by a double click, while the first one succeeds.
So disable the login button after the first click.

Some warnings in the log hold the caller unique ID: when a remember me cookie which was replaced already is used again, which may be a stolen one, and when a user cannot be found after login.
When `getCallerUniqueId` of `SecurityUser` returns the email, treat the log as personal data.

## License

[Apache License 2.0](LICENSE.txt)
