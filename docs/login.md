# Login

[← Back to README](../README.md#documentation)

- [Login by your own check](#login-by-your-own-check)
  - [Passkeys](#passkeys)
  - [Required MFA and your own check](#required-mfa-and-your-own-check)

A login needs a verified email by default, see also [Email verification](email-links.md#email-verification).
To quickly start/test without verified email, set `@SecurityConfig(emailVerificationRequired = "false")`; for production, this is [discouraged](email-links.md#email-verification).
When your application verifies the email by itself before it stores the user, or never mails a link, then let `isEmailVerified()` of your [`SecurityUser`](../src/main/java/org/omnifaces/security/SecurityUser.java) implementation return a hardcoded `true`.

Do **not** call within a transaction a method of `SecurityAuthenticator` which signs up, logs in, sends a link or changes a user: your `Security*Store` implementations must commit by themselves.
Methods which only read, such as `getUser()`, are fine to be called within a transaction.
Within a transaction of Jakarta Transactions (JTA), such as in a `@Transactional` or `@Stateless` bean, each method which may not be called there throws an `IllegalStateException` [during development](configuration.md#development-stage), and else logs a warning.
This check only works for Jakarta Transactions: a transaction of a `RESOURCE_LOCAL` persistence unit goes unnoticed.

To know who the caller is in a service, call `getUser()` of the injected `SecurityAuthenticator`: it returns the logged-in user, or empty when nobody is logged in.
When you need only the caller unique ID, you can also inject `jakarta.security.enterprise.SecurityContext` from Jakarta Security: its `getCallerPrincipal().getName()` is the `SecurityUser#getCallerUniqueId()`.
When nobody is logged in, the principal is `null`, but on WildFly it is one with the name `anonymous`, so check for that before you parse the name when you expect a numeric value.

<details open>
<summary><b>Faces</b></summary>

The OmniSecurity-provided `#{security}` managed bean does the login, the logout and the current user.
After login, it returns to the restricted page which triggered the login, else to the `@SecurityConfig(landingPage)`.
A failed login shows the login failed message as a global `FacesMessage`.
Every message which the `#{security}` managed bean shows is a setting of [`@SecurityMessages`](../src/main/java/org/omnifaces/security/SecurityMessages.java), e.g. `@SecurityMessages(loginFailed)`.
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
The `beanName` does not support bean expressions such as `${bean.property}` or `#{bean.property}`, see also [Configuration](configuration.md).

```java
@SecurityConfig(…, beanName = "sec")
public class YourApplicationConfig {
}
```

Then use `#{sec.…}` instead of `#{security.…}`, e.g. `#{sec.user.email}`.

</details>

<details>
<summary><b>Servlet</b></summary>

Without Faces, e.g. in a servlet, inject [`SecurityAuthenticator`](../src/main/java/org/omnifaces/security/SecurityAuthenticator.java).
It finds the current request and response by itself, so you can call it from a filter, a servlet, a Jakarta REST resource, or any code which they call on the request thread.
It does **not** work in a request listener, an authentication mechanism which the container calls before the filter chain, a `#{...}` value of [`@SecurityConfig`](../src/main/java/org/omnifaces/security/SecurityConfig.java) which is evaluated before the login of the request, such as `refreshLoginOnUserChange`, or another thread.
`loginAndRedirect` of `SecurityAuthenticator` redirects after login, as the `#{security}` managed bean does, and returns `false` when the login failed.
The example servlet below is at `/login`, the default `@SecurityConfig(loginPage)`.

```java
@WebServlet("/login")
public class YourLoginServlet extends HttpServlet {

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
The texts are the same settings of [`@SecurityMessages`](../src/main/java/org/omnifaces/security/SecurityMessages.java), e.g. `@SecurityMessages(loginFailed)`.
To localize them without Faces, let the expression name a CDI bean of your application, e.g. `#{yourMessages.loginFailed}`: a resource bundle of `faces-config.xml` only works within a Faces request.
The message belongs to the current request, so when you redirect, keep its text in the session to show it on the next page.

`logoutAndRedirect` of `SecurityAuthenticator` logs out and redirects to the page of `@SecurityConfig(logoutPage)`.

```java
@WebServlet("/logout")
public class YourLogoutServlet extends HttpServlet {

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
So it uses `login` of the injected [`SecurityAuthenticator`](../src/main/java/org/omnifaces/security/SecurityAuthenticator.java), which returns the `AuthenticationStatus`.
Its `logout` logs out without redirect.
Use it instead of `HttpServletRequest#logout`: it also invalidates the session.

```java
@Path("")
@RequestScoped
public class YourLoginResource {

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

## Login by your own check

Your application can verify a user by itself, e.g. by a passkey, a client certificate or an old single sign-on, and let OmniSecurity do the rest of the login.
Pass the user to `loginVerifiedUser(yourUser, rememberMe)` of the injected [`SecurityAuthenticator`](../src/main/java/org/omnifaces/security/SecurityAuthenticator.java), or to `loginVerifiedUserAndRedirect(yourUser, rememberMe)`, which also returns to the page which asked for login.
They change the session ID, support remember me, and refuse a user who is gone, whose password changed since you found the user, or whose email is not verified while that is required.
They ask for no second step: your check stands for the whole login, also for a user who has [MFA](mfa.md).

**These methods trust you: they log in whichever user you pass, and check no password and no code.**
Call them only right after your own check, when it is as strong as the whole login must be, and with the user whom that check proved, never with one whom a request parameter names.
That is why the `#{security}` managed bean does not have them: call them from a bean of your own.
They count for no [rate limit](rate-limits.md), so limit the attempts of your own check.

### Passkeys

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
public class YourPasskeyLoginServlet extends HttpServlet {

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
Delete those of the user in `updatePasswordHash` of your [`SecurityUserStore`](../src/main/java/org/omnifaces/security/SecurityUserStore.java) implementation, which OmniSecurity calls only for a password reset and an [undo of an email change](email-links.md#undo-an-email-change): whoever added them need not be the one who controls the email.
The user can add them again.

Such a passkey is two factors by itself: the device, and the fingerprint, face or PIN.
That is why step 3 must require that the device verified the user.

### Required MFA and your own check

This matters only when you also [require MFA](mfa.md#require-mfa).

A user who must have MFA, and has no authenticator app, normally sets one up at the next login, after the password.
Until then, whoever has the password can do that with an app of their own.
For most users, that ends once they set up the app.
But a user who logs in by a passkey never needs an app, so for that user it would never end, and the passkey would protect nothing.

Close that by `isMfaSetupAllowedAtLogin()` of your `SecurityUser` implementation: return `false` for a user who has a passkey.

```java
@OneToMany(mappedBy = "user", fetch = FetchType.EAGER)
private Set<YourPasskey> passkeys; // Of your application.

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
public void addPasskey(YourUser user, YourPasskey passkey) {
    var managed = entityManager.find(YourUser.class, user.getId());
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
With `@SecurityConfig(magicLinkAutoLogin = "true")`, the page of the link must show the hint itself, see also [Magic link](email-links.md#magic-link).
A password reset or email verification which logs in shows no hint either: it goes to the `@SecurityConfig(loginPage)`.

Do not let `isMfaRequired()` return `false` for a user who has a passkey: a login by password would then need no second step at all.

When a user without an app loses the passkey, let an administrator check who it is, and delete the passkey: the user then sets up an app at the next login.
To prevent that, let the user add an app on a page for logged-in users, see also [Turn MFA on and off](mfa.md#turn-mfa-on-and-off).
A user who must have MFA and has no app gets no remember me, also when you ask for it.

[← Back to README](../README.md#documentation)
