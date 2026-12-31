# MFA

[← Back to README](../README.md#documentation)

- [Configure the TOTP secret key](#configure-the-totp-secret-key)
- [Turn MFA on and off](#turn-mfa-on-and-off)
- [Ask for the MFA code](#ask-for-the-mfa-code)
- [Require MFA](#require-mfa)

A user can protect its login by a second step: a 6-digit code of an authenticator app, such as [Google Authenticator](https://support.google.com/accounts/answer/1066447), by TOTP, time-based one-time password ([RFC 6238](https://www.rfc-editor.org/rfc/rfc6238)).
A login by password, link or provider then asks for a code; a login by [your own check](login.md#login-by-your-own-check) does not.
A [change of the email](email-links.md#email-change) asks for a code too.
Ten recovery codes stand in for the app when the phone is lost, each once.

There is no single setting which enables MFA.
Your application supports it once it has all of these:

1. a `SecurityUser` which is fully implemented as its [javadoc](../src/main/java/org/omnifaces/security/SecurityUser.java) shows, including the default method `getTotpSecret`;
2. a `SecurityUserStore` which is fully implemented as its [javadoc](../src/main/java/org/omnifaces/security/SecurityUserStore.java) shows, including the default methods `createTotpSecret`, `updateTotpTimeStep` and `deleteTotpSecret`;
3. a `SecurityTokenStore` which is fully implemented as its [javadoc](../src/main/java/org/omnifaces/security/SecurityTokenStore.java) shows, including the default method `replace`, for the recovery codes;
4. an application-wide key configured in `@SecurityConfig(totpSecretKey)`;
5. a page where a logged-in user turns MFA on, usually an account page;
6. the page of `@SecurityConfig(mfaPage)`, by default the `@SecurityConfig(loginPage)`, which asks for the code.

The sections below explain parts 4 to 6.
By default, each user is then free to turn MFA on; you can also [require it](#require-mfa).

When a part of 1 to 4 is missing, turning MFA on fails with an exception, and the user keeps logging in without MFA.
Only a missing `deleteTotpSecret` fails later: when the user turns MFA off, or when turning it on fails halfway, which then leaves the secret stored.
OmniSecurity does not check parts 5 and 6; those are up to your application.
Without a page which asks for the code, a user with MFA cannot log in.

## Configure the TOTP secret key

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

## Turn MFA on and off

On a page for logged-in users, let the user turn MFA on and off for their own login.
To turn it on, the user scans a QR code with the authenticator app, and enters the first code of the app together with the current password.
The password is needed so that a stolen session cannot lock out the user.
The user gets a [notice](email-links.md#notice-of-a-changed-login) when MFA is turned on or off, and when the recovery codes are replaced.
A user without a password cannot turn MFA on this way: let such a user set a password by a [password reset](email-links.md#password-reset) first.
When your application has no passwords at all, [require MFA](#require-mfa): the user then sets it up during the login, without password.

The `isEmailVerified()` of `SecurityUser` also needs to return `true`, even with `@SecurityConfig(emailVerificationRequired = "false")`.
Else someone could sign up with the email of another person, turn MFA on, and so lock out that person.
[Login](login.md) tells when `isEmailVerified()` may return a hardcoded `true`.

`getTotpSetup()` of [`SecurityAuthenticator`](../src/main/java/org/omnifaces/security/SecurityAuthenticator.java), or `#{security.totpSetup}` in Faces, returns the `uri` for the QR code, and the `secret` to type when the user cannot scan it.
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
When you [turn that off for logged-in sessions](sessions.md#private-pages-and-the-back-button), a servlet or REST endpoint must call `getTotpSetup()`, `enableMfa` and `replaceRecoveryCodes` before it writes the response.

Turning MFA on or off logs out the other sessions of the user, see also [Logged-in sessions](sessions.md#logged-in-sessions).
Turning it on also forgets every remember me, the one of the current device included.

To move to another phone, the user turns MFA off and on again.
When a user lost both the phone and the recovery codes, let an administrator check who it is, and let your application call `deleteTotpSecret(yourUser)` of your `SecurityUserStore` implementation.

A change of the email does not turn MFA off, and neither does its [undo](email-links.md#undo-an-email-change).
So never store a new email which is not verified yet: the user could else give the account the email of another person, who is then locked out.
Let the user [change the email](email-links.md#email-change) by `sendEmailChange`, which stores it only once it is verified.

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

OmniSecurity sets the `Cache-Control` header before the page renders, unless you [turn that off](sessions.md#private-pages-and-the-back-button).
On a long page, it can then be too late for the header when the secret shows: OmniSecurity throws an exception for that [during development](configuration.md#development-stage), and else logs a warning.
In that case, map the [`CacheControlFilter`](https://showcase.omnifaces.org/filters/CacheControlFilter) of OmniFaces to the page.

</details>

<details>
<summary><b>Servlet</b></summary>

Protect the URL of this servlet, because `disableMfa` and `replaceRecoveryCodes` throw an exception when nobody is logged in.
`enableMfa` and `replaceRecoveryCodes` return an empty list on failure, and `disableMfa` returns `false`.

```java
@WebServlet("/user/mfa")
public class YourUserMfaServlet extends HttpServlet {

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
public class YourMfaResource {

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

## Ask for the MFA code

After the password, the link or the provider, OmniSecurity goes to the page of `@SecurityConfig(mfaPage)`.
Nobody is logged in yet: the login waits in the session, for 10 minutes by default, see `@SecurityConfig(mfaMaxAge)`.
A recovery code goes in the same field as a code of the app.
After the code, the browser goes to the page which asked for login, as after any login.

A login by remember me cookie asks for no code, because the cookie only comes with a login by code or by [your own check](login.md#login-by-your-own-check).
A password reset leaves MFA on.
With `@SecurityConfig(passwordResetAutoLogin = "true")` or `@SecurityConfig(emailVerificationAutoLogin = "true")`, the link asks for the code, or for the setup, as well.
The `#{security}` managed bean then goes to the page of `@SecurityConfig(mfaPage)` by itself.
Without Faces, `resetPassword` and `verifyEmail` return `true`, also when nobody is logged in yet, so check `isMfaPending()`, `isMfaSetupPending()` and `isMfaSetupRefused()` of `SecurityAuthenticator` after them.
The `getUser()` of `SecurityAuthenticator` tells whether the user is logged in.

The codes have a limit of their own, `@SecurityConfig(mfaRateLimit)`, see also [Rate limits](rate-limits.md).
This limit slows down guessing.
To stop it after a number of failures in a row, [block the password](rate-limits.md#block-the-password-after-too-many-failures); that does not stop the codes of a login by magic link or by a provider.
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
Without a [login by a provider](providers.md), that URL is always `consumeContinueURL()`.

```java
@WebServlet("/mfa")
public class YourMfaServlet extends HttpServlet {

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
When no login waits, `isMfaSetupRefused()` tells that the user must log in by your own check, see also [Required MFA and your own check](login.md#required-mfa-and-your-own-check).
The login waits in the session, so the client must keep the session cookie.
This resource takes the place of the `YourLoginResource` of [Login](login.md), and answers status 401 with the next step.

```java
@Path("")
@RequestScoped
@Consumes(MediaType.APPLICATION_FORM_URLENCODED)
public class YourMfaLoginResource {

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

## Require MFA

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

Without Faces, the `YourMfaServlet` of [Ask for the MFA code](#ask-for-the-mfa-code) and the `YourMfaResource` of [Turn MFA on and off](#turn-mfa-on-and-off) offer this setup as well.

Until the user has set up MFA, whoever knows the password can set up an authenticator app of their own.
For a user whom your application verifies by itself, e.g. by a passkey, prevent that by returning `false` from `isMfaSetupAllowedAtLogin()`, see also [Required MFA and your own check](login.md#required-mfa-and-your-own-check).

When MFA becomes required for a user who has none, its remember me stops working.
Its sessions end on their next request as well, unless `@SecurityConfig(refreshLoginOnUserChange)` is `false`, which is [discouraged](sessions.md#logged-in-sessions).
A user who must have MFA is also logged out by turning it off, e.g. to move to another phone, and sets it up again at the next login.
A session which was started by [your own check](login.md#login-by-your-own-check) stays logged in either way.

[Remember me](remember-me.md) tells how long a login may last when you require MFA for everyone.

[← Back to README](../README.md#documentation)
