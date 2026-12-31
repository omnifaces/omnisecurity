# Login by a provider

[← Back to README](../README.md#documentation)

- [Store the external logins](#store-the-external-logins)
- [Trigger a login by a provider](#trigger-a-login-by-a-provider)
- [Link and unlink a provider](#link-and-unlink-a-provider)
- [Rename a provider](#rename-a-provider)

A user can log in with an account elsewhere, such as Google, by OAuth 2.0.
OmniSecurity supports Google, GitHub, LinkedIn, Microsoft and Facebook out of the box: they need only the client ID and secret which you get there, because they already have a default name and predefined URLs.
Any other provider has the type `CUSTOM`, and needs an explicit `name` and its URLs; `userInfoURL` only without a `SecurityOAuthUserFinder`.
You can use `@SecurityConfig(oauthProviders)` to set multiple [`@SecurityOAuthProvider`](../src/main/java/org/omnifaces/security/SecurityOAuthProvider.java) configurations.
`@SecurityConfig(baseURL)` is required: without it, your application fails to start.
The provider types are in the enum [`SecurityOAuthProviderType`](../src/main/java/org/omnifaces/security/SecurityOAuthProviderType.java); import them statically for the short form below.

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
public class YourApplicationConfig {
}
```

Each provider has a unique name, by which your pages and your code refer to it, such as `loginByProvider('google')` of the `#{security}` managed bean.
The built-in providers have their `type` in lower case as default `name`, e.g. `google` for `GOOGLE`.
You can explicitly set a different `name` in order to have two providers of the same `type`, such as two tenants of Microsoft.
The name consists of at most 32 lower case letters, digits and hyphens, and does not support expressions.
Choose it with care: your [`SecurityExternalLoginStore`](#store-the-external-logins) implementation stores it with each link between a user and a provider, and it is part of the redirect URI which you register at the provider.
Changing it later requires an update of the database, see also [Rename a provider](#rename-a-provider).

Register the redirect URI at the provider: `baseURL`, `/oauth/` and the name, such as `https://example.com/oauth/google`.
With `baseURL`, OmniSecurity also refuses WebSocket handshakes from another site, and posts from there by an old browser, see also [Cross-site requests](cross-site-requests.md).
For another path, set `@SecurityConfig(oauthCallbackPath)`, by default `/oauth/{name}`; it must contain `{name}`.
For example `oauthCallbackPath = "/foo/{name}/bar"` changes it to `https://example.com/foo/google/bar`.
OmniSecurity listens on that path by itself, so your application needs no page nor servlet there.
Keep the path out of the security constraints of `web.xml`, and do not give the session cookie `SameSite=Strict`, because the browser then leaves the session out when the provider sends the user back.

A custom provider takes the client ID and secret in the body of the token request.
Its user info is a JSON object with the claims `sub`, `email` and `email_verified`; name others by `subjectClaim`, `emailClaim` and `emailVerifiedClaim`.
For any other user info, provide a [`SecurityOAuthUserFinder`](../src/main/java/org/omnifaces/security/SecurityOAuthUserFinder.java) implementation as a CDI bean.
It gets the access token; its javadoc shows an example.

To log in users whom your application verifies by itself, e.g. by a passkey, see [Login by your own check](login.md#login-by-your-own-check).

## Store the external logins

Provide a custom implementation of [`SecurityExternalLoginStore`](../src/main/java/org/omnifaces/security/SecurityExternalLoginStore.java) as a CDI bean, which links a login by a provider to a user.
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

## Trigger a login by a provider

You can use `loginByProvider(name)` of [`SecurityAuthenticator`](../src/main/java/org/omnifaces/security/SecurityAuthenticator.java) to redirect to the login provider.
After the login there, the browser goes to the page which asked for login, as after any login.
When the user has [MFA](mfa.md) on, it asks for the code first.
`loginByProvider(name, true)` also remembers the login, see also [Remember me](remember-me.md).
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
public class YourProviderLoginServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        authenticator.loginByProvider("google");
    }
}
```

The login page asks `consumeProviderStatus()` why a login by a provider failed; see [`SecurityProviderStatus`](../src/main/java/org/omnifaces/security/SecurityProviderStatus.java) for the reasons.
Call it in the `doGet` of the `YourLoginServlet` of [Login](login.md), before `getLastMessage()`, which then returns the message for it.
This servlet is the page which asks whether to link the login, by `@SecurityConfig(providerLinkPage = "/link-provider")`.
`confirmProviderLink` throws an exception when nobody is logged in, e.g. once the session expired, so protect this URL as well.

```java
@WebServlet("/link-provider")
public class YourProviderLinkServlet extends HttpServlet {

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
public class YourProviderResource {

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

## Link and unlink a provider

A logged-in user can also link a login by a provider from an account page, with any email.
It asks for the current password, so that a stolen session cannot add a login of the thief.
The user gets a [notice](email-links.md#notice-of-a-changed-login) of a new link, and of a removed one.
A user without a password, e.g. one who signed up by a provider, cannot link another one this way: let such a user set a password by a [password reset](email-links.md#password-reset) first.
That also works after unlinking the last provider.
The reset unlinks every provider, so the user links them again afterwards, by the new password.
Unlinking needs no password: it gives a thief no way to log in, and a user whose account at the provider was taken over can unlink it at once.
Unlinking a provider also forgets every [remember me](remember-me.md) of the user, except the one of the current device.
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
public class YourProvidersServlet extends HttpServlet {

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
public class YourProvidersResource {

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

## Rename a provider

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

[← Back to README](../README.md#documentation)
