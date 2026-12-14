# OmniSecurity

Utilities which take the boilerplate out of [Jakarta Security](https://jakarta.ee/specifications/security/).

OmniSecurity builds on Jakarta Security and does not replace it.
The application keeps its own user entity and its own user service.
It lets them implement two interfaces, and OmniSecurity does the rest of the login by password: the redirect to the login page, the return to the page which asked for login, and the hashing of passwords.

**Status: under development.**
Nothing has been released yet.
OmniSecurity 0.x for Java EE 7 was the precursor of [Soteria](https://github.com/eclipse-ee4j/soteria), the reference implementation of Jakarta Security.
Its core concepts were standardized as JSR 375, later Jakarta Security, and the code moved on as Soteria.
Its archived code is on the [`archive`](https://github.com/omnifaces/omnisecurity/tree/archive) branch.

## Requirements

- Java 17 or newer
- Jakarta EE 11 or newer (Jakarta Security 4.0)
- The OmniSecurity JAR in `WEB-INF/lib` of the web application, not in a shared library
- When `web.xml` has `<absolute-ordering>`: `<name>omnisecurity</name>` or `<others/>` in it
- On TomEE: no `metadata-complete="true"` in `web.xml`, because TomEE then switches off CDI, and with it Jakarta Security; OmniSecurity then fails the deployment

## Concepts

| Application | Implements | Purpose |
|---|---|---|
| User entity | `SecurityUser` | caller name (unique; the email by default, override it, together with `SecurityUserStore#findByCallerName`, for a name which survives an email change), groups, email, password hash |
| User service | `SecurityUserStore` | find users, change password hashes |
| Password hasher | `SecurityPasswordHasher` | hash and verify passwords by another algorithm than the built-in PBKDF2; optional |

To store a password, e.g. on sign-up, inject `SecurityPasswords` and store `hash(password)` as the password hash.

## Usage

Configure OmniSecurity on one class of the application.
Every attribute has a default, see the javadoc of `SecurityConfig`.

```java
@SecurityConfig(loginPage = "/login.xhtml", landingPage = "/user/")
public class ApplicationConfig {
}
```

The attributes take expressions too, e.g. a landing page by role.
Declare the role, by `<security-role>` in `web.xml` or by `@DeclareRoles`.

```java
@SecurityConfig(loginPage = "/login.xhtml", landingPage = "#{request.isUserInRole('ADMIN') ? '/admin/' : '/user/'}")
public class ApplicationConfig {
}
```

Let your user service implement `SecurityUserStore` so OmniSecurity can find users and change their password hashes.

```java
@ApplicationScoped
@Transactional
public class UserService implements SecurityUserStore<User> {

    @PersistenceContext
    private EntityManager entityManager;

    @Override
    public Optional<User> findByEmail(String email) {
        return entityManager.createQuery("SELECT u FROM User u WHERE u.email = :email", User.class)
            .setParameter("email", email)
            .getResultStream()
            .findFirst();
    }

    @Override
    public void updatePasswordHash(User user, String passwordHash) {
        entityManager.merge(user).setPasswordHash(passwordHash);
    }
}
```

Protect pages the usual way, e.g. in `web.xml`.
A request for a protected page then goes to the login page.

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

With Faces, the OmniSecurity-provided `#{security}` bean does the login, the logout and the current user.
After login, it returns to the page which asked for login, else to the landing page.
A failed login shows the login failed message as a global `FacesMessage`.
The `loginForm` is a `@Named @RequestScoped` bean of the application with `email` and `password` properties.

```xml
<h:form>
    <h:inputText value="#{loginForm.email}" />
    <h:inputSecret value="#{loginForm.password}" />
    <h:commandButton value="Login" action="#{security.login(loginForm.email, loginForm.password)}">
        <f:ajax execute="@form" render=":messages" />
    </h:commandButton>
</h:form>
<h:messages id="messages" globalOnly="true" />
```

```xml
<h:form>
    <h:commandButton value="Logout" action="#{security.logout}">
        <f:ajax />
    </h:commandButton>
</h:form>
<p>#{security.user.email}</p>
```

Without Faces, e.g. in a servlet, inject `SecurityAuthenticator`.
Its `loginAndContinue` redirects after login, as the `security` bean does, and returns `false` when the login failed.
This servlet is the login page, by `@SecurityConfig(loginPage = "/login")`.

```java
@WebServlet("/login")
public class LoginServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        request.getRequestDispatcher("/WEB-INF/login.jsp").forward(request, response);
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        if (!authenticator.loginAndContinue(request, response, request.getParameter("email"), request.getParameter("password"))) {
            request.setAttribute("error", "Login failed.");
            request.getRequestDispatcher("/WEB-INF/login.jsp").forward(request, response);
        }
    }
}
```

Its `logoutAndContinue` logs out and redirects to the configured `logoutPage`.

```java
@WebServlet("/logout")
public class LogoutServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        authenticator.logoutAndContinue(request, response);
    }
}
```

A REST endpoint, which answers by status code and not by redirect, uses `login` instead: it returns the `AuthenticationStatus`.
Its `logout` logs out without redirect.

```java
@Path("")
@RequestScoped
public class LoginResource {

    @Inject
    private SecurityAuthenticator authenticator;

    @Context
    private HttpServletRequest request;

    @Context
    private HttpServletResponse response;

    @POST
    @Path("login")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response login(@FormParam("email") String email, @FormParam("password") String password) {
        return authenticator.login(request, response, email, password) == AuthenticationStatus.SUCCESS
            ? Response.noContent().build()
            : Response.status(Status.UNAUTHORIZED).build();
    }

    @POST
    @Path("logout")
    public Response logout() {
        authenticator.logout(request, response);
        return Response.noContent().build();
    }
}
```

A REST endpoint only gets `SUCCESS` or `SEND_FAILURE`, unless the application adds a mechanism which writes the response itself.

## Server configuration

GlassFish, Payara, Open Liberty and TomEE need no server change.

WildFly checks the caller of a Jakarta Security login against its own Elytron security domain as well, which knows nothing about the users of the application.
The login then fails with `ELY01177: Authorization failed`.
Turn off `integrated-jaspi` with the WildFly CLI, and reload:

```
/subsystem=undertow/application-security-domain=other:write-attribute(name=integrated-jaspi, value=false)
reload
```

## License

[Apache License 2.0](LICENSE.txt)
