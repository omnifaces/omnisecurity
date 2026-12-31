# Sign-up

[← Back to README](../README.md#documentation)

You can sign up a user by `signUp(email, password, creator)` of [`SecurityAuthenticator`](../src/main/java/org/omnifaces/security/SecurityAuthenticator.java).
OmniSecurity hashes the password and sends the link which verifies the email for you, see also [Links by mail](email-links.md#links-by-mail).
Your application only needs to store the user, by a lambda.
It can also pass other fields of the form, such as the name:

```java
authenticator.signUp(yourForm.getEmail(), yourForm.getPassword(),
    (normalizedEmail, passwordHash) -> yourUserService.create(normalizedEmail, passwordHash, yourForm.getName()));
```

The lambda gets the normalized email and the password hash, and returns whether it stored the user.
Let `yourUserService.create(...)` return `false` only to refuse an email, e.g. because of its domain: no mail is sent then, and `signUp` still returns `true`, so that an attacker learns nothing.
When anybody may sign up, always return `true`.
An email which is in use already never gets there, and when storing fails, let the exception through.

```java
@ApplicationScoped
@Transactional
public class YourUserService implements SecurityUserStore<YourUser> {

    @PersistenceContext
    private EntityManager entityManager;

    public boolean create(String normalizedEmail, String passwordHash, String name) {
        if (!normalizedEmail.endsWith("@example.com")) {
            return false; // Only employees may sign up.
        }

        var user = new YourUser();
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
It returns `false` only when a [rate limit](rate-limits.md) refuses the sign-up.
`getLastMessage()` then returns the `@SecurityMessages(tooManyAttempts)`; it is empty when `signUp` returns `true`, because that text is yours.

Mind this:

- Do **not** call `signUp` of `SecurityAuthenticator` within a transaction: the user must be committed when the lambda returns, because the link is made in another thread.
- Put a unique constraint on the email.
  When two requests sign up the same email at the same time, one of them fails on it, and `signUp` then handles the email as in use.
- Validate all fields before you call `signUp`.
  The lambda is called only for a new email, so an exception by e.g. a name which is longer than its column tells that the email is not registered.
  `signUp` itself throws an `IllegalArgumentException` for an email of more than 254 characters, or with a space or a second `@` in quotes, which `@Email` accepts.
- When your application can [block a user](sessions.md#blocked-users), override `isEmailInUse` of your [`SecurityUserStore`](../src/main/java/org/omnifaces/security/SecurityUserStore.java) implementation, so that it also finds blocked users.

Until the user verified the email, a login fails by default, see also [Email verification](email-links.md#email-verification).

Optionally, check the strength of the password by [`@SecurePassword`](passwords.md#password-strength).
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
public class YourSignUpServlet extends HttpServlet {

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
public class YourSignUpResource {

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

[← Back to README](../README.md#documentation)
