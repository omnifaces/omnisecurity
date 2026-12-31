# Passwords

[← Back to README](../README.md#documentation)

- [Password hasher](#password-hasher)
  - [Replace existing password hashes](#replace-existing-password-hashes)
- [Password change](#password-change)
- [Password strength](#password-strength)

## Password hasher

OmniSecurity provides a default password hasher out of the box, using `jakarta.security.enterprise.identitystore.Pbkdf2PasswordHash` of Jakarta Security.
`signUp`, `changePassword`, `resetPassword` and `undoEmailChange` of [`SecurityAuthenticator`](../src/main/java/org/omnifaces/security/SecurityAuthenticator.java) hash the password for you.
Only when your application stores a password by itself, hash it by the injected [`SecurityPasswords`](../src/main/java/org/omnifaces/security/SecurityPasswords.java):

```java
@Inject
private SecurityPasswords passwords;

public void yourMethodWhichNeedsPasswordHash() {
    var passwordHash = passwords.hash(yourForm.getPassword());
    // ...
}
```

The built-in PBKDF2 hashes have by default 600,000 iterations, as the [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) advises.
You can configure it by `@SecurityConfig(passwordHashIterations)`.
Fewer than the default is discouraged: it makes passwords quicker to guess for whoever steals the hashes.
A login replaces a stored hash which has fewer iterations.

You can provide a custom implementation of [`SecurityPasswordHasher`](../src/main/java/org/omnifaces/security/SecurityPasswordHasher.java) as a CDI bean in case you wish to hash and verify passwords by another algorithm than the built-in PBKDF2.
Its javadoc shows an Argon2 based example.
`SecurityPasswords` will automatically delegate to the custom implementation.

OmniSecurity normalizes every password to NFC before hashing and verifying, so that the same characters typed on another device give the same hash.
A password hash has a fixed length, whatever the length of the password: 117 characters by default, so the recommended `VARCHAR(255)` column has room for other algorithms too.
Limit the length of a new password by [`@SecurePassword`](#password-strength), by default 64 characters, and not by `maxlength` on the input: the browser then silently cuts off a longer pasted password.
OmniSecurity itself refuses only an empty password, and one of more than 1,024 characters, because normalizing it can take very long, which allows a DoS attack.

### Replace existing password hashes

When your users already have password hashes of another system or algorithm, such as bcrypt, they can keep logging in with the same password.
Provide a [`SecurityLegacyPasswordHasher`](../src/main/java/org/omnifaces/security/SecurityLegacyPasswordHasher.java) as a CDI bean, one for each legacy format.
It only tells whether it supports a stored hash, and verifies a password against it:

```java
@ApplicationScoped
public class YourLegacyPasswordHasher implements SecurityLegacyPasswordHasher {

    @Override
    public boolean supports(String hash) {
        return hash.startsWith("$2"); // The prefix of bcrypt.
    }

    @Override
    public boolean verify(String password, String hash) {
        return yourBcryptLibrary.verify(password, hash);
    }
}
```

A login by such a hash replaces it by a new one, made by the built-in PBKDF2 or by your `SecurityPasswordHasher`.
The same goes for a switch from the built-in PBKDF2 to a `SecurityPasswordHasher` of your own: the javadoc of `SecurityLegacyPasswordHasher` shows the bean for that.
A user who does not log in keeps the legacy hash, so let such a user set a new password by a [password reset](email-links.md#password-reset).
Remove the bean once no legacy hash is left.

## Password change

A logged-in user can change the password by `changePassword(currentPassword, newPassword)` of `SecurityAuthenticator`.
Your [`SecurityUserStore`](../src/main/java/org/omnifaces/security/SecurityUserStore.java) implementation must commit the new password hash by itself, so do **not** call `changePassword` of `SecurityAuthenticator` within a transaction.
Check the strength of the new password in the form, e.g. by [`@SecurePassword`](#password-strength).

A password change logs out every other login of the user: each other session on its next request, see also [Logged-in sessions](sessions.md#logged-in-sessions), and each remember me.
That includes the remember me of the current device, because its cookie may be copied: the user ticks it again at the next login.
It also deletes any pending magic links, password reset links, email change links and account deletion links of the user, and verification links when the email is verified already.
The current session stays logged in, with a new session ID.
The user gets a [notice](email-links.md#notice-of-a-changed-login) by mail.
With `@SecurityConfig(refreshLoginOnUserChange = "false")`, the other sessions stay logged in until they expire, which is [discouraged](sessions.md#logged-in-sessions).
It counts as a password login for the [rate limits](rate-limits.md).

<details open>
<summary><b>Faces</b></summary>

`changePassword` of the `#{security}` managed bean shows `@SecurityMessages(passwordChanged)`, or `@SecurityMessages(wrongPassword)` when the current password is wrong, or `@SecurityMessages(tooManyAttempts)` when there are too many attempts, see also [Rate limits](rate-limits.md).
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

Without OmniFaces, bind the confirmation to a property too, and compare both by a class-level constraint and `<f:validateWholeBean>`, see [Sign-up](sign-up.md) for its setup.

</details>

<details>
<summary><b>Servlet</b></summary>

`changePassword` of `SecurityAuthenticator` returns whether it changed the password, and `getLastMessage()` then tells it to the user.
It throws an exception when nobody is logged in, so protect the URL of the servlet, e.g. by the `/user/*` of [Configuration](configuration.md).

```java
@WebServlet("/user/change-password")
public class YourChangePasswordServlet extends HttpServlet {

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
public class YourPasswordResource {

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

## Password strength

OmniSecurity offers [`@SecurePassword`](../src/main/java/org/omnifaces/security/SecurePassword.java) as a Jakarta Validation constraint for a new password, designed based on section 3.1.1.2 of [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#passwordver).
It has no composition rules, such as a minimum of digits, capital letters or special characters, because NIST forbids them.
If you still need them, add a Jakarta Validation constraint of your own next to it, e.g. `@Pattern`.
It refuses a password which:

- has fewer than `@SecurePassword(min)` Unicode code points, by default 8, or more than `@SecurePassword(max)`, by default 64 and at most 256;
- is made of repeats, sequences or keyboard walks on QWERTY, AZERTY, QWERTZ, ЙЦУКЕН or the numeric keypad, such as `passwordpassword`, `123456789`, `qwerty123456`, `azerty` or `789456123`, unless switched off by `@SecurePassword(rejectRepeats = false)`, `@SecurePassword(rejectSequences = false)` and `@SecurePassword(rejectKeyboardWalks = false)`;
- is made of default common words in many languages of Europe, the Middle East, Asia and Africa, such as `password`, `p4ssw0rd`, `Welcome2024!`, `iloveyoudragon` or `woaini520`, unless switched off by `@SecurePassword(rejectCommonWords = false)`;
- is made of additional common words which you can specify in `@SecurePassword(additionalCommonWords)`;
- is made of the email of the logged-in user, or of the user of the password reset link or [undo link](email-links.md#undo-an-email-change) whose token is in the request, or the part of that email before the `@`;
- is made of the host of `@SecurityConfig(baseURL)`, or one of its labels but the last.

It checks the entire password, without regard to case, after NFC normalization.
It also refuses a password made of several of these in a row, such as `password123456`: a common word and a sequence.
Words match without regard to accents, and also with common look-alike characters, such as `0` for `o` or `@` for `a`.
Adding up to 5 characters other than letters to a word, a sequence or a keyboard walk, before and after together, does not help: `password2024!` and `qwerty12` are refused as well.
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
`@SecurePassword` refuses only about 25% of the passwords with 8 or more characters in the [100,000 most used breached passwords](https://github.com/danielmiessler/SecLists/blob/master/Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt).
Create a custom Jakarta Validation constraint for it, e.g. a check against a breach service.

The default `@SecurePassword(min)` of 8 is what NIST allows when you use [MFA](mfa.md), which OmniSecurity supports.
Set `@SecurePassword(min = 15)`, as NIST requires, when you don't use MFA, or when it is [not required](mfa.md#require-mfa) for every user.
Use it on the forms which set a password: sign-up, password change, password reset and [undo of an email change](email-links.md#undo-an-email-change), never on the login form.

NIST also asks to guide the user to a strong password.
Say next to the field that a long phrase of several unrelated words works well, and let password managers fill it in: no `autocomplete="off"`, and no block on paste.

The constraint runs as any other of Jakarta Validation:

- Faces runs it on the property to which the input is bound.
- In a servlet, run it by the injected `Validator`: `validator.validateValue(YourSignUpForm.class, "password", password)`.
- Jakarta REST runs it on a parameter: `@FormParam("password") @NotNull @SecurePassword String password`.
  On TomEE, the resource must be a CDI bean, e.g. `@RequestScoped`, else it validates no constraint at all.
  Take the token of a password reset link or an undo link by `@QueryParam`: with `@FormParam`, some servers do not let `@SecurePassword` see it, and the email of the user is then accepted as password.

[Sign-up](sign-up.md) shows an example of an entire form, whose password must not be made of the other values of the form either.
`@SecurePassword` is fully optional: you are free to use a constraint of your own.

[← Back to README](../README.md#documentation)
