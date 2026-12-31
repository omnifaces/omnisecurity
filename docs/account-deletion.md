# Account deletion

[← Back to README](../README.md#documentation)

- [How it works](#how-it-works)
- [Ask for the link](#ask-for-the-link)
- [Delete the account](#delete-the-account)
- [Delete the user or mark it as deleted](#delete-the-user-or-mark-it-as-deleted)
- [Delete an account by your own check](#delete-an-account-by-your-own-check)

## How it works

A logged-in user can delete the own account by `sendAccountDeletion(currentPassword)` of [`SecurityAuthenticator`](../src/main/java/org/omnifaces/security/SecurityAuthenticator.java).
OmniSecurity mails a link to the user, see also [Links by mail](email-links.md#links-by-mail).
The account is deleted only once the user opens that link while logged in, and confirms it.
Your application deletes the user, and OmniSecurity does the rest:

- it checks the current password, and the code of a user who has [MFA](mfa.md) on
- it deletes every remember me and every link of the user
- it logs out, and the other sessions of the user end on their next request, unless you set `@SecurityConfig(refreshLoginOnUserChange = "false")`, which is [discouraged](sessions.md#logged-in-sessions)

A deletion cannot be undone, so a stolen session is not enough, and neither is a stolen session with the password: the thief also needs the mailbox.

Configure the page of the link by `@SecurityConfig(accountDeletionPage)`; it has no default, and `sendAccountDeletion` throws an exception without it.
The user must be logged in there, so protect it by a security constraint: on another device, the user then logs in first, and returns to the link by itself.
The link works for one hour by default: configure it by `@SecurityConfig(accountDeletionMaxAge)`, from one minute to one day.

```java
@SecurityConfig(…,
    baseURL = "https://example.com",
    accountDeletionPage = "/user/delete.xhtml")
public class YourApplicationConfig {
}
```

You need to implement these methods:

- `deleteUser` of your [`SecurityUserStore`](../src/main/java/org/omnifaces/security/SecurityUserStore.java) implementation, see also [Delete the user or mark it as deleted](#delete-the-user-or-mark-it-as-deleted)
- `sendAccountDeletion` of your [`SecurityMailer`](../src/main/java/org/omnifaces/security/SecurityMailer.java) implementation, which mails the link to the user; let the text tell what to do when the user did not ask for it: change the password, or contact you when there is none

When one of these is missing, your application does not start.
It cannot check that for a store or mailer which a CDI producer creates, without a `baseURL`, or when the `accountDeletionPage` is a `#{...}` expression.

## Ask for the link

A user who has [MFA](mfa.md) on also needs a code: use `sendAccountDeletion(currentPassword, code)`, with a code of the authenticator app or a recovery code.
This method ignores the code of a user without MFA, so you can use it for all users.

For a user without a password, e.g. one who logs in by a [provider](providers.md), the password is ignored: the link is then the only check, next to the code of a user with MFA.

After an [email change](email-links.md#email-change), the user gets no link as long as the old email can undo the change, 7 days by default.
Otherwise, a thief could change the email first, and then get the link.
So with `emailChangeUndoGracePeriod = "0"`, a thief who has the session and the password of a user without MFA can delete the account.
The same goes for a user whose old email was not verified.

A user who lost the mailbox can first change the email, and delete the account after those 7 days.
Without a password, the user cannot change the email, and needs your help.

An email change, a password change, a password reset, `revokeLogins(yourUser)` and a newer link make the link stop working.

<details open>
<summary><b>Faces</b></summary>

A form on the account page sends the link:

```xml
<h:form>
    <h:inputSecret value="#{yourAccountBacking.currentPassword}" required="true" rendered="#{not empty security.user.passwordHash}" />
    <h:inputText value="#{yourAccountBacking.code}" required="true" autocomplete="one-time-code" rendered="#{security.mfaEnabled}" />
    <h:commandButton value="Delete account" action="#{security.sendAccountDeletion(yourAccountBacking.currentPassword, yourAccountBacking.code)}">
        <f:ajax execute="@form" render=":messages" />
    </h:commandButton>
</h:form>
<h:messages id="messages" />
```

The field for the password shows only for a user who has one, and the field for the code only for a user who has [MFA](mfa.md) on.

</details>

<details>
<summary><b>Servlet and REST</b></summary>

Use the same methods of `SecurityAuthenticator`.

```java
authenticator.sendAccountDeletion(currentPassword); // Returns false when the password is wrong, a code is needed, the last email change is too recent, or a rate limit refuses it.
authenticator.sendAccountDeletion(currentPassword, code); // The same, for a user who has MFA on.
authenticator.getLastMessage(); // Returns the message which tells the user how the last of the above ended.
```

</details>

## Delete the account

<details open>
<summary><b>Faces</b></summary>

The page of the link has a button.
The button also updates the `<h:panelGroup>` around the form, so that the page tells when the link stopped working in the meantime.

```xml
<h:panelGroup id="link" layout="block">
    <h:panelGroup rendered="#{not security.isAccountDeletable(param.token)}">
        <p>This link is used or expired, or it is for another user.</p>
    </h:panelGroup>
    <h:form rendered="#{security.isAccountDeletable(param.token)}">
        <p>Delete your account? This cannot be undone.</p>
        <input type="hidden" name="token" value="#{param.token}" />
        <h:commandButton value="Delete" action="#{security.deleteAccount(param.token)}">
            <f:ajax execute="@form" render=":link :messages" />
        </h:commandButton>
    </h:form>
</h:panelGroup>
<h:messages id="messages" />
```

After the deletion, the user goes to the `@SecurityConfig(logoutPage)`, which shows the message when it has an `<h:messages>`.
Configure the messages by `@SecurityMessages(accountDeletionSent)`, `accountDeleted`, `accountDeletionFailed` and `emailChangeTooSoon`.

</details>

<details>
<summary><b>Servlet and REST</b></summary>

Call `deleteAccount` only on a POST request, because a mail scanner may open the link before the user does.

```java
authenticator.isAccountDeletable(token); // Returns whether the link works for this user.
authenticator.deleteAccount(token); // Returns whether the account is deleted. The user is then logged out.
authenticator.getLastMessage(); // Returns the message which tells the user how the last of the above ended.
```

</details>

## Delete the user or mark it as deleted

To delete the user, remove it from the database:

```java
@Override
public void deleteUser(YourUser user) {
    entityManager.remove(entityManager.find(YourUser.class, user.getId()));
}
```

The `ON DELETE CASCADE` of the recommended tables deletes its tokens and linked providers along with it, see the javadoc of [`SecurityToken`](../src/main/java/org/omnifaces/security/SecurityToken.java) and [`SecurityExternalLoginStore`](../src/main/java/org/omnifaces/security/SecurityExternalLoginStore.java).
Your own tables which refer to the user, such as orders, are up to you.
Never give the caller unique ID of a deleted user to a new one: a session which is still open would then go on as the new user.

You can also mark the user as deleted, e.g. for a waiting period, or to keep data which you must keep.
Then treat it as a [blocked user](sessions.md#blocked-users): `findByEmail`, `findByCallerUniqueId` and `findByExternalLogin` must no longer return it.
Let `isEmailInUse` decide whether somebody can sign up with that email again.
Delete the linked providers of the user by yourself, or the user cannot sign up again by the same provider.

When `deleteUser` throws an exception, the user stays logged in, and the link stays usable.
The remember me and the other links of the user are then gone already.

Do **not** call `deleteAccount` within a transaction: the deletion must be committed when `deleteUser` returns.

## Delete an account by your own check

When your application confirms the user by its own check, such as a passkey, it does not need the link.
Delete the user by yourself, and end the logins by [`SecurityAuthenticator`](../src/main/java/org/omnifaces/security/SecurityAuthenticator.java):

- When you remove the user, call `revokeLogins(yourUser)` before it.
- When you mark the user as deleted, commit that first, and then call `revokeLogins(yourUser)`.
- In both cases, call `logout()` last.

[← Back to README](../README.md#documentation)
