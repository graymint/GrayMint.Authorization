# GrayMint.Authorization

**Modular B2B Authorization Framework for .NET Applications**

GrayMint.Authorization provides a flexible, multi-tenant-compatible B2B authorization framework for .NET apps. It enables role-based and resource-based access control, ideal for enterprise platforms, SaaS systems, and microservices.

---

## 🔧 Features

- Role-based and resource-based authorization
- Multi-tenant (B2B) ready
- Modular service registration and layering
- Microservice-compatible with extensible providers
- EF Core-based persistence support
- Built-in controllers and services for quick bootstrap

---

## 📦 Installation

Install the packages from [nuget.org](https://www.nuget.org/packages?q=GrayMint.Authorization):

```ps
dotnet add package GrayMint.Authorization
```

---

## 🚀 Getting Started

### 1. Configure App Settings
- `Issuer`: The issuer of the tokens.
- `Audience`: The audience of the tokens.
- `Audiences`: More audiences to accept but never to issue, such as the old one while a service moves its tokens to a new `Audience`.
- `Secret`: The secret key for token generation.
- `Secrets`: List of additional secret keys.
- `CacheTimeout`: The cache timeout duration.
- `AllowUserSelfRegister`: Boolean flag to allow or disallow user self-registration.
- `AllowUserApiKey`: Boolean flag to allow or disallow user API keys. Without it, the service has no `api/authentication/current/reset-api-key` endpoint; bots' keys don't need it.
- `AllowRefreshToken`: Boolean flag to allow or disallow refresh tokens.
- `SignInRedirectUrl`: The URL to redirect to after sign-in.
- `OpenIdProviders`: List of OpenID providers with their respective configurations. Google's sign-in endpoints (`api/authentication/external/google/...`) exist only with a provider named `Google`.
- `AllowSystemApiKey`: Allows the anonymous system api-key endpoints, which take the signing secret. Unset, they work in Development only.

Every access token carries an `authorization_code` claim, checked on each request so that the token can be revoked; a token without one is refused. A token meant to outlive any revocation, such as a customer token, carries `*`.

A role a person is given by someone else is an invitation: it gives no permission until they accept it, signed in (`api/team/users/current/invitations` lists them; each is accepted or declined on its own, as it stands, so one changed meanwhile is shown again). Until then the team sees that person by the email they were added by only, so adding an email shows the team nothing of their profile. No answer is asked of a bot, which the team's own admins create and which shows in full; of a person who gives themselves a role; of the app's own code (a team service call with no caller); or of a person who accepted a role on that resource, or on a resource above it below the root: a promotion, or a role on a resource under a team they joined. A person leaves a resource's team with `DELETE api/team/users/current/resources/{resourceId}`. Removing someone's last role deletes a bot, or an account an email add made that was never used, but never a person who has signed in. "My resources" (`api/team/users/current/resources`) lists the resources where the person holds an accepted role, never those they reach through one above.

Every resource keeps an accepted owner (a role with `RoleWriteOwner`), on it or on a resource above it below the root: its last owner can't leave, be removed, be given a lesser role or be deleted, and makes someone else an owner first, or deletes the resource. Each team change is read and written in one serializable transaction (`IRoleProvider.ChangeUserRoles`), so two at once can't both take the last owner, and a change that is refused leaves every role as it was. The root has no owner, and a resource that has no owner role at all is outside the rule. A team change is never made inside another transaction of the role database (refused): its isolation and commit are its own. The tree is read beside the change, not in its transaction, so move a resource to another parent while its team is quiet, as a migration does; and an account deleted at the very moment someone gives it a role can keep that role, a window a moment wide that the deletion's second sweep of its roles narrows. `TeamService` keeps it, so the app's own calls to it do too; the role provider's primitives under it (`AddUserRole`, `RemoveUserRoles`) don't, as deleting a resource takes its roles with it. Deleting a user takes their roles too.

Upgrading to 6.0: `AddGrayMintCommonAuthorizationForApp` no longer registers GrayMint's sign-in controller (`api/authentication`: sign-in, sign-up, refresh token, the current user, sign out everywhere, and, where the settings allow them, a user's own API key and Google's sign-in), its `AuthenticationService` or its `AuthenticationControllerOptions`. An app that serves any of those endpoints, or injects `AuthenticationService`, calls `services.AddGrayMintAuthenticationController()` once, with its options if it passed any. The call serves every endpoint the settings allow, so an app that wants the service alone serves them too. Without the call GrayMint maps none of the endpoints and registers neither, and it raises no error of its own. `AuthenticationController` is internal now: it can't be subclassed or named, and the call is the only way to serve it. A service that only checks the keys or tokens its callers bring, such as an API for shops, and uses neither the endpoints nor `AuthenticationService`, makes no call and has no public sign-in.

Upgrading to 5.0: a role nobody accepted gives nothing now, where a member's first request used to confirm it. Accept the roles already given once, before 5.0 first starts; run later, this would accept real invitations. Remove the roles of users deleted before 5.0 too, which deleting a user left behind, or an account that is gone would still count as an owner:

```sql
-- SQL Server
UPDATE [gmrole].[UserRoles] SET [ConfirmedTime] = SYSUTCDATETIME() WHERE [ConfirmedTime] IS NULL
DELETE FROM [gmrole].[UserRoles] WHERE [UserId] NOT IN (SELECT [UserId] FROM [gmuser].[Users])
-- PostgreSQL
UPDATE gmrole."UserRoles" SET "ConfirmedTime" = now() WHERE "ConfirmedTime" IS NULL;
DELETE FROM gmrole."UserRoles" WHERE "UserId" NOT IN (SELECT "UserId" FROM gmuser."Users");
```

The two databases are one where the role and user providers share a connection; where they don't, run the second statement with the deleted users' ids.

5.0 also drops `TeamControllerOptions.AllowOwnerSelfRemove` (the owner rule above replaces it), and `IRoleProvider.AddUserRole` takes whether the role is accepted, beside the new `AcceptUserRole`.

Upgrading an existing SQL Server database: the role provider creates missing tables, not missing columns, so add `ConfirmedTime` before the new version starts. The members already on a team are confirmed once, with the column, so they keep showing in full:

```sql
IF COL_LENGTH('gmrole.UserRoles', 'ConfirmedTime') IS NULL
BEGIN
    ALTER TABLE [gmrole].[UserRoles] ADD [ConfirmedTime] datetime2(0) NULL
    EXEC('UPDATE [gmrole].[UserRoles] SET [ConfirmedTime] = SYSUTCDATETIME()')
END
```

Emails are looked up and stored lower-cased. On a database that compares text case-sensitively (PostgreSQL, SQLite), lower-case the emails already stored once, or an email stored in another case is not found and adding it again creates a second account.

### 2. Service Registration (from Sample Web API)
```csharp
var builder = WebApplication.CreateBuilder(args);
var services = builder.Services;

// Load options
var appOptions = builder.Configuration.GetSection("App").Get<AppOptions>();
services.Configure<AppOptions>(builder.Configuration.GetSection("App"));

// Register shared services and Swagger
services
    .AddGrayMintCommonServices();

// Register Authorization and Roles
builder.AddGrayMintCommonAuthorizationForApp(
    GmRole.GetAll(typeof(Roles)),
    options => options.UseSqlServer(builder.Configuration.GetConnectionString("AppDatabase")));

// Optional: the sign-in endpoints (api/authentication), for an app whose people sign in through it
services.AddGrayMintAuthenticationController();

// Optional: Register Resource Provider
if (appOptions.UseResourceProvider)
    services.AddGrayMintResourceProvider(
        new ResourceProviderOptions(),
        options => options.UseSqlServer(builder.Configuration.GetConnectionString("AppDatabase")));

// Add EF Core & domain services
services.AddDbContext<AppDbContext>(options =>
    options.UseSqlServer(builder.Configuration.GetConnectionString("AppDatabase")));
services.AddItemServices();
```

### 3. Middleware & Execution
```csharp
var webApp = builder.Build();
webApp.UseGrayMintCommonServices();
await webApp.UseGrayMintCommonAuthorizationForApp(CancellationToken.None);
await webApp.Services.UseGrayMintDatabaseCommand<AppDbContext>(args, CancellationToken.None);

if (appOptions.UseResourceProvider)
    await webApp.Services.UseGrayMintResourceProvider(CancellationToken.None);

await GrayMintApp.RunAsync(webApp, args);
```

---

## 🧪 Permission Check Example

```csharp
    [HttpGet("itemId/by-role")]
    [Authorize("DefaultPolicy", Roles = ["SystemAdmin", "SystemReader"])
    public Task<Item> GetByRole(int appId, int itemId)
    {
        return itemService.Get(appId, itemId);
    }

    [HttpPost("by-permission")]
    [AuthorizeAppIdPermission(Permissions.AppWrite)]
    public Task<Item> CreateByPermission(int appId, ItemCreateRequest? createRequest = null)
    {
        return itemService.Create(appId, createRequest);
    }
```

---
## 🧩 Extending

Implement custom providers:
- `IRoleProvider`
- `IUserProvider`
- `IResourceProvider`

These interfaces allow full control over how roles, users, and resources are managed.

An `IAuthorizationProvider`'s answers for a token are cached by the token's claims, leaving out the ones every copy differs in (`jti`, `iat`, `exp`, `nbf`, and a refresh token's embedded access token), so they must not depend on those.

---

## 🔑 An OpenID Connect identity provider's tokens

`GrayMint.Authorization.OpenIdAuthentications` is a package of its own, for a service whose people sign in
at an OpenID Connect identity provider and that issues no tokens itself. It needs none of the
authentication packages above; the roles and permissions work with it as they are.

```cs
services
    .AddAuthentication(OpenIdAuthenticationDefaults.AuthenticationScheme)
    .AddGrayMintOpenIdAuthentication(new OpenIdAuthenticationOptions {
        Providers = [
            new OpenIdProviderOptions {
                Name = "main",                       // never changes: users are tied under it
                Issuer = "https://id.example.com/",  // as the provider's tokens carry it
                Audience = "files.example.com",      // this service, as its access tokens name it
                ClientIds = ["files"]                // the applications whose people sign in here
            }
        ]
    });
services.AddGrayMintOpenIdAuthenticationDb(options => options.UseNpgsql(connectionString));
```

- **An access token is taken only as the provider's own, for this service**: signed by a key the provider
  publishes, in the one way it signs, in its name, naming this service as its audience, not run out, and an
  access token by its own word (`typ` is `at+jwt`), which an ID token of the same provider is not. The
  provider's keys are read from its address, and again when a token names one that isn't known yet.
- **A name is read to its last letter.** An audience or an application whose name is this one's with a
  slash more is another one.
- **A caller is a user only by a binding**: the provider's own id of the account (`sub`), tied to a local
  user. An account that is tied to nobody is refused, whatever its token says; an address in a token ties
  nobody. The id may be as long as OpenID Connect allows, 255 characters.
- **`OpenIdSignInService.SignIn`** is what an application calls once, with the ID token it got for its
  person. The first time, it ties the account to the user of its address, on the provider's word that the
  address is the person's (`email_verified`), and only to a user that no account is tied to yet. Where
  `AllowSelfRegister` is on, someone who is no user yet becomes one then.
- **`OpenIdSignInService.SignUp`** is for a service whose people become users at a step of its own, such as
  a page where they accept its terms. It does what `SignIn` does, and someone who is no user yet becomes
  one, whatever `AllowSelfRegister` says. With the setting off, a sign-in alone makes nobody a user.
- **A user who was made by their address alone takes the name of the account that is tied to them**, once.
  A name the service gave them stays, and so does the one they took, whatever the account is called later.
- **A person who becomes a user by themselves is kept with their address in lower case**, however the
  provider spells it. A user made by hand is found by the address as the provider spells it, and then in
  lower case: write it in lower case, and a service that looks for people by a typed address finds each
  one once.
- **The ID token must be meant for one of the service's applications, and asked for by one of them.** A
  token says who asked for it (`azp`) when it is meant for several applications, and may say so anyway: one
  that another application asked for is refused, though it names one of the service's beside its own, and
  so is one for several that names nobody.
- A user is tied to one account, and an account to one user: the table's own keys hold that, also for two
  sign-ins that come at the same moment.
- **A locked user is tied to no account**: the one that tried while the user was locked would be the user's
  from the day the lock is taken off.
- **The tie of a user that was removed is dropped** when its account signs in next, and the account comes
  as for the first time. Left there, it would keep the person out for good, also once they are made a user
  again.
- **`UserBindingStore.RemoveUser` ends a user's sessions here**: every tie of the user goes, with what the service
  kept of it, so each of their accounts' access tokens is refused at its next call, and the account's next sign-in
  ties it anew. It ends nothing at the provider: a token renewed there works again once the person signs in.
- **A provider may sign people in for tenants of its own**, as an identity service does that a platform's customers each
  have a tenant at: each with an issuer and accounts of its own, and the provider's keys, audience and applications.
  `HasTenants` on the provider turns it on, and the service registers an `IOpenIdTenantResolver`, a singleton, which says for
  an issuer which tenant it is, as they come and go while the service runs. An issuer it doesn't know is refused, though
  the provider's keys signed the token.
  - A tenant's accounts are tied under the tenant's own `Name`, which never changes, also where its issuer does.
  - They are users of their own: each is kept under its address with the tenant's `UserEmailPrefix` before it, so the same
    address at the provider or at another tenant is another user. End the prefix in a character that no address has, such as a
    space. Whoever shows a user's address, or finds one by it, takes the prefix off or puts it before it.
  - One provider may have tenants, in a service that takes no other tokens (`OtherTokensScheme`): an unknown issuer's token
    goes to it alone.
- **Each application of a provider may be a tenant**, for a platform whose customers' sites share the accounts of one
  sign-in and must not share its tokens: a person has one account and one password for all of them, and a token of one site
  is nobody's at another. `HasTenantPerApplication` on the provider turns it on, and the service registers an
  `IOpenIdApplicationTenantResolver`, a singleton, which says for a client id which tenant it is, or null for none.
  - An access token is for one site alone, by the audience `<Audience>/<client id>`, and an ID token by its client id. Any
    other token of the provider is refused, one for the service's plain audience too, and one of another issuer.
  - The account is a user of its own at each site, tied and kept as above by the tenant's `Name` and `UserEmailPrefix`.
  - Where each site has a host, let the resolver answer for the request's own site alone: a token of any other is refused
    there before anything reads it further.
  - Such a provider names no `ClientIds` and has no `HasTenants`. More than one may be there, each with its own sites.

- **A service that also issues tokens of its own**, such as GrayMint's for its machines while its people sign in
  at the provider, names the scheme that takes them in `OtherTokensScheme` and keeps
  `OpenIdAuthenticationDefaults.AuthenticationScheme` as its default. A token is handed on by the issuer it
  names, before anything is checked: one that names a provider is that provider's alone, also when it fails
  there, and every other token, or a request with none, goes to the named scheme. Each token is checked once,
  by its own issuer's rules. Without the setting a token of no provider goes to the first provider, which
  refuses it.

  ```cs
  services
      .AddAuthentication(OpenIdAuthenticationDefaults.AuthenticationScheme)
      .AddGrayMintOpenIdAuthentication(new OpenIdAuthenticationOptions {
          Providers = [ /* as above */ ],
          OtherTokensScheme = GrayMintAuthenticationDefaults.AuthenticationScheme
      });
  ```

- **An action that needs a stronger or a more recent proof of its person** (RFC 9470's step-up) says so by an
  `AuthenticationRequirement`: a level (`Acr`, such as `mfa`) and a time (`MaxAge`), read from the `acr` and
  `auth_time` the provider wrote into the access token. `Ensure` refuses a token short of it, or without them, with
  `InsufficientUserAuthenticationException`, which `UseGrayMintStepUpChallenge` answers as RFC 9470's challenge: 401,
  `WWW-Authenticate: Bearer error="insufficient_user_authentication", ..., acr_values="mfa", max_age="300"`, and
  GrayMint's error with the same `acr_values` and `max_age` in its data, for a browser application, which may not read
  the header of another origin's answer. The application asks the provider for them (its authorize request's
  `acr_values` and `max_age`) and calls again with the new token. A phishing-resistant proof (`phr`) meets `mfa`; a
  level of another name is met by itself alone. The clocks may be a minute apart, so a proof the provider took as
  recent enough isn't refused again, and one further in the future is no proof. The level and the time come from the
  principal's own identity, the token the endpoint acts for; `Issuer` names the provider whose word counts where a
  service takes several. A `MaxAge` of zero takes a token whose `auth_time` is no more than a minute old by this
  service's clock, more where the provider's clock runs ahead: it is not one proof per action, and a service that wants
  each action to take its own spends the token's `auth_time` itself. It is no check of who the caller is (a
  requirement of nothing is met by anyone): the endpoint's own authorization is. The challenge is never cached. The
  middleware goes after `UseGrayMintExceptionHandler`, which would answer the exception first otherwise.

  ```cs
  app.UseGrayMintExceptionHandler();
  app.UseGrayMintStepUpChallenge();

  // in an action
  new AuthenticationRequirement { Acr = "mfa", MaxAge = TimeSpan.FromMinutes(5) }.Ensure(User, timeProvider.GetUtcNow());
  ```

## 🏗 Repo layout & CI

- `src/` — the packable libraries; one shared version and package metadata via
  `src/Directory.Build.props`. `pub/PubVersion.json` is the version source of truth.
- `tests/` — test suites and sample hosts. Never packed.
- `.github/workflows/` — thin wrappers over the reusable CI in
  [GrayMint.Common](https://github.com/graymint/GrayMint.Common): every push to `main` builds,
  tests, bumps the version, and publishes to nuget.org; a daily job (02:30 UTC, right after
  GrayMint.Common's own update) upgrades all NuGet dependencies and republishes when tests pass.
  Nothing ships when tests fail.

Build locally:

```ps
dotnet build GrayMint.Authorization.slnx
dotnet test GrayMint.Authorization.slnx
```

## 📄 License

Licensed under the MIT License.


