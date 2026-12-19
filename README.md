# Spring Boot auth integration

The store API (products, likes, orders, profiles) as an OAuth 2.0 **resource server**: it checks
every access token itself, against the identity server's keys, with no call to the server per
request.

Its client is [sveltekit-auth-integration](https://github.com/a1i6ek/sveltekit-auth-integration).

## Where the security code lives

```text
src/main/java/com/avtotet/api/security/
  SecurityConfig.java      who may call what: public routes, everything else needs a token; headers
  AccessTokens.java        how a token is checked: typ at+jwt, signature, iss, aud, exp
  AuthProperties.java      every store.auth setting, checked at start-up
  TokenAuthorities.java    scope claim → SCOPE_x, roles claim → ROLE_x
  Authorize.java           @Authorize.Read, @Authorize.Write, @Authorize.CatalogAdmin
  Access.java              the admin role, configurable (store.auth.admin-role)
  TokenController.java     GET /api/me/token: the caller's token as this API sees it
  Caller.java              who is calling: sub, client, scopes, roles, sid, expiry (never logs the token)
  AuthUtils.java           the caller from anywhere: caller(), hasScope, requireScopes, requireAnyRole…
  CallerArgumentResolver   lets a controller take `Caller caller` or `Optional<Caller> caller`
src/main/java/com/avtotet/api/identity/
  IdentityServerClient     discovery, userinfo, introspection (RFC 7662) and keys; failures → 502
  AdminApiClient           the Admin API as admin-cli: users, roles now
  AdminCliTokens           admin-cli's tokens: client_credentials, private_key_jwt, kept and renewed
  AdminKeyFile             reads and checks the key file the admin panel saves
  RoleCheck                @roleCheck.holdsNow: a role in the token and still held
  AdminApiProperties       store.admin-api: url, key-file, scopes
src/main/java/com/avtotet/api/examples/
  AuthExamplesController   /api/examples/*: routes to play with, one way of checking each
```

## Helpers

```java
@GetMapping("/orders")
@Authorize.Read                                   // a fixed rule: an annotation
List<Order> mine(Caller caller) {                 // the caller, or 401
	return orders.of(caller.subject());           // key data on sub, never on email
}

Caller c = AuthUtils.requireScopes("store.write"); // in a service: 403 without it
if (AuthUtils.hasRole("support")) { … }            // decide instead of refusing
identity.userinfo(caller.token());                  // the person's profile, from the identity server
```

## Example routes

| Route                                  | Needs          | Shows                                                     |
| -------------------------------------- | -------------- | --------------------------------------------------------- |
| `GET /api/examples/public`             | nothing        | `Optional<Caller>`: signed in or not                      |
| `GET /api/examples/me`                 | a token        | the caller as the token says                              |
| `GET /api/examples/read`               | `store.read`   | an annotation (`@Authorize.Read`)                         |
| `GET /api/examples/write`              | `store.write`  | a check in code (`AuthUtils.requireScopes`)               |
| `GET /api/examples/admin`              | the admin role | `@PreAuthorize` with the role from the token              |
| `GET /api/examples/check`              | a token        | `?scope=&role=`: answers yes or no instead of 403         |
| `GET /api/examples/userinfo`           | a token        | the profile, fetched from the identity server             |
| `GET /api/examples/introspect`         | a token        | whether the token is still live (needs `INTROSPECTION_*`) |
| `GET /api/examples/discovery`, `/keys` | nothing        | what the identity server publishes                        |

The store web app's **Playground** page calls each of them. With curl:
`curl -H "Authorization: Bearer $TOKEN" http://localhost:8088/api/examples/me`.

## Roles

The identity server puts two kinds of role in the token, when the store's web application has
**assert roles** on and signs in with the `roles` scope:

| Claim          | What                                                   | In Spring       | Check with                       |
| -------------- | ------------------------------------------------------ | --------------- | -------------------------------- |
| `roles`        | the store application's roles (and those they include) | `ROLE_x`        | `@Authorize.Role("support")`     |
| `global_roles` | global roles, the same everywhere                      | `GLOBAL_ROLE_x` | `@Authorize.GlobalRole("staff")` |

The two never mix: an application role `admin` is not the global `admin`. In code, `caller.hasRole`
and `caller.hasGlobalRole`; `@Authorize.CatalogAdmin` uses the configured `ADMIN_ROLE`.

A token's roles are a snapshot from when it was issued: a role taken away in the admin panel
shows only at the next refresh. For what must stop at once, also ask the identity server, through
the Admin API (needs `ADMIN_CLI_KEY_FILE` and `users.read`):

```java
@PreAuthorize("@roleCheck.holdsNow(authentication, 'support')")        // in the token and held now
@PreAuthorize("@roleCheck.holdsGlobalNow(authentication, 'staff')")
adminApi.currentRoles(caller.subject(), caller.clientId())             // what they hold now
```

This check fails closed: if the identity server cannot be asked the answer is 502, never yes.
It costs one call each time, so keep it for the routes that need it.

Examples: `/api/examples/support` and `/staff` (from the token), `/admin-now` (token and now),
and `/roles`, which shows the token's roles and the current ones side by side with
`changedSinceToken`.

## The Admin API, as admin-cli

The API can call the identity server's Admin API as its own service, `admin-cli`: a machine
application that gets 15-minute tokens with `client_credentials`, signing each request with its
private key (`private_key_jwt`). Spring Security's OAuth 2 client keeps the token and asks for
the next one before it runs out.

1. Admin panel → Applications → **admin-cli** → Credentials → **Generate a new key**. The browser
   saves `admin-cli-key.json`; the server keeps only the public half.
2. **API access** → Admin API → tick only what the API needs (`users.read` for the examples).
3. Move the file out of Downloads, readable only by you (git ignores `*-key.json`):

   ```sh
   mkdir -p secrets && mv ~/Downloads/admin-cli-key.json secrets/ && chmod 600 secrets/admin-cli-key.json
   ADMIN_CLI_KEY_FILE=secrets/admin-cli-key.json ./mvnw spring-boot:run
   ```

The start-up line then says `Admin API as admin-cli at http://localhost:5175 [users.read]`. The
file is checked at start: a public key, a key made at another issuer or a missing file stops the
API with the reason.

The token speaks for admin-cli, not for the person calling this API, so every route using it
decides who may: `/api/examples/admin-api/me` reads only the caller's own record, and
`/api/examples/admin-api/users` needs the store's admin role. When admin-cli lacks a permission,
the answer is 502 with the reason (`give it the permission under API access`): it is a setup
problem, not the caller's.

## Configuration

Two short files in `src/main/resources`, grouped and commented (a comment is its own line: `#` after a value would become part of it):

- **`application.properties`**: every setting, with defaults for development on this machine.
- **`application-prod.properties`**: only what production changes. Start it with
  `SPRING_PROFILES_ACTIVE=prod`.

Set values as environment variables, or in production in `.env.prod` beside the jar (git-ignored;
the environment wins):

| Variable                                                 | Development default            | In production                             |
| -------------------------------------------------------- | ------------------------------ | ----------------------------------------- |
| `ISSUER`                                                 | `http://localhost:5173`        | **required**, https                       |
| `API_RESOURCE`                                           | `http://localhost:8081`        | **required**: this API's identifier (aud) |
| `JWKS_URI`                                               | `ISSUER/.well-known/jwks.json` | the same, unless your keys live elsewhere |
| `ADMIN_ROLE`                                             | `store-admin`                  | the same                                  |
| `INTROSPECTION_CLIENT_ID`, `INTROSPECTION_CLIENT_SECRET` | unset (off)                    | optional, both or neither                 |
| `EXAMPLES_ENABLED`                                       | `true`                         | always off                                |
| `PORT`                                                   | `8088`                         | `8080`                                    |

The `store.auth` settings are checked when the API starts. A mistake stops it with the reason,
for example `store.auth.issuer (ISSUER) must use https (plain http only on localhost)`, instead
of every request failing later. A running API logs one line saying what it trusts:

```text
Accepting access tokens from https://auth.example.com for https://api.example.com (keys: …); admin role store-admin; introspection off; example routes off
```

## Security

- **Tokens** are checked locally before any controller runs (see What it checks).
- **Deny by default**: only the catalogue, three example routes and health are open; everything
  else needs a token, and each route its scope or role.
- **Stateless**: bearer tokens only, so no cookies, sessions or CSRF. No CORS: browsers never call
  the API directly.
- **Headers** on every answer: `Content-Security-Policy: default-src 'none'`, `X-Frame-Options:
DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and HSTS over
  https.
- **Errors** say what went wrong (RFC 9457 problem details), never how: no stack traces or
  exception names.
- **Actuator** exposes `/actuator/health` (and `/liveness`, `/readiness`) with no details;
  `env`, `beans`, `heapdump` and the rest are switched off.
- **Production** refuses http issuers, has no localhost defaults, turns the example routes off,
  trusts `X-Forwarded-*` from its proxy, shuts down gracefully and logs JSON (ECS) lines.
- **Secrets** (`INTROSPECTION_CLIENT_SECRET`) are never printed: `toString` masks them.

Controllers say what they need with one annotation each:

```java
@GetMapping("/{id}")
@Authorize.Read
public Order get(@AuthenticationPrincipal Jwt jwt, @PathVariable String id) { … }
```

## What it checks

Every token, before any route (RFC 9068):

- `typ: at+jwt`, so an ID token is never taken for an access token
- the signature, against the issuer's JWKS
- `iss` is the configured issuer, and `aud` names this API
- `exp` and `iat` (Spring's default clock skew: 60 s)

Then per route:

| Route                                                        | Needs                                    |
| ------------------------------------------------------------ | ---------------------------------------- |
| `GET /api/products`, `/api/products/{id}`, `/api/categories` | nothing                                  |
| reading likes, orders, profile                               | `store.read`, in a person's token        |
| liking, ordering, cancelling, saving the profile             | `store.write`, in a person's token       |
| creating, changing, deleting products                        | `store.write` and the `store-admin` role |

Users are keyed on `sub`. Someone else's order answers 404, never 403, so its existence is not
given away. A service's `client_credentials` token is named after the client (`sub` is its
`client_id`), so it never reaches a person's data, whatever its scopes (`Access.isPerson`).

## Run

At the identity server, register an API with identifier `http://localhost:8081` (a name only: the API runs on 8088) and scopes
`store.read` and `store.write`. For the catalogue admin, add an application role `store-admin`
with "assert roles" on.

```sh
./mvnw spring-boot:run   # http://localhost:8088
./mvnw test
```

Java 25. Data lives in memory: restarting clears orders, likes and profiles.

The keys are fetched by Nimbus (the JOSE library under Spring Security) rather than a
`RestTemplate`, deprecated since Spring Framework 7.1: over HTTP/1.1, with 2 s timeouts and a
64 KB limit; cached, refreshed ahead of expiry, refetched at most every 30 s for a key it has
not seen (rotation), and retried once. Tokens must be signed RS256, PS256 or ES256.

## Tests

`./mvnw test`:

| Class                       | Proves                                                                                                                                                                                                                                                                                                          |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AdminApiClientTests`       | against a stand-in server that checks the assertion (key, kid, iss, sub, aud, jti once, 5 min) and resource: a token is fetched once and reused, a refused one replaced once, an unknown key gets none, a missing permission says what to grant, a wrong key file stops start-up, the private key never printed |
| `AuthPropertiesTests`       | settings: https unless localhost, no trailing slash, issuer and audience required, introspection both or neither, the secret never printed                                                                                                                                                                      |
| `HardeningTests`            | the security headers, HSTS over https, no CORS, health says only UP, the rest of actuator unreachable, errors without internals                                                                                                                                                                                 |
| `ProductionProfileTests`    | the prod profile takes ISSUER and API_RESOURCE from the environment and has no example routes                                                                                                                                                                                                                   |
| `AuthExamplesTests`         | each example route: 401, 403 and 200 as the token allows; the token never echoed; discovery and keys show only public fields                                                                                                                                                                                    |
| `IdentityServerClientTests` | against a stand-in server: userinfo carries the bearer token, introspection authenticates as the API, a refusal is 401, unreachable is 502, another issuer is refused                                                                                                                                           |
| `CallerTests`               | claims read from a token; scope and role questions; the token never in `toString`                                                                                                                                                                                                                               |
| `JwtDecoderTests`           | against keys served over HTTP: a good token passes; an ID token, no `typ`, another key with the same `kid`, another issuer or API, an expired token, HS256, `alg: none` and garbage are refused                                                                                                                 |
| `AccessRulesTests`          | anonymous routes, 401 without a token, scopes per route, the admin role for the catalogue, someone else's order is 404                                                                                                                                                                                          |
| `TokenChecksTests`          | the RFC 9068 validator, and scopes and roles becoming authorities                                                                                                                                                                                                                                               |
