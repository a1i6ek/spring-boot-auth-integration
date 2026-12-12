# Spring Boot auth integration

The store API (products, likes, orders, profiles) as an OAuth 2.0 **resource server**: it checks
every access token itself, against the identity server's keys, with no call to the server per
request.

Its client is [sveltekit-auth-integration](https://github.com/a1i6ek/sveltekit-auth-integration).

## Where the security code lives

```text
src/main/java/com/avtotet/api/security/
  SecurityConfig.java      the filter chain (stateless, bearer only) and the JWT decoder (Nimbus keys)
  TokenAuthorities.java    scope claim → SCOPE_x, roles claim → ROLE_x
  Authorize.java           @Authorize.Read, @Authorize.Write, @Authorize.CatalogAdmin
  Access.java              the admin role, configurable (store.auth.admin-role)
  AuthProperties.java      issuer, JWKS URI, audience, admin role
  TokenController.java     GET /api/me/token: the caller's token as this API sees it
  Caller.java              who is calling: sub, client, scopes, roles, sid, expiry (never logs the token)
  AuthUtils.java           the caller from anywhere: caller(), hasScope, requireScopes, requireAnyRole…
  CallerArgumentResolver   lets a controller take `Caller caller` or `Optional<Caller> caller`
src/main/java/com/avtotet/api/identity/
  IdentityServerClient     discovery, userinfo, introspection (RFC 7662) and keys; failures → 502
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
`curl -H "Authorization: Bearer $TOKEN" http://localhost:8081/api/examples/me`.

## Production

`SPRING_PROFILES_ACTIVE=prod java -jar target/api-0.0.1-SNAPSHOT.jar` reads
`application-prod.properties`, which takes its values from the environment or from `.env.prod`
in the working directory (git-ignored; the environment wins). `ISSUER` and `API_RESOURCE` have
no default there: the API will not quietly trust localhost. The profile also turns on graceful
shutdown, forwarded headers from a proxy, JSON logs (ECS) and errors without stack traces.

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
| reading likes, orders, profile                               | `store.read`                             |
| liking, ordering, cancelling, saving the profile             | `store.write`                            |
| creating, changing, deleting products                        | `store.write` and the `store-admin` role |

Users are keyed on `sub`. Someone else's order answers 404, never 403, so its existence is not
given away.

## Run

At the identity server, register an API with identifier `http://localhost:8081` and scopes
`store.read` and `store.write`. For the catalogue admin, add an application role `store-admin`
with "assert roles" on.

```sh
./mvnw spring-boot:run   # http://localhost:8081
./mvnw test
```

| Setting        | Default                                       |
| -------------- | --------------------------------------------- |
| `ISSUER`       | `http://localhost:5173`                       |
| `JWKS_URI`     | `http://localhost:5173/.well-known/jwks.json` |
| `API_RESOURCE` | `http://localhost:8081` (the expected `aud`)  |
| `ADMIN_ROLE`   | `store-admin`                                 |
| `PORT`         | `8081`                                        |

Java 25. Data lives in memory: restarting clears orders, likes and profiles.

The keys are fetched by Nimbus (the JOSE library under Spring Security) rather than a
`RestTemplate`, deprecated since Spring Framework 7.1: over HTTP/1.1, with 2 s timeouts and a
64 KB limit; cached, refreshed ahead of expiry, refetched at most every 30 s for a key it has
not seen (rotation), and retried once. Tokens must be signed RS256, PS256 or ES256.

## Tests

`./mvnw test`:

| Class                       | Proves                                                                                                                                                                                          |
| --------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AuthExamplesTests`         | each example route: 401, 403 and 200 as the token allows; the token never echoed; discovery and keys show only public fields                                                                    |
| `IdentityServerClientTests` | against a stand-in server: userinfo carries the bearer token, introspection authenticates as the API, a refusal is 401, unreachable is 502, another issuer is refused                           |
| `CallerTests`               | claims read from a token; scope and role questions; the token never in `toString`                                                                                                               |
| `JwtDecoderTests`           | against keys served over HTTP: a good token passes; an ID token, no `typ`, another key with the same `kid`, another issuer or API, an expired token, HS256, `alg: none` and garbage are refused |
| `AccessRulesTests`          | anonymous routes, 401 without a token, scopes per route, the admin role for the catalogue, someone else's order is 404                                                                          |
| `TokenChecksTests`          | the RFC 9068 validator, and scopes and roles becoming authorities                                                                                                                               |
