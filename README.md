# Spring Boot auth integration

The store API (products, likes, orders, profiles) as an OAuth 2.0 **resource server**: it checks
every access token itself, against the identity server's keys, with no call to the server per
request.

Its client is [sveltekit-auth-integration](https://github.com/a1i6ek/sveltekit-auth-integration).

## Where the security code lives

```text
src/main/java/com/avtotet/api/security/
  SecurityConfig.java      the filter chain (stateless, bearer only) and the JWT decoder
  TokenAuthorities.java    scope claim → SCOPE_x, roles claim → ROLE_x
  Authorize.java           @Authorize.Read, @Authorize.Write, @Authorize.CatalogAdmin
  Access.java              the admin role, configurable (store.auth.admin-role)
  AuthProperties.java      issuer, JWKS URI, audience, admin role
  TokenController.java     GET /api/me/token: the caller's token as this API sees it
```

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

| Route                                                                     | Needs                                           |
| ------------------------------------------------------------------------- | ----------------------------------------------- |
| `GET /api/products`, `/api/products/{id}`, `/api/categories`              | nothing                                         |
| reading likes, orders, profile                                            | `store.read`                                    |
| liking, ordering, cancelling, saving the profile                          | `store.write`                                   |
| creating, changing, deleting products                                     | `store.write` and the `store-admin` role        |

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

| Setting        | Default                                      |
| -------------- | -------------------------------------------- |
| `ISSUER`       | `http://localhost:5173`                      |
| `JWKS_URI`     | `http://localhost:5173/.well-known/jwks.json` |
| `API_RESOURCE` | `http://localhost:8081` (the expected `aud`) |
| `ADMIN_ROLE`   | `store-admin`                                |
| `PORT`         | `8081`                                       |

Java 25. Data lives in memory: restarting clears orders, likes and profiles.

The JWKS is fetched over HTTP/1.1 (`SimpleClientHttpRequestFactory`): the JDK client asks plain
http to upgrade to HTTP/2, which some development servers never answer.
