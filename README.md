# spring-boot-jwt

Bearer token security for Spring Boot servlet applications and the services that call each other.

- **Issue tokens:** `TokenIssuer` signs them with an HMAC secret or an RSA/EC key.
- **Publish your public keys:** the JWK set at `/.well-known/jwks.json`.
- **Accept tokens from trusted issuers:** this service itself, other services, and identity providers
  such as Keycloak, Auth0 and Entra ID, with their roles and scopes mapped to authorities.
- **Call other services:** `RestClient`s that send a self-signed service token, an OAuth2
  client-credentials token, an API key, or the logged-in user's token.
- **Optional modules:**
  - API keys for partners and scripts.
  - Login for the service's own users (`jwt-login`).
  - A backend for single-page applications (`jwt-bff`).
  - Test helpers (`jwt-test`).
- **401 and 403 responses:** problem details (RFC 9457), with authentication events and Micrometer
  metrics.

It builds on Spring Security 7's resource server (`JwtEncoder`/`JwtDecoder`). There is no jjwt and no
custom filter chain to learn: it is auto-configuration plus one `http.with(...)` configurer.

| Version | Spring Boot | Java | Branch |
|---------|-------------|------|--------|
| 2.0.x   | 4.2         | 21   | `main` |
| 1.0.x   | 3.5         | 17   | `1.x` (JPA user entities; maintenance only) |

Coming from 1.x? Read [MIGRATION.md](MIGRATION.md).

## Contents

- [Installation](#installation)
- [Quick start: a resource server](#quick-start-a-resource-server)
- [Issuing tokens](#issuing-tokens)
- [Trusting identity providers and other services](#trusting-identity-providers-and-other-services)
- [Service-to-service calls](#service-to-service-calls)
- [API keys](#api-keys)
- [Login for your own users (jwt-login)](#login-for-your-own-users-jwt-login)
- [Backend for a single-page application (jwt-bff)](#backend-for-a-single-page-application-jwt-bff)
- [Your own security filter chains](#your-own-security-filter-chains)
- [Errors, events and metrics](#errors-events-and-metrics)
- [Testing (jwt-test)](#testing-jwt-test)
- [Properties](#properties)

## Installation

```xml
<dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>xyz.catuns.spring</groupId>
            <artifactId>jwt-dependencies</artifactId>
            <version>2.0.0</version>
            <type>pom</type>
            <scope>import</scope>
        </dependency>
    </dependencies>
</dependencyManagement>

<dependencies>
    <dependency>
        <groupId>xyz.catuns.spring</groupId>
        <artifactId>jwt-spring-boot-starter</artifactId>
    </dependency>
    <!-- Optional -->
    <dependency>
        <groupId>xyz.catuns.spring</groupId>
        <artifactId>jwt-login</artifactId>
    </dependency>
    <dependency>
        <groupId>xyz.catuns.spring</groupId>
        <artifactId>jwt-bff</artifactId>
    </dependency>
    <dependency>
        <groupId>xyz.catuns.spring</groupId>
        <artifactId>jwt-test</artifactId>
        <scope>test</scope>
    </dependency>
</dependencies>
```

```kotlin
implementation(platform("xyz.catuns.spring:jwt-dependencies:2.0.0"))
implementation("xyz.catuns.spring:jwt-spring-boot-starter")
testImplementation("xyz.catuns.spring:jwt-test")
```

Every artifact is on Maven Central. Snapshots of `main` are on the Central snapshots repository.

| Artifact | What it adds |
|---|---|
| `jwt-spring-boot-starter` | Everything below except the optional modules |
| `jwt-core` | `JwtKeys`, `TokenIssuer`, `TrustedIssuer`, authorities presets, `ApiKeys` |
| `jwt-security` | `JwtSecurityConfigurer`, problem details, the JWK set endpoint, API key filter, events and metrics |
| `jwt-client` | `JwtClients`: outgoing `RestClient`s and HTTP service groups |
| `jwt-autoconfigure` | The auto-configuration and `@EnableJwtSecurity` |
| `jwt-login` | `POST /auth/token`, `/auth/refresh`, `/auth/logout` with refresh token rotation |
| `jwt-bff` | OAuth2 login for SPAs: tokens stay on the server, the browser gets a session cookie |
| `jwt-test` | `TestTokens`, `TestIssuer`, `@WithJwt`, MockMvc request post-processors |

## Quick start: a resource server

A service that accepts tokens from an identity provider, and issues none:

```java
@SpringBootApplication
@EnableJwtSecurity
public class OrdersApplication {
    public static void main(String[] args) {
        SpringApplication.run(OrdersApplication.class, args);
    }
}
```

```yaml
jwt:
  issuer: https://orders.example.com        # this service's id, the audience tokens must name
  trust:
    issuers:
      - issuer: https://login.example.com/realms/shop
        issuer-uri: https://login.example.com/realms/shop
        audiences: [orders]
        authorities:
          preset: keycloak
```

Every request now needs a valid bearer token, except `jwt.security.public-paths`:
`/swagger-ui/**`, `/v3/api-docs/**`, `/actuator/health/**` and `/error/**` by default.
- The chain is stateless.
- CORS rejects cross-origin requests until `jwt.security.cors.allowed-origins` is set.
- 401 and 403 are problem details.
- With Actuator, its other endpoints need a token too; the chain replaces Spring Boot's default one for them.
- Inside your code, the caller is a `JwtAuthenticationToken`:

```java
@GetMapping("/orders")
@PreAuthorize("hasAuthority('SCOPE_orders.read')")
List<Order> orders(@AuthenticationPrincipal Jwt jwt) { ... }
```

Security is opt-in: without `@EnableJwtSecurity` the library configures keys, issuers and clients,
but no filter chain. Defining your own `SecurityFilterChain` bean also replaces the default one (see
[Your own security filter chains](#your-own-security-filter-chains)).

## Issuing tokens

Configure a signing key and `jwt.issuer`. You then get a `TokenIssuer` bean, and the service trusts its
own tokens:

```yaml
jwt:
  issuer: https://orders.example.com
  expiration: 1h
  keys:
    private-key: file:/run/secrets/jwt-key.pem   # PKCS#8 RSA (2048+) or EC (P-256/384/521)
    # secret: ${JWT_SECRET}                      # or HMAC, at least 256 bits, never published
```

```java
JwtToken token = tokenIssuer.issue(authentication);                  // sub, iss, aud, authorities, jti
JwtToken forBilling = tokenIssuer.issue(
        TokenRequest.of("alice", List.of("ROLE_USER")).withAudiences(List.of("https://billing.example.com")),
        claims -> claims.claim("tenant", "acme"));
token.value(); token.expiresAt();
```

With an RSA or EC key, the public keys are served at `/.well-known/jwks.json`
(`jwt.jwks.path`), so other services can verify your tokens. An HMAC secret is never published.

To rotate keys, sign with the new key and keep accepting tokens signed with the old one until they
expire:

```yaml
jwt:
  keys:
    private-key: file:/run/secrets/jwt-key-2027.pem
    key-id: 2027-01
    previous:
      - key-id: 2026-06
        public-key: file:/run/secrets/jwt-key-2026.pub.pem
```

A missing or short secret, a bad PEM, or an incomplete trusted issuer fails startup. The error
names the property.

## Trusting identity providers and other services

Each entry of `jwt.trust.issuers` is matched by the token's `iss`, and its keys come from one of:

| Property | Where the keys come from |
|---|---|
| `issuer-uri` | The issuer's OpenID configuration (fetched on first use) |
| `jwk-set-uri` | A JWK set, such as another service's `/.well-known/jwks.json` |
| `public-key` | One PEM public key |
| `secret` | A shared HMAC secret (for example a 1.x service's `jwt.secret`) |

A token must name one of the issuer's `audiences` (by default `jwt.issuer`). Its authorities are read
by a preset, or from one claim:

| `authorities.preset` | Reads |
|---|---|
| `scope` (default) | `scope` or `scp` → `SCOPE_x` |
| `authorities` | `authorities` claim as is (services that use this library) |
| `keycloak` | `realm_access.roles` and, with `client-id`, `resource_access.<client-id>.roles` → `ROLE_x`; `scope` → `SCOPE_x` |
| `auth0` | `scope` and `permissions` → `SCOPE_x` |
| `entra` | `scp` → `SCOPE_x`, `roles` → `ROLE_x` |

```yaml
jwt:
  trust:
    issuers:
      - issuer: https://catalog.example.com                    # another service using this library
        jwk-set-uri: https://catalog.example.com/.well-known/jwks.json
        authorities: { preset: authorities }
      - issuer: https://example.eu.auth0.com/
        issuer-uri: https://example.eu.auth0.com/
        audiences: [https://api.example.com]
        authorities: { preset: auth0 }
      - issuer: https://legacy.example.com
        public-key: classpath:legacy.pub.pem
        authorities: { claim: groups, prefix: GROUP_ }
        principal-claim: preferred_username
```

For anything properties can't express, define `TrustedIssuer` beans; they are added to the list:

```java
@Bean
TrustedIssuer partner() {
    return TrustedIssuer.builder("https://partner.example.com")
            .jwkSetUri("https://partner.example.com/keys")
            .audiences(List.of("https://orders.example.com"))
            .authorities(AuthoritiesPreset.SCOPE.converter())
            .build();
}
```

## Service-to-service calls

Each `jwt.client.registrations.<name>` entry builds a `RestClient` in `JwtClients`. An HTTP service
group with the same name gets the same interceptor.

```yaml
jwt:
  client:
    registrations:
      billing:                          # type: service-token (the default)
        base-url: https://billing.example.com
        audience: https://billing.example.com
        scopes: [invoices.write]
      payments:
        type: client-credentials        # a token from your identity provider
        registration-id: payments       # a spring.security.oauth2.client registration
        base-url: https://payments.example.com
      geo:
        type: api-key
        api-key: ${GEO_API_KEY}
        header-name: X-API-Key
        base-url: https://geo.example.com
```

```java
Invoice invoice = jwtClients.restClient("billing")
        .post().uri("/invoices").body(request).retrieve().body(Invoice.class);
```

The four types:
- **`service-token`:** signs a token with `TokenIssuer`, with `sub` = `iss` = `jwt.issuer` and
  `aud` = the callee. Scopes go in `scope`. It lasts 5 minutes (`expiration`) and is reused until
  shortly before it expires. The callee trusts the caller through its JWK set, as above.
- **`client-credentials`:** needs `spring-boot-starter-security-oauth2-client`. The token belongs to
  the service, not to the current user.
- **`api-key`:** sends a fixed key in a header.
- **`token-relay`:** sends the logged-in user's token, in a BFF (see below).

A bad entry fails startup, and the error names it.

With HTTP interface clients:

```java
@ImportHttpServices(group = "billing", types = BillingClient.class)
```
```yaml
spring.http.serviceclient.billing.base-url: https://billing.example.com
```

## API keys

For partners and scripts that can't get tokens. Only SHA-256 hashes are configured or stored:

```bash
java -cp jwt-core-2.0.0.jar xyz.catuns.spring.jwt.core.apikey.ApiKeys partner
# key:  partner_...   (give this to the partner, once)
# hash: 3f1c...       (put this in your configuration)
```

```yaml
jwt:
  security:
    api-keys:
      header-name: X-API-Key
      keys:
        - name: partner-acme
          hash: 3f1c...
          scopes: [orders.read]
```

The caller sends `X-API-Key: partner_...` and is authenticated as `partner-acme` with
`SCOPE_orders.read`. A valid bearer token takes precedence. Unknown and expired keys fail the same
way. To keep keys in a database, define an `ApiKeyStore` bean (`findByHash`).

## Login for your own users (jwt-login)

Add `jwt-login`, a signing key, `jwt.issuer` and a `UserDetailsService`. You get:

| Endpoint | Body | Answer |
|---|---|---|
| `POST /auth/token` | `{"username": ..., "password": ...}` | `{"access_token", "token_type": "Bearer", "expires_in", "refresh_token"}` |
| `POST /auth/refresh` | `{"refresh_token": ...}` | A new pair; the old refresh token is spent |
| `POST /auth/logout` | `{"refresh_token": ...}` with the access token as bearer | 204; both are revoked |

```java
@Bean
UserDetailsService users(UserRepository repository) {
    return username -> repository.findByEmail(username)
            .map(user -> User.withUsername(user.email()).password(user.passwordHash())
                    .roles(user.roles()).disabled(!user.active()).build())
            .orElseThrow(() -> new UsernameNotFoundException(username));
}
```

How it behaves:
- **Passwords:** checked with the `PasswordEncoder` bean, or Spring's delegating encoder
  (`{bcrypt}...`).
- **Refresh tokens:** random, stored as SHA-256 hashes, and rotated on every use. A reused one
  revokes its whole family.
- **Refresh reloads the account:** a disabled user, or one whose roles changed, is noticed then.
- **Logout:** revokes the access token's `jti`.
- **Same answer for every rejected credential:** an unknown user, a wrong password and a locked
  account all get the same 401.

```yaml
jwt:
  login:
    path: /auth
    refresh-expiration: 14d
    store: auto                 # jdbc with a DataSource, memory otherwise (single instance only)
    jdbc:
      initialize-schema: false  # true creates the tables; otherwise they are checked at startup
```

The JDBC schema is in `jwt-login.jar` at `xyz/catuns/spring/jwt/login/schema.sql`
(`jwt_refresh_token`, `jwt_revoked_token`). Apply it with your migrations.

Some things are not included:
- **Rate limiting:** do it at your gateway, or with a filter.
- **Cleaning up expired rows:** delete rows whose `expires_at` has passed, on a schedule.

## Backend for a single-page application (jwt-bff)

Add `jwt-bff` and an OAuth2 client registration. The browser logs in with your identity provider and
gets only a session cookie; the tokens stay on the server.

```yaml
spring:
  security:
    oauth2:
      client:
        registration:
          login:
            provider: keycloak
            client-id: shop
            client-secret: ${SHOP_CLIENT_SECRET}
            scope: [openid, profile, email]
        provider:
          keycloak:
            issuer-uri: https://login.example.com/realms/shop
server:
  servlet:
    session:
      cookie:
        secure: true
        same-site: lax
jwt:
  bff:
    public-paths: ["/", "/index.html", "/assets/**", "/actuator/health/**"]   # replaces the defaults
  client:
    registrations:
      orders:
        type: token-relay           # the logged-in user's access token, refreshed when needed
        registration-id: login
        base-url: https://orders.example.com
```

| | |
|---|---|
| Log in | Send the browser to `/oauth2/authorization/login` (always with PKCE); it comes back to `jwt.bff.login-success-url` |
| Who is logged in | `GET /bff/user`: `{"name", "registration", "claims": {...}, "authorities": [...]}`, or 401. Never tokens |
| CSRF | On. Read the `XSRF-TOKEN` cookie and send it back as `X-XSRF-TOKEN` (Angular and axios do this) |
| Log out | `POST /bff/logout`: 204, or 200 `{"logout_url"}` when the provider supports OIDC logout; send the browser there |
| Errors | 401/403 problem details, never redirects |

Your controllers call downstream APIs through `jwtClients.restClient("orders")`. There is no generic
proxy. To map your identity provider's roles, define a `GrantedAuthoritiesMapper` bean.

The BFF chain replaces the default JWT chain. A service that is also a bearer token API defines both
chains itself.

## Your own security filter chains

`JwtSecurityConfigurer.jwt()` brings everything to any chain you define. It takes your trusted
issuers, problem responses, CORS, the JWK set endpoint, API keys and extensions from the beans:

```java
@Bean
@Order(1)
SecurityFilterChain api(HttpSecurity http) throws Exception {
    return http.securityMatcher("/api/**")
            .with(JwtSecurityConfigurer.jwt(), Customizer.withDefaults())
            .authorizeHttpRequests(auth -> auth
                    .requestMatchers(HttpMethod.GET, "/api/products/**").permitAll()
                    .requestMatchers("/api/admin/**").hasRole("ADMIN")
                    .anyRequest().authenticated())
            .build();
}

@Bean
@Order(2)
SecurityFilterChain internal(HttpSecurity http) throws Exception {
    return http.securityMatcher("/internal/**")
            .with(JwtSecurityConfigurer.jwt().withoutApiKeys(), Customizer.withDefaults())
            .authorizeHttpRequests(auth -> auth.anyRequest().hasAuthority("SCOPE_internal"))
            .build();
}
```

Use a new `jwt()` for each chain. These options turn parts off for that chain:
- `withoutApiKeys()`, `withoutJwkSetEndpoint()`, `withoutExtensions()` (the jwt-login endpoints, for
  example) and `withoutCors()`.
- `keepCsrf()`, for a chain that serves cookies too.

Add to every chain with a `JwtSecurityExtension` bean.

## Errors, events and metrics

401 and 403 are `application/problem+json`, from filters and from controllers alike (ahead of your
`@ControllerAdvice` catch-alls):

```json
{"type": "about:blank", "title": "Unauthorized", "status": 401,
 "detail": "The credentials are invalid", "instance": "/api/orders", "error": "invalid_token"}
```

The exception's message is left out unless `jwt.security.problem.include-message=true`.

- **Events:** `JwtAuthenticationSuccessEvent` and `JwtAuthenticationFailureEvent` carry the method
  (`bearer`, `api-key`, `password`, `refresh-token`) and the issuer or a failure reason (`expired`,
  `invalid_audience`, `untrusted_issuer`, `revoked`, ...). Actuator's audit log records them; the
  principal of a failure is `unknown`, never the rejected token.
- **Metrics:** with a `MeterRegistry`, the counter `jwt.authentication` has tags `method`, `result`,
  `issuer` and `reason`.

## Testing (jwt-test)

`jwt-test` gives your tests a `TestTokens` bean with its own key, which your application trusts in
tests:

```java
@SpringBootTest
@AutoConfigureMockMvc
class OrdersTest {
    @Autowired MockMvc mvc;
    @Autowired TestTokens tokens;

    @Test
    void adminsSeeAllOrders() throws Exception {
        mvc.perform(get("/api/orders").with(bearer(tokens.user("alice", "ROLE_ADMIN"))))
                .andExpect(status().isOk());
        mvc.perform(get("/api/orders").with(bearer(tokens.expired("alice"))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @WithJwt(value = "bob", scopes = "orders.read")
    void serviceMethodsWithoutHttp(@Autowired OrderService orders) { ... }
}
```

To stand in for an identity provider or another service, use
`TestIssuer.create("https://idp.test")`. Register `testIssuer.trust().build()` as a `TrustedIssuer`
bean, then send `testIssuer.token("alice", "https://orders.example.com")`. For API keys, use
`JwtRequestPostProcessors.apiKey(key)`.

## Properties

Property metadata is complete, so your IDE completes and documents every property. These are the
main ones:

| Property | Default | |
|---|---|---|
| `jwt.enabled` | `true` | Everything off when `false` |
| `jwt.issuer` | | This service's id; required to issue tokens |
| `jwt.expiration` | `1h` | Issued tokens' lifetime |
| `jwt.keys.secret` / `private-key` / `public-key` / `key-id` / `previous` | | Signing key |
| `jwt.jwks.enabled` / `path` | `true` / `/.well-known/jwks.json` | |
| `jwt.trust.self` | `true` | Accept this service's own tokens |
| `jwt.trust.issuers[*]` | | `issuer`, `issuer-uri`, `jwk-set-uri`, `public-key`, `secret`, `audiences`, `authorities.*`, `principal-claim` |
| `jwt.security.enabled` | `true` | |
| `jwt.security.public-paths` | Swagger, health, `/error/**` | |
| `jwt.security.chain.enabled` / `order` | `true` | The default chain |
| `jwt.security.cors.*` | no origins | `allowed-origins`, `allowed-methods`, `allowed-headers`, `allow-credentials`, `max-age` |
| `jwt.security.problem.include-message` | `false` | |
| `jwt.security.bearer.header-name` | `Authorization` | |
| `jwt.security.api-keys.*` | | `enabled`, `header-name`, `keys[*].name/hash/scopes` |
| `jwt.client.registrations.<name>.*` | | `type`, `base-url`, `audience`, `scopes`, `expiration`, `registration-id`, `api-key`, `header-name` |
| `jwt.login.*` | | `enabled`, `path`, `refresh-expiration`, `store`, `jdbc.initialize-schema` |
| `jwt.bff.public-paths` | `/`, `/index.html`, `/assets/**`, `/static/**`, `/favicon.ico`, health, `/error/**` | |
| `jwt.bff.*` | | `enabled`, `path`, `login-success-url`, `login-failure-url`, `post-logout-redirect-uri` |

The 1.x properties are flagged as errors in your IDE, with their replacements.

## License

[Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0)
