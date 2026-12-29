package xyz.catuns.spring.jwt.autoconfigure;

import com.sun.net.httpserver.HttpServer;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.http.converter.autoconfigure.HttpMessageConvertersAutoConfiguration;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.restclient.autoconfigure.RestClientAutoConfiguration;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.servlet.OAuth2ClientWebSecurityAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import xyz.catuns.spring.jwt.client.JwtClients;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oidcLogin;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static xyz.catuns.spring.jwt.autoconfigure.JwtSecurityTest.mockMvc;

class BffTest {

    static final String IDP = "https://idp.example";

    static final String[] REGISTRATION = {
            "spring.security.oauth2.client.registration.idp.client-id=shop",
            "spring.security.oauth2.client.registration.idp.client-secret=s3cret",
            "spring.security.oauth2.client.registration.idp.authorization-grant-type=authorization_code",
            "spring.security.oauth2.client.registration.idp.redirect-uri={baseUrl}/login/oauth2/code/{registrationId}",
            "spring.security.oauth2.client.registration.idp.scope=openid,profile",
            "spring.security.oauth2.client.registration.idp.provider=idp",
            "spring.security.oauth2.client.provider.idp.authorization-uri=" + IDP + "/authorize",
            "spring.security.oauth2.client.provider.idp.token-uri=" + IDP + "/token",
            "spring.security.oauth2.client.provider.idp.jwk-set-uri=" + IDP + "/jwks",
            "spring.security.oauth2.client.provider.idp.user-info-uri=" + IDP + "/userinfo",
            "spring.security.oauth2.client.provider.idp.user-name-attribute=sub"};

    static final AutoConfigurations CONFIGURATIONS = AutoConfigurations.of(
            JacksonAutoConfiguration.class, HttpMessageConvertersAutoConfiguration.class, WebMvcAutoConfiguration.class,
            SecurityAutoConfiguration.class, ServletWebSecurityAutoConfiguration.class,
            OAuth2ClientAutoConfiguration.class, OAuth2ClientWebSecurityAutoConfiguration.class,
            RestClientAutoConfiguration.class, JwtAutoConfiguration.class, JwtSecurityAutoConfiguration.class,
            JwtClientAutoConfiguration.class, JwtBffAutoConfiguration.class);

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
            .withConfiguration(CONFIGURATIONS)
            .withUserConfiguration(Api.class)
            .withPropertyValues(REGISTRATION);

    @Configuration(proxyBeanMethods = false)
    @Import(Endpoints.class)
    static class Api {
    }

    @RestController
    static class Endpoints {
        private final JwtClients clients;
        private final OAuth2AuthorizedClientRepository authorizedClients;
        private final ClientRegistrationRepository registrations;

        Endpoints(JwtClients clients, OAuth2AuthorizedClientRepository authorizedClients,
                  ClientRegistrationRepository registrations) {
            this.clients = clients;
            this.authorizedClients = authorizedClients;
            this.registrations = registrations;
        }

        @GetMapping("/api/hello")
        String hello(Authentication authentication) {
            return authentication.getName();
        }

        @PostMapping("/api/hello")
        String post(Authentication authentication) {
            return "posted by " + authentication.getName();
        }

        /** As if the user had just logged in: their tokens in the session, then a relayed call. */
        @GetMapping("/api/relay")
        String relay(Authentication authentication, HttpServletRequest request, HttpServletResponse response) {
            OAuth2AccessToken token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "user-access-token",
                    Instant.now(), Instant.now().plusSeconds(300), Set.of("openid"));
            authorizedClients.saveAuthorizedClient(new OAuth2AuthorizedClient(registrations.findByRegistrationId("idp"),
                    authentication.getName(), token), authentication, request, response);
            return clients.restClient("orders").get().uri("/orders").retrieve().body(String.class);
        }
    }

    private HttpServer orders;
    private final List<String> authorizations = new CopyOnWriteArrayList<>();

    @BeforeEach
    void startOrders() throws IOException {
        orders = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
        orders.createContext("/", exchange -> {
            authorizations.add(exchange.getRequestHeaders().getFirst("Authorization"));
            byte[] body = "orders".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        orders.start();
    }

    @AfterEach
    void stopOrders() {
        orders.stop(0);
    }

    /** As a single-page application does: the XSRF-TOKEN cookie of a GET, sent back as cookie and header. */
    static RequestPostProcessor xsrf(MockMvc mvc) throws Exception {
        Cookie cookie = mvc.perform(get("/bff/user").with(oidcLogin())).andReturn().getResponse().getCookie("XSRF-TOKEN");
        assertThat(cookie).as("XSRF-TOKEN cookie").isNotNull();
        return request -> {
            request.setCookies(cookie);
            request.addHeader("X-XSRF-TOKEN", cookie.getValue());
            return request;
        };
    }

    @Test
    void theBffChain_replacesBootsLoginChain() {
        runner.run(context -> {
            assertThat(context).hasNotFailed().hasBean("jwtBffSecurityFilterChain");
            assertThat(context.getBeansOfType(SecurityFilterChain.class)).hasSize(1);
            assertThat(context.getBean(OAuth2AuthorizedClientRepository.class))
                    .isInstanceOf(HttpSessionOAuth2AuthorizedClientRepository.class);
        });
    }

    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    @Import(Endpoints.class)
    static class FullApp {
    }

    /** The real imports file and ordering, next to Actuator's managementSecurityFilterChain. */
    @Test
    void withActuator_theBffChainIsTheOnlyOne() {
        new WebApplicationContextRunner().withUserConfiguration(FullApp.class).withPropertyValues(REGISTRATION)
                .withPropertyValues("jwt.login.enabled=false", "management.endpoints.web.exposure.include=health,info",
                        // Without SpringApplication the liveness and readiness states are never set: 503
                        "management.endpoint.health.probes.enabled=false")
                .run(context -> {
                    assertThat(context).hasNotFailed().hasBean("healthEndpoint");
                    assertThat(context.getBeansOfType(SecurityFilterChain.class))
                            .containsOnlyKeys("jwtBffSecurityFilterChain");
                    MockMvc mvc = mockMvc(context);
                    mvc.perform(get("/bff/user")).andExpect(status().isUnauthorized())
                            .andExpect(jsonPath("$.error").value("login_required"));
                    mvc.perform(get("/actuator/health")).andExpect(status().isOk());
                    mvc.perform(get("/actuator/info")).andExpect(status().isUnauthorized());
                });
    }

    @Test
    void notLoggedIn_401ProblemDetails_noRedirect() {
        runner.run(context -> {
            MockMvc mvc = mockMvc(context);
            mvc.perform(get("/bff/user"))
                    .andExpect(status().isUnauthorized())
                    .andExpect(content().contentType("application/problem+json"))
                    .andExpect(jsonPath("$.error").value("login_required"))
                    .andExpect(header().doesNotExist("WWW-Authenticate"));
            mvc.perform(get("/api/hello")).andExpect(status().isUnauthorized())
                    .andExpect(header().doesNotExist("Location"));
        });
    }

    @Test
    void login_redirectsToTheProviderWithPkce() {
        runner.run(context -> mockMvc(context).perform(get("/oauth2/authorization/idp"))
                .andExpect(status().is3xxRedirection())
                .andExpect(header().string("Location", startsWith(IDP + "/authorize?")))
                .andExpect(header().string("Location", containsString("code_challenge=")))
                .andExpect(header().string("Location", containsString("code_challenge_method=S256"))));
    }

    @Test
    void user_showsWhoIsLoggedIn_neverTheTokens() {
        runner.run(context -> {
            MvcResult result = mockMvc(context).perform(get("/bff/user").with(oidcLogin()
                            .idToken(token -> token.subject("alice").claim("email", "alice@example.com")
                                    .claim("secret_claim", "x"))))
                    .andExpect(status().isOk())
                    .andExpect(header().string("Cache-Control", "no-store"))
                    .andExpect(jsonPath("$.name").value("alice"))
                    .andExpect(jsonPath("$.claims.email").value("alice@example.com"))
                    .andExpect(jsonPath("$.claims.secret_claim").doesNotExist())
                    .andExpect(jsonPath("$.authorities").isArray())
                    .andReturn();
            assertThat(result.getResponse().getContentAsString()).doesNotContain("token");
        });
    }

    @Test
    void csrf_staysOn_forSpas() {
        runner.run(context -> {
            MockMvc mvc = mockMvc(context);
            mvc.perform(post("/api/hello").with(oidcLogin()))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.error").value("invalid_csrf_token"));
            mvc.perform(post("/api/hello").with(oidcLogin()).with(xsrf(mvc)))
                    .andExpect(status().isOk())
                    .andExpect(content().string(startsWith("posted by")));
            mvc.perform(get("/bff/user").with(oidcLogin())).andExpect(cookie().exists("XSRF-TOKEN"))
                    .andExpect(cookie().httpOnly("XSRF-TOKEN", false));
        });
    }

    @Test
    void logout_withoutProviderLogout_204() {
        runner.run(context -> {
            MockMvc mvc = mockMvc(context);
            mvc.perform(post("/bff/logout").with(oidcLogin()).with(xsrf(mvc)))
                    .andExpect(status().isNoContent())
                    .andExpect(header().doesNotExist("Location"));
        });
    }

    @Configuration(proxyBeanMethods = false)
    static class ProviderLogout {
        @Bean
        ClientRegistrationRepository clientRegistrationRepository() {
            return new InMemoryClientRegistrationRepository(ClientRegistration.withRegistrationId("idp")
                    .clientId("shop").clientSecret("s3cret")
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
                    .scope("openid").authorizationUri(IDP + "/authorize").tokenUri(IDP + "/token")
                    .jwkSetUri(IDP + "/jwks").userNameAttributeName("sub")
                    .providerConfigurationMetadata(Map.of("end_session_endpoint", IDP + "/logout"))
                    .build());
        }
    }

    @Test
    void logout_withProviderLogout_returnsItsUrl() {
        new WebApplicationContextRunner().withConfiguration(CONFIGURATIONS)
                .withUserConfiguration(ProviderLogout.class, Api.class)
                .run(context -> mockMvc(context).perform(post("/bff/logout")
                                .with(oidcLogin().idToken(token -> token.tokenValue("the-id-token"))
                                        .clientRegistration(context.getBean(ClientRegistrationRepository.class)
                                                .findByRegistrationId("idp")))
                                .with(xsrf(mockMvc(context))))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.logout_url").value(startsWith(IDP + "/logout?id_token_hint=the-id-token")))
                        .andExpect(jsonPath("$.logout_url").value(containsString("client_id=shop")))
                        .andExpect(jsonPath("$.logout_url").value(containsString(
                                "post_logout_redirect_uri=http://localhost/"))));
    }

    @Test
    void publicPaths() {
        runner.run(context -> mockMvc(context).perform(get("/assets/app.js"))
                .andExpect(status().isNotFound()));
    }

    @Test
    void tokenRelay_sendsTheUsersAccessToken() {
        runner.withPropertyValues("jwt.client.registrations.orders.type=token-relay",
                        "jwt.client.registrations.orders.registration-id=idp",
                        "jwt.client.registrations.orders.base-url=http://localhost:" + orders.getAddress().getPort())
                .run(context -> {
                    mockMvc(context).perform(get("/api/relay").with(oidcLogin()))
                            .andExpect(status().isOk()).andExpect(content().string("orders"));
                    assertThat(authorizations).containsExactly("Bearer user-access-token");
                });
    }

    @Test
    void tokenRelay_unknownRegistration_failsAtStartup() {
        runner.withPropertyValues("jwt.client.registrations.orders.type=token-relay")
                .run(context -> assertThat(context).getFailure()
                        .hasStackTraceContaining("No spring.security.oauth2.client.registration.orders"));
    }

    @Test
    void noRegistrations_noBff() {
        new WebApplicationContextRunner().withConfiguration(CONFIGURATIONS).withUserConfiguration(JwtSecurityTest.App.class)
                .withPropertyValues(JwtSecurityTest.PROPERTIES)
                .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean("jwtBffSecurityFilterChain")
                        .hasBean("jwtSecurityFilterChain"));
    }

    @Test
    void disabled() {
        runner.withPropertyValues("jwt.bff.enabled=false")
                .run(context -> assertThat(context).doesNotHaveBean("jwtBffSecurityFilterChain"));
    }

    @Test
    void path() {
        runner.withPropertyValues("jwt.bff.path=/session")
                .run(context -> mockMvc(context).perform(get("/session/user").with(oidcLogin()))
                        .andExpect(status().isOk())
                        .andExpect(content().string(not(containsString("access_token")))));
    }
}
