package xyz.catuns.spring.jwt.bff;

import org.springframework.context.ApplicationContext;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import tools.jackson.databind.ObjectMapper;
import xyz.catuns.spring.jwt.security.problem.ProblemResponses;

/**
 * A backend for a single-page application: the browser logs in with OAuth2 / OpenID Connect and
 * gets only a session cookie; the tokens stay on the server, which relays them to downstream APIs.
 * <pre>
 * http.with(BffSecurityConfigurer.bff(), Customizer.withDefaults())
 *     .authorizeHttpRequests(auth -> auth.requestMatchers("/", "/assets/**").permitAll()
 *         .anyRequest().authenticated());
 * </pre>
 * <ul>
 *     <li>Login: the browser goes to {@code /oauth2/authorization/<registration>}; always with PKCE.
 *     Then to the success URL, or the failure URL.</li>
 *     <li>CSRF protection stays on, for SPAs: the token is in the {@code XSRF-TOKEN} cookie and
 *     goes back in the {@code X-XSRF-TOKEN} header.</li>
 *     <li>{@code GET <path>/user}: who is logged in, or 401. {@code POST <path>/logout}: 204, or
 *     200 with the identity provider's logout URL.</li>
 *     <li>401 and 403 are problem details, never redirects.</li>
 * </ul>
 * Anything not set here comes from beans: {@link ClientRegistrationRepository}, {@link ProblemResponses}
 * and Jackson's {@link ObjectMapper}. Use a new instance for each chain.
 */
public final class BffSecurityConfigurer extends AbstractHttpConfigurer<BffSecurityConfigurer, HttpSecurity> {

    private String path = "/bff";
    private String loginSuccessUrl = "/";
    private String loginFailureUrl = "/?login_error";
    private String postLogoutRedirectUri = "/";

    public static BffSecurityConfigurer bff() {
        return new BffSecurityConfigurer();
    }

    /** Base path of the user and logout endpoints; {@code /bff} by default. */
    public BffSecurityConfigurer path(String path) {
        if (path == null || !path.startsWith("/")) {
            throw new IllegalArgumentException("The BFF path must start with '/', was " + path);
        }
        this.path = path.endsWith("/") ? path.substring(0, path.length() - 1) : path;
        return this;
    }

    /** Where the browser goes after logging in; {@code /} by default. */
    public BffSecurityConfigurer loginSuccessUrl(String url) {
        this.loginSuccessUrl = url;
        return this;
    }

    /** Where the browser goes when logging in fails; {@code /?login_error} by default. */
    public BffSecurityConfigurer loginFailureUrl(String url) {
        this.loginFailureUrl = url;
        return this;
    }

    /** Where the identity provider sends the browser after logout; {@code /} by default. */
    public BffSecurityConfigurer postLogoutRedirectUri(String uri) {
        this.postLogoutRedirectUri = uri;
        return this;
    }

    @Override
    public void init(HttpSecurity http) {
        ApplicationContext context = http.getSharedObject(ApplicationContext.class);
        ClientRegistrationRepository registrations = context.getBean(ClientRegistrationRepository.class);
        ObjectMapper objectMapper = context.getBean(ObjectMapper.class);
        BffProblems problems = new BffProblems(context.getBean(ProblemResponses.class));

        DefaultOAuth2AuthorizationRequestResolver authorizationRequests = new DefaultOAuth2AuthorizationRequestResolver(
                registrations, OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI);
        authorizationRequests.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());

        SimpleUrlAuthenticationSuccessHandler success = new SimpleUrlAuthenticationSuccessHandler(loginSuccessUrl);
        success.setAlwaysUseDefaultTargetUrl(true);
        http.oauth2Login(login -> login
                .authorizationEndpoint(endpoint -> endpoint.authorizationRequestResolver(authorizationRequests))
                .successHandler(success)
                .failureHandler(new SimpleUrlAuthenticationFailureHandler(loginFailureUrl)));
        http.oauth2Client(client -> { });
        http.csrf(csrf -> csrf.spa());
        http.logout(logout -> logout.logoutUrl(path + "/logout")
                .logoutSuccessHandler(new BffLogoutSuccessHandler(registrations, postLogoutRedirectUri, objectMapper)));
        http.exceptionHandling(exceptions -> exceptions
                .authenticationEntryPoint(problems.entryPoint())
                .accessDeniedHandler(problems.accessDeniedHandler()));
    }

    @Override
    public void configure(HttpSecurity http) {
        ApplicationContext context = http.getSharedObject(ApplicationContext.class);
        BffUserEndpointFilter user = new BffUserEndpointFilter(path + "/user", context.getBean(ObjectMapper.class),
                new BffProblems(context.getBean(ProblemResponses.class)));
        SecurityContextHolderStrategy strategy = http.getSharedObject(SecurityContextHolderStrategy.class);
        user.setSecurityContextHolderStrategy(strategy != null ? strategy : SecurityContextHolder.getContextHolderStrategy());
        http.addFilterBefore(user, AuthorizationFilter.class);
    }
}
