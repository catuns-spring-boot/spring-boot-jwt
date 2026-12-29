package xyz.catuns.spring.jwt.autoconfigure;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.web.SecurityFilterChain;
import tools.jackson.databind.ObjectMapper;
import xyz.catuns.spring.jwt.autoconfigure.properties.JwtBffProperties;
import xyz.catuns.spring.jwt.autoconfigure.properties.JwtSecurityProperties;
import xyz.catuns.spring.jwt.bff.BffSecurityConfigurer;
import xyz.catuns.spring.jwt.security.OrderedSecurityFilterChain;
import xyz.catuns.spring.jwt.security.problem.ProblemResponses;

/**
 * A backend for a single-page application, when jwt-bff is on the classpath and there are
 * {@code spring.security.oauth2.client} registrations: a default chain with
 * {@link BffSecurityConfigurer}, and the users' authorized clients (their tokens) in their HTTP
 * sessions. It runs before Boot's OAuth2 client, management and servlet security, and before the JWT chain.
 */
@AutoConfiguration(before = {ServletWebSecurityAutoConfiguration.class, JwtSecurityAutoConfiguration.class},
        afterName = "org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration",
        beforeName = {
        "org.springframework.boot.security.oauth2.client.autoconfigure.servlet.OAuth2ClientWebSecurityAutoConfiguration",
        "org.springframework.boot.security.autoconfigure.actuate.web.servlet.ManagementWebSecurityAutoConfiguration"})
@ConditionalOnClass({BffSecurityConfigurer.class, HttpSecurity.class})
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = "jwt", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnProperty(prefix = "jwt.bff", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnBean(ClientRegistrationRepository.class)
@EnableConfigurationProperties({JwtBffProperties.class, JwtSecurityProperties.class})
public class JwtBffAutoConfiguration {

    /** The users' tokens, in their sessions: on the server, and gone with the session. */
    @Bean
    @ConditionalOnMissingBean
    public OAuth2AuthorizedClientRepository authorizedClientRepository() {
        return new HttpSessionOAuth2AuthorizedClientRepository();
    }

    @Bean
    @ConditionalOnMissingBean
    public ProblemResponses jwtProblemResponses(ObjectMapper objectMapper, JwtSecurityProperties security) {
        return new ProblemResponses(objectMapper, security.problem().includeMessage());
    }

    @Bean
    @ConditionalOnMissingBean(SecurityFilterChain.class)
    public SecurityFilterChain jwtBffSecurityFilterChain(HttpSecurity http, JwtBffProperties properties,
                                                         JwtSecurityProperties security) {
        http.with(BffSecurityConfigurer.bff()
                .path(properties.path())
                .loginSuccessUrl(properties.loginSuccessUrl())
                .loginFailureUrl(properties.loginFailureUrl())
                .postLogoutRedirectUri(properties.postLogoutRedirectUri()), Customizer.withDefaults());
        http.authorizeHttpRequests(auth -> {
            if (!properties.publicPaths().isEmpty()) {
                auth.requestMatchers(properties.publicPaths().toArray(String[]::new)).permitAll();
            }
            auth.anyRequest().authenticated();
        });
        return new OrderedSecurityFilterChain(http.build(), security.chain().order());
    }
}
