package xyz.catuns.spring.jwt.autoconfigure;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration;
import xyz.catuns.spring.jwt.autoconfigure.annotation.JwtSecurityMarkerConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import xyz.catuns.spring.jwt.autoconfigure.properties.JwtAuthProperties;
import xyz.catuns.spring.jwt.auth.provider.UsernamePwdAuthenticationProvider;
import xyz.catuns.spring.jwt.auth.service.UserEntityService;
import xyz.catuns.spring.jwt.domain.DomainMetadata;
import xyz.catuns.spring.jwt.domain.repository.UserEntityRepository;

/**
 * JWT Authentication Auto-Configuration with domain support
 */
@AutoConfiguration(
        after = SecurityAutoConfiguration.class,
        // by name: spring-boot-data-jpa is the application's choice
        afterName = "org.springframework.boot.data.jpa.autoconfigure.DataJpaRepositoriesAutoConfiguration",
        before = UserDetailsServiceAutoConfiguration.class)
@ConditionalOnBean(JwtSecurityMarkerConfiguration.Marker.class)
@EnableConfigurationProperties(JwtAuthProperties.class)
@ConditionalOnProperty(prefix = "jwt", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnClass(AuthenticationManager.class)
@ConditionalOnProperty(prefix = "jwt.auth", name = "enabled", havingValue = "true", matchIfMissing = true)
public class JwtAuthenticationAutoConfiguration {

    private static final Logger log = LoggerFactory.getLogger(JwtAuthenticationAutoConfiguration.class);

    public JwtAuthenticationAutoConfiguration(JwtAuthProperties properties) {
        log.debug("Registering JwtAuthenticationAutoConfiguration {}", properties);
    }

    /**
     * Default AuthenticationManager
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnBean(AuthenticationConfiguration.class)
    public AuthenticationManager authenticationManager(
            AuthenticationConfiguration configuration
    ) throws Exception {
       return configuration.getAuthenticationManager();
    }

    /**
     * UserEntityService bean when domain is configured
     *
     * This uses the concrete UserEntityRepository from the user's domain
     */
    @Bean
    @ConditionalOnMissingBean(UserDetailsService.class)
    @ConditionalOnBean({UserEntityRepository.class, DomainMetadata.class})
    @ConditionalOnProperty(
            prefix = "jwt.auth",
            name = "use-entity-service",
            havingValue = "true",
            matchIfMissing = true
    )
    public UserEntityService<?> userEntityService(
            UserEntityRepository<?> userEntityRepository,
            DomainMetadata domainMetadata
    ) {
        Class<?> domainClazz = domainMetadata.getUserRepositoryClass();

        Class<?> beanClazz = userEntityRepository.getClass();
        if (!domainClazz.isAssignableFrom(beanClazz)) {
            throw new IllegalStateException(
                    "UserRepository class must assignable to %s as specified in @EnableJwtSecurity"
                            .formatted(domainClazz.getName())
            );
        }

        log.info("Registering UserEntityService");
        return new UserEntityService<>(userEntityRepository);
    }

    /**
     * Username/Password Authentication Provider
     */
    @Bean
    @ConditionalOnMissingBean(AuthenticationProvider.class)
    @ConditionalOnBean({UserEntityService.class})
    public AuthenticationProvider defaultUsernamePasswordAuthenticationProvider(
            UserEntityService<?> userDetailsService,
            PasswordEncoder passwordEncoder) {
        log.debug("Registering Default UsernamePwdAuthenticationProvider");
        return new UsernamePwdAuthenticationProvider(userDetailsService, passwordEncoder);
    }

    /**
     * Default PasswordEncoder
     */
    @Bean
    @ConditionalOnMissingBean
    public PasswordEncoder passwordEncoder() {
        log.debug("Registering PasswordEncoder");
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }
}
