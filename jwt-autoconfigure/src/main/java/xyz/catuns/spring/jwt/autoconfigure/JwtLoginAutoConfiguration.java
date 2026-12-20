package xyz.catuns.spring.jwt.autoconfigure;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.security.authentication.AccountStatusUserDetailsChecker;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.util.ClassUtils;
import tools.jackson.databind.ObjectMapper;
import xyz.catuns.spring.jwt.autoconfigure.properties.JwtLoginProperties;
import xyz.catuns.spring.jwt.autoconfigure.properties.JwtProperties;
import xyz.catuns.spring.jwt.core.token.TokenIssuer;
import xyz.catuns.spring.jwt.core.trust.TrustedIssuer;
import xyz.catuns.spring.jwt.core.trust.TrustedIssuers;
import xyz.catuns.spring.jwt.login.InMemoryRefreshTokenStore;
import xyz.catuns.spring.jwt.login.InMemoryRevokedTokenStore;
import xyz.catuns.spring.jwt.login.LoginSecurityExtension;
import xyz.catuns.spring.jwt.login.LoginService;
import xyz.catuns.spring.jwt.login.RefreshTokenStore;
import xyz.catuns.spring.jwt.login.RefreshTokens;
import xyz.catuns.spring.jwt.login.RevokedTokenStore;
import xyz.catuns.spring.jwt.login.jdbc.JdbcRefreshTokenStore;
import xyz.catuns.spring.jwt.login.jdbc.JdbcRevokedTokenStore;
import xyz.catuns.spring.jwt.login.jdbc.LoginSchema;
import xyz.catuns.spring.jwt.security.event.AuthenticationEvents;
import xyz.catuns.spring.jwt.security.problem.ProblemResponses;

import javax.sql.DataSource;
import java.time.Clock;

/**
 * The login endpoints of jwt-login: {@link LoginService} over the application's
 * {@link UserDetailsService}, refresh tokens and revoked access tokens in memory or in a database,
 * and {@link LoginSecurityExtension}, which adds the endpoints to every JWT security chain.
 */
@AutoConfiguration(after = {JwtAutoConfiguration.class, JwtSecurityAutoConfiguration.class}, afterName = {
        "org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration"})
@ConditionalOnClass({LoginService.class, HttpSecurity.class})
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = "jwt", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnProperty(prefix = "jwt.login", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnBean(TokenIssuer.class)
@EnableConfigurationProperties(JwtLoginProperties.class)
public class JwtLoginAutoConfiguration {

    private static final Logger log = LoggerFactory.getLogger(JwtLoginAutoConfiguration.class);
    private static final boolean JDBC_PRESENT =
            ClassUtils.isPresent("org.springframework.jdbc.core.simple.JdbcClient", null);

    private final JwtLoginProperties properties;

    public JwtLoginAutoConfiguration(JwtLoginProperties properties) {
        this.properties = properties;
    }

    @Bean
    @ConditionalOnMissingBean
    public RefreshTokenStore refreshTokenStore(ObjectProvider<DataSource> dataSource) {
        DataSource jdbc = jdbcDataSource(dataSource);
        if (jdbc == null && properties.store() == JwtLoginProperties.Store.AUTO) {
            log.warn("jwt-login keeps refresh tokens and revocations in memory: they are lost on restart and not "
                    + "shared between instances. Add a DataSource, or set jwt.login.store=memory to keep it so");
        }
        return jdbc != null ? Jdbc.refreshTokens(jdbc) : new InMemoryRefreshTokenStore();
    }

    @Bean
    @ConditionalOnMissingBean
    public RevokedTokenStore revokedTokenStore(ObjectProvider<DataSource> dataSource) {
        DataSource jdbc = jdbcDataSource(dataSource);
        return jdbc != null ? Jdbc.revokedTokens(jdbc) : new InMemoryRevokedTokenStore();
    }

    @Bean
    @ConditionalOnMissingBean
    public RefreshTokens refreshTokens(RefreshTokenStore store, ObjectProvider<Clock> clock) {
        return new RefreshTokens(store, properties.refreshExpiration(), clock.getIfAvailable(Clock::systemUTC));
    }

    @Bean
    @ConditionalOnMissingBean
    public LoginService loginService(ObjectProvider<UserDetailsService> users, ObjectProvider<PasswordEncoder> encoder,
                                     TokenIssuer tokens, RefreshTokens refreshTokens, RevokedTokenStore revokedTokens,
                                     TrustedIssuers trustedIssuers, JwtProperties jwtProperties,
                                     ObjectProvider<AuthenticationEvents> events) {
        UserDetailsService userDetails = users.getIfUnique();
        if (userDetails == null) {
            throw new IllegalStateException("jwt-login needs a UserDetailsService bean that loads your users "
                    + "(or set jwt.login.enabled=false)");
        }
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider(userDetails);
        provider.setPasswordEncoder(encoder.getIfAvailable(PasswordEncoderFactories::createDelegatingPasswordEncoder));
        TrustedIssuer self = trustedIssuers.find(jwtProperties.issuer())
                .orElseThrow(() -> new IllegalStateException("jwt-login needs jwt.trust.self=true: "
                        + "it accepts and revokes this service's own tokens"));
        return new LoginService(new ProviderManager(provider), userDetails, new AccountStatusUserDetailsChecker(),
                tokens, refreshTokens, revokedTokens, self.decoder(), events.getIfAvailable());
    }

    @Bean
    @ConditionalOnMissingBean
    public LoginSecurityExtension loginSecurityExtension(LoginService login, ObjectMapper objectMapper,
                                                         ProblemResponses problems) {
        return new LoginSecurityExtension(properties.path(), login, objectMapper, problems);
    }

    /** The DataSource for the JDBC stores, or {@code null} for memory. */
    private DataSource jdbcDataSource(ObjectProvider<DataSource> dataSource) {
        DataSource available = JDBC_PRESENT ? dataSource.getIfUnique() : null;
        return switch (properties.store()) {
            case MEMORY -> null;
            case AUTO -> available;
            case JDBC -> {
                if (available == null) {
                    throw new IllegalStateException("jwt.login.store=jdbc needs spring-jdbc and a DataSource");
                }
                yield available;
            }
        };
    }

    /**
     * With the JDBC stores: creates the tables at startup with
     * {@code jwt.login.jdbc.initialize-schema=true}, or checks they exist, so a missing table fails
     * startup and not the first login.
     */
    @Bean
    public SmartInitializingSingleton jwtLoginSchema(ObjectProvider<RefreshTokenStore> refreshTokens,
                                                     ObjectProvider<DataSource> dataSource) {
        return () -> {
            if (!JDBC_PRESENT || !Jdbc.isJdbc(refreshTokens.getIfAvailable())) {
                return;
            }
            DataSource jdbc = jdbcDataSource(dataSource);
            if (jdbc == null) {
                return;
            }
            if (properties.jdbc().initializeSchema()) {
                Jdbc.createSchema(jdbc);
            } else {
                Jdbc.verifySchema(jdbc);
            }
        };
    }

    /** Loaded only when spring-jdbc is present. */
    private static final class Jdbc {

        static void createSchema(DataSource dataSource) {
            LoginSchema.create(dataSource);
        }

        static void verifySchema(DataSource dataSource) {
            LoginSchema.verify(dataSource);
        }

        static boolean isJdbc(RefreshTokenStore store) {
            return store instanceof JdbcRefreshTokenStore;
        }


        static RefreshTokenStore refreshTokens(DataSource dataSource) {
            return new JdbcRefreshTokenStore(dataSource);
        }

        static RevokedTokenStore revokedTokens(DataSource dataSource) {
            return new JdbcRevokedTokenStore(dataSource);
        }
    }
}
