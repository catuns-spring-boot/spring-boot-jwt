package xyz.catuns.spring.jwt.autoconfigure.properties;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

import java.time.Duration;

/**
 * Login endpoints of jwt-login, for this service's own users.
 *
 * @param enabled            Serve the login endpoints when jwt-login is on the classpath.
 * @param path               Base path: POST path/token, path/refresh and path/logout.
 * @param refreshExpiration  How long a refresh token is valid. Each refresh issues a new one.
 * @param store              Where refresh tokens and revoked access tokens are kept: auto (jdbc
 *                           when there is a DataSource, memory otherwise), memory or jdbc.
 * @param jdbc               The JDBC store.
 */
@ConfigurationProperties(prefix = "jwt.login")
public record JwtLoginProperties(@DefaultValue("true") boolean enabled, @DefaultValue("/auth") String path,
                                 @DefaultValue("14d") Duration refreshExpiration,
                                 @DefaultValue("auto") Store store, @DefaultValue Jdbc jdbc) {

    public JwtLoginProperties {
        if (path == null || !path.startsWith("/")) {
            throw new IllegalArgumentException("jwt.login.path must start with '/', was " + path);
        }
        if (refreshExpiration == null || refreshExpiration.isNegative() || refreshExpiration.isZero()) {
            throw new IllegalArgumentException("jwt.login.refresh-expiration must be positive, was " + refreshExpiration);
        }
    }

    /** Where tokens are kept. */
    public enum Store {
        /** JDBC when there is a DataSource, memory otherwise. */
        AUTO,
        /** In memory: lost on restart, not shared between instances. */
        MEMORY,
        /** The tables of jwt-login's schema.sql. */
        JDBC
    }

    /**
     * @param initializeSchema Create the tables of classpath:xyz/catuns/spring/jwt/login/schema.sql at
     *                         startup, if they do not exist. Off, apply it with your migrations.
     */
    public record Jdbc(boolean initializeSchema) {
    }
}
