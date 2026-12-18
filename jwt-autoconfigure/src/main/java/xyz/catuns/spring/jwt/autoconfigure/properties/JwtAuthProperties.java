package xyz.catuns.spring.jwt.autoconfigure.properties;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Username and password authentication settings.
 *
 * @param enabled          Register the authentication manager, password encoder and, with
 *                         @EnableJwtDomain, the authentication provider.
 * @param useEntityService Load users from the UserEntityRepository of @EnableJwtDomain.
 */
@ConfigurationProperties(prefix = JwtAuthProperties.PREFIX)
public record JwtAuthProperties(
        @DefaultValue("true") boolean enabled,
        @DefaultValue("true") boolean useEntityService
) {

    public static final String PREFIX = "jwt.auth";
}
