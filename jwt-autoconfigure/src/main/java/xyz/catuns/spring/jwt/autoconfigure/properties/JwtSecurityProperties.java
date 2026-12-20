package xyz.catuns.spring.jwt.autoconfigure.properties;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

import java.util.List;

/**
 * The security filter chain.
 *
 * @param enabled     Turn on JWT security for applications annotated with @EnableJwtSecurity.
 * @param publicPaths Path patterns the default chain lets through without authentication.
 * @param chain       The default security filter chain.
 * @param cors        Cross-origin requests.
 * @param problem     What 401 and 403 problem details include.
 * @param bearer      Where requests carry their token.
 */
@ConfigurationProperties(prefix = JwtSecurityProperties.PREFIX)
public record JwtSecurityProperties(
        @DefaultValue("true") boolean enabled,
        @DefaultValue({"/swagger-ui/**", "/v3/api-docs/**", "/actuator/health/**", "/error/**"})
        List<String> publicPaths,
        @DefaultValue Chain chain,
        @DefaultValue Cors cors,
        @DefaultValue Problem problem,
        @DefaultValue Bearer bearer
) {

    public static final String PREFIX = "jwt.security";

    public static final int DEFAULT_CHAIN_ORDER = -100;

    public JwtSecurityProperties {
        publicPaths = publicPaths == null ? List.of() : List.copyOf(publicPaths);
    }

    /**
     * @param enabled Register the default chain. It backs off when the application defines its own.
     * @param order   Order of the default chain among the application's chains.
     */
    public record Chain(@DefaultValue("true") boolean enabled,
                        @DefaultValue("" + DEFAULT_CHAIN_ORDER) int order) {
    }

    /**
     * @param enabled          Apply CORS to the chain.
     * @param allowedOrigins   Origins allowed to make cross-origin requests. Empty, the default,
     *                         allows none.
     * @param allowedMethods   HTTP methods allowed in cross-origin requests.
     * @param allowedHeaders   Request headers allowed in cross-origin requests. Empty allows all.
     * @param allowCredentials Allow cookies and credentials in cross-origin requests.
     * @param maxAge           How long, in seconds, browsers may cache a preflight response.
     */
    public record Cors(
            @DefaultValue("true") boolean enabled,
            List<String> allowedOrigins,
            @DefaultValue({"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"}) List<String> allowedMethods,
            List<String> allowedHeaders,
            @DefaultValue("true") boolean allowCredentials,
            @DefaultValue("3600") long maxAge
    ) {
        public Cors {
            allowedOrigins = allowedOrigins == null ? List.of() : List.copyOf(allowedOrigins);
            allowedMethods = allowedMethods == null ? List.of() : List.copyOf(allowedMethods);
            allowedHeaders = allowedHeaders == null ? List.of() : List.copyOf(allowedHeaders);
            if (maxAge < 0) {
                throw new IllegalArgumentException(PREFIX + ".cors.max-age must not be negative, was " + maxAge);
            }
        }
    }

    /**
     * @param includeMessage Put the exception's message in detail. Off, detail is a fixed text that
     *                       does not say why a credential was rejected.
     */
    public record Problem(boolean includeMessage) {
    }

    /**
     * @param headerName Request header that carries the bearer token.
     */
    public record Bearer(@DefaultValue("Authorization") String headerName) {
    }
}
