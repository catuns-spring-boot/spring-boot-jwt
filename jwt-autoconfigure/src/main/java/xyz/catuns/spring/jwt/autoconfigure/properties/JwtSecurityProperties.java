package xyz.catuns.spring.jwt.autoconfigure.properties;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import xyz.catuns.spring.jwt.security.exception.handler.ErrorResponseSettings;

import java.util.List;

import static xyz.catuns.spring.jwt.security.configurer.JwtFilterConfigurer.AUTHORIZATION_KEY;
import static xyz.catuns.spring.jwt.security.configurer.JwtFilterConfigurer.BEARER_TOKEN_PREFIX;
import static xyz.catuns.spring.jwt.security.configurer.JwtFilterConfigurer.TOKEN_EXPIRATION_KEY;

/**
 * JWT security filter chain settings.
 *
 * @param enabled     Register the JWT security filter chain and its handlers.
 * @param publicPaths Path patterns that need no authentication (Spring Security path patterns).
 * @param filter      Which JWT filters the chain gets, and its order.
 * @param cors        Cross-origin requests.
 * @param exception   What the JSON 401 and 403 responses include.
 * @param validation  Where requests carry their token.
 * @param generation  Where responses carry a new token.
 */
@ConfigurationProperties(prefix = JwtSecurityProperties.PREFIX)
public record JwtSecurityProperties(
        @DefaultValue("true") boolean enabled,
        @DefaultValue({"/swagger-ui/**", "/v3/api-docs/**", "/actuator/health/**", "/error/**"})
        List<String> publicPaths,
        @DefaultValue Filter filter,
        @DefaultValue Cors cors,
        @DefaultValue ExceptionResponse exception,
        @DefaultValue Validation validation,
        @DefaultValue Generation generation
) {

    public static final String PREFIX = "jwt.security";

    public static final int DEFAULT_FILTER_ORDER = -100;

    public JwtSecurityProperties {
        publicPaths = publicPaths == null ? List.of() : List.copyOf(publicPaths);
    }

    /**
     * @param enabled          Register the JWT security filter chain.
     * @param validator        Authenticate requests that carry a token.
     * @param generator        Return a new token on the generation paths.
     * @param exceptionHandler Turn token failures into 401 responses.
     * @param order            Order of the JWT security filter chain among the application's chains.
     */
    public record Filter(
            @DefaultValue("true") boolean enabled,
            @DefaultValue("true") boolean validator,
            @DefaultValue("true") boolean generator,
            @DefaultValue("true") boolean exceptionHandler,
            @DefaultValue("" + DEFAULT_FILTER_ORDER) int order
    ) {
    }

    /**
     * @param enabled          Apply CORS to the JWT security filter chain.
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
     * @param includeMessage    Include the exception message.
     * @param includeStackTrace Include the stack trace (development only).
     * @param includePath       Include the request path.
     */
    public record ExceptionResponse(
            @DefaultValue("true") boolean includeMessage,
            boolean includeStackTrace,
            @DefaultValue("true") boolean includePath
    ) implements ErrorResponseSettings {
    }

    /**
     * @param headerName  Request header that carries the token.
     * @param tokenPrefix Prefix before the token in that header.
     */
    public record Validation(
            @DefaultValue(AUTHORIZATION_KEY) String headerName,
            @DefaultValue(BEARER_TOKEN_PREFIX) String tokenPrefix
    ) {
    }

    /**
     * @param headerName           Response header that carries the new token.
     * @param tokenPrefix          Prefix before the token in that header.
     * @param expirationHeaderName Response header that carries the token's expiration.
     * @param paths                Path patterns of authenticated requests that get a new token in
     *                             the response.
     */
    public record Generation(
            @DefaultValue(AUTHORIZATION_KEY) String headerName,
            @DefaultValue(BEARER_TOKEN_PREFIX) String tokenPrefix,
            @DefaultValue(TOKEN_EXPIRATION_KEY) String expirationHeaderName,
            @DefaultValue({"/login", "/auth/**"}) List<String> paths
    ) {
        public Generation {
            paths = paths == null ? List.of() : List.copyOf(paths);
        }
    }
}
