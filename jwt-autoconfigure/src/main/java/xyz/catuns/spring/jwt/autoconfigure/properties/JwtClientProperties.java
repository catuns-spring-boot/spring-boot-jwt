package xyz.catuns.spring.jwt.autoconfigure.properties;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Outgoing clients: how this service authenticates to the services it calls.
 *
 * @param registrations Clients by name. An HTTP service group of the same name gets the same
 *                      authentication.
 */
@ConfigurationProperties(prefix = JwtClientProperties.PREFIX)
public record JwtClientProperties(Map<String, Registration> registrations) {

    public static final String PREFIX = "jwt.client";

    public JwtClientProperties {
        registrations = registrations == null ? Map.of() : new LinkedHashMap<>(registrations);
    }

    /** How a client authenticates. */
    public enum Type {
        /** A short-lived token this service signs with its own key (jwt.keys and jwt.issuer). */
        SERVICE_TOKEN,
        /** A token from an identity provider, through a spring.security.oauth2.client registration. */
        CLIENT_CREDENTIALS
    }

    /**
     * @param type           How the client authenticates: service-token (signed by this service, the
     *                       default) or client-credentials (from an identity provider).
     * @param audience       The called service's id (its jwt.issuer), the only audience of each service
     *                       token. Required for service-token.
     * @param scopes         Scopes each service token carries, read by the called service as SCOPE_
     *                       authorities.
     * @param expiration     How long each service token is valid. Tokens are reused until shortly
     *                       before they expire.
     * @param baseUrl        The called service's base URL, set on its RestClient.
     * @param registrationId The spring.security.oauth2.client registration for client-credentials.
     *                       Defaults to the client's name.
     */
    public record Registration(@DefaultValue("service-token") Type type, String audience, List<String> scopes,
                               @DefaultValue("5m") Duration expiration, String baseUrl, String registrationId) {

        public Registration {
            scopes = scopes == null ? List.of() : List.copyOf(scopes);
        }
    }
}
