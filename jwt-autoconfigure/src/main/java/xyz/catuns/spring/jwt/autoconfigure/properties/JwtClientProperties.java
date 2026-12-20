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
        CLIENT_CREDENTIALS,
        /** A fixed API key, sent in a header. */
        API_KEY,
        /** The logged-in user's access token, of a spring.security.oauth2.client login registration (BFF). */
        TOKEN_RELAY
    }

    /**
     * @param type           How the client authenticates: service-token (signed by this service, the
     *                       default), client-credentials (from an identity provider), api-key, or
     *                       token-relay (the logged-in user's token, for a backend for a frontend).
     * @param audience       The called service's id (its jwt.issuer), the only audience of each service
     *                       token. Required for service-token.
     * @param scopes         Scopes each service token carries, read by the called service as SCOPE_
     *                       authorities.
     * @param expiration     How long each service token is valid. Tokens are reused until shortly
     *                       before they expire.
     * @param baseUrl        The called service's base URL, set on its RestClient.
     * @param registrationId The spring.security.oauth2.client registration for client-credentials and
     *                       token-relay.
     *                       Defaults to the client's name.
     * @param apiKey         The API key, for api-key. Keep it out of source control, such as in an
     *                       environment variable.
     * @param headerName     Request header that carries the API key.
     */
    public record Registration(@DefaultValue("service-token") Type type, String audience, List<String> scopes,
                               @DefaultValue("5m") Duration expiration, String baseUrl, String registrationId,
                               String apiKey, @DefaultValue("X-API-Key") String headerName) {

        public Registration {
            scopes = scopes == null ? List.of() : List.copyOf(scopes);
        }

        @Override
        public String toString() {
            return "Registration[type=" + type + ", audience=" + audience + ", scopes=" + scopes + ", expiration="
                    + expiration + ", baseUrl=" + baseUrl + ", registrationId=" + registrationId + ", apiKey="
                    + (apiKey == null ? null : "******") + ", headerName=" + headerName + "]";
        }
    }
}
