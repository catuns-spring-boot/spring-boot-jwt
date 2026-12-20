package xyz.catuns.spring.jwt.core.apikey;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/**
 * A stored API key: never the key itself, only its hash.
 *
 * @param hash      the SHA-256 of the key, as lowercase hex ({@link ApiKeys#hash})
 * @param principal who uses the key, such as a partner or a job; the name of its authentication
 * @param scopes    what the key may do, read as {@code SCOPE_} authorities
 * @param expiresAt when the key stops working; {@code null} for never
 */
public record ApiKey(String hash, String principal, Set<String> scopes, Instant expiresAt) {

    public ApiKey {
        if (!ApiKeys.isHash(hash)) {
            throw new IllegalArgumentException("An API key's hash must be the SHA-256 of the key as 64 hex characters"
                    + (principal == null ? "" : " (key of '" + principal + "')") + ", not the key itself");
        }
        if (principal == null || principal.isBlank()) {
            throw new IllegalArgumentException("An API key needs a principal");
        }
        hash = hash.toLowerCase(Locale.ROOT);
        scopes = scopes == null ? Set.of() : Collections.unmodifiableSet(new LinkedHashSet<>(scopes));
    }

    /** Whether the key has expired at this time. */
    public boolean isExpired(Instant now) {
        return expiresAt != null && !now.isBefore(expiresAt);
    }
}
