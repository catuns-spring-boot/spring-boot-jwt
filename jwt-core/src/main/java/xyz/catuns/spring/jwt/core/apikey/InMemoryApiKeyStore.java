package xyz.catuns.spring.jwt.core.apikey;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** A fixed set of API keys, such as those of {@code jwt.security.api-keys.keys}. */
public final class InMemoryApiKeyStore implements ApiKeyStore {

    private final Map<String, ApiKey> keys = new LinkedHashMap<>();

    public InMemoryApiKeyStore(Collection<ApiKey> keys) {
        for (ApiKey key : keys) {
            ApiKey previous = this.keys.putIfAbsent(key.hash(), key);
            if (previous != null) {
                throw new IllegalArgumentException("The keys of '" + previous.principal() + "' and '" + key.principal()
                        + "' have the same hash");
            }
        }
    }

    @Override
    public Optional<ApiKey> findByHash(String hash) {
        return Optional.ofNullable(keys.get(hash));
    }

    /** The keys, in order. */
    public List<ApiKey> keys() {
        return List.copyOf(keys.values());
    }
}
