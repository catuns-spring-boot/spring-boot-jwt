package xyz.catuns.spring.jwt.core.apikey;

import java.util.Optional;

/**
 * Where API keys are kept. Implement it to keep keys in a database: store only the hash, and
 * index it.
 */
@FunctionalInterface
public interface ApiKeyStore {

    /**
     * The key with this hash.
     *
     * @param hash the SHA-256 of the presented key, as lowercase hex
     */
    Optional<ApiKey> findByHash(String hash);
}
