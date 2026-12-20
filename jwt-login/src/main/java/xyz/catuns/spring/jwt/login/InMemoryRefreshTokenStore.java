package xyz.catuns.spring.jwt.login;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Refresh tokens in memory: lost on restart and not shared between instances. For one instance,
 * development and tests; use {@link xyz.catuns.spring.jwt.login.jdbc.JdbcRefreshTokenStore} otherwise.
 */
public final class InMemoryRefreshTokenStore implements RefreshTokenStore {

    private final Map<String, RefreshToken> tokens = new ConcurrentHashMap<>();

    @Override
    public void save(RefreshToken token) {
        tokens.put(token.hash(), token);
    }

    @Override
    public Optional<RefreshToken> findByHash(String hash) {
        return Optional.ofNullable(tokens.get(hash));
    }

    @Override
    public boolean markUsed(String hash, Instant usedAt) {
        boolean[] marked = {false};
        tokens.computeIfPresent(hash, (key, token) -> {
            if (token.usedAt() != null || token.revoked()) {
                return token;
            }
            marked[0] = true;
            return new RefreshToken(token.hash(), token.familyId(), token.username(), token.issuedAt(),
                    token.expiresAt(), usedAt, false);
        });
        return marked[0];
    }

    @Override
    public void revokeFamily(String familyId) {
        tokens.replaceAll((key, token) -> token.familyId().equals(familyId) && !token.revoked()
                ? new RefreshToken(token.hash(), token.familyId(), token.username(), token.issuedAt(),
                        token.expiresAt(), token.usedAt(), true)
                : token);
    }

    @Override
    public void deleteExpired(Instant before) {
        tokens.values().removeIf(token -> token.expiresAt().isBefore(before));
    }
}
