package xyz.catuns.spring.jwt.login;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Revoked access tokens in memory: lost on restart and not shared between instances. */
public final class InMemoryRevokedTokenStore implements RevokedTokenStore {

    private final Map<String, Instant> revoked = new ConcurrentHashMap<>();

    @Override
    public void revoke(String jti, Instant expiresAt) {
        revoked.put(jti, expiresAt);
    }

    @Override
    public boolean isRevoked(String jti) {
        return revoked.containsKey(jti);
    }

    @Override
    public void deleteExpired(Instant before) {
        revoked.values().removeIf(expiresAt -> expiresAt.isBefore(before));
    }
}
