package xyz.catuns.spring.jwt.login;

import java.time.Instant;
import java.util.Optional;

/** Where refresh tokens are kept, as hashes. */
public interface RefreshTokenStore {

    void save(RefreshToken token);

    Optional<RefreshToken> findByHash(String hash);

    /**
     * Marks a token used, if it is not used or revoked yet. Atomic: of two refreshes with the same
     * token, only one succeeds.
     *
     * @return whether this call marked it
     */
    boolean markUsed(String hash, Instant usedAt);

    /** Revokes every token of a family. */
    void revokeFamily(String familyId);

    /** Deletes the tokens that expired before this time. */
    void deleteExpired(Instant before);
}
