package xyz.catuns.spring.jwt.core.trust;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** The issuers whose tokens this service accepts, by issuer id. */
public final class TrustedIssuers {

    private final Map<String, TrustedIssuer> issuers;
    private final List<TrustedIssuer> ordered;

    public TrustedIssuers(Collection<TrustedIssuer> issuers) {
        Map<String, TrustedIssuer> byId = new LinkedHashMap<>();
        for (TrustedIssuer issuer : issuers) {
            if (byId.putIfAbsent(issuer.issuer(), issuer) != null) {
                throw new IllegalArgumentException("Issuer '" + issuer.issuer() + "' is trusted twice");
            }
        }
        this.issuers = Map.copyOf(byId);
        this.ordered = List.copyOf(byId.values());
    }

    public Optional<TrustedIssuer> find(String issuer) {
        return Optional.ofNullable(issuer == null ? null : issuers.get(issuer));
    }

    public List<TrustedIssuer> all() {
        return ordered;
    }

    public boolean isEmpty() {
        return issuers.isEmpty();
    }

    @Override
    public String toString() {
        return "TrustedIssuers" + ordered.stream().map(TrustedIssuer::issuer).toList();
    }
}
