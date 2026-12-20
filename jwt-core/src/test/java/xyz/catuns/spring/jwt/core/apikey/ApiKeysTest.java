package xyz.catuns.spring.jwt.core.apikey;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ApiKeysTest {

    @Test
    void generate_prefixAndRandomPart() {
        ApiKeys.Generated key = ApiKeys.generate("orders_live");
        assertThat(key.value()).matches("orders_live_[A-Za-z0-9_-]{43}");
        assertThat(key.hash()).isEqualTo(ApiKeys.hash(key.value()));
        assertThat(ApiKeys.generate().value()).startsWith("ak_").isNotEqualTo(ApiKeys.generate().value());
        assertThat(key.toString()).doesNotContain(key.value());
    }

    @Test
    void generate_badPrefix() {
        assertThatThrownBy(() -> ApiKeys.generate("no spaces")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ApiKeys.generate("_x")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void hash_isSha256Hex_asSha256sumPrintsIt() {
        // printf %s abc | sha256sum
        assertThat(ApiKeys.hash("abc")).isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    @Test
    void apiKey_rejectsTheKeyItselfAsHash() {
        String value = ApiKeys.generate().value();
        assertThatThrownBy(() -> new ApiKey(value, "partner", Set.of(), null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("not the key itself")
                .hasMessageNotContaining(value);
    }

    @Test
    void apiKey_lowercasesHashAndExpires() {
        String hash = ApiKeys.hash("k").toUpperCase();
        Instant expiry = Instant.parse("2027-01-01T00:00:00Z");
        ApiKey key = new ApiKey(hash, "partner", Set.of("orders.read"), expiry);
        assertThat(key.hash()).isEqualTo(ApiKeys.hash("k"));
        assertThat(key.isExpired(expiry.minusSeconds(1))).isFalse();
        assertThat(key.isExpired(expiry)).isTrue();
        assertThat(new ApiKey(hash, "partner", null, null).isExpired(Instant.MAX)).isFalse();
    }

    @Test
    void inMemoryStore_findsByHash_rejectsDuplicates() {
        ApiKey a = new ApiKey(ApiKeys.hash("a"), "a", Set.of(), null);
        InMemoryApiKeyStore store = new InMemoryApiKeyStore(List.of(a));
        assertThat(store.findByHash(ApiKeys.hash("a"))).contains(a);
        assertThat(store.findByHash(ApiKeys.hash("b"))).isEmpty();
        assertThatThrownBy(() -> new InMemoryApiKeyStore(List.of(a, new ApiKey(ApiKeys.hash("a"), "b", Set.of(), null))))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("same hash");
    }
}
