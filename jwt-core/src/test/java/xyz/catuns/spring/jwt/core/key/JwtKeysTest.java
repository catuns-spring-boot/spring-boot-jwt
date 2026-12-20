package xyz.catuns.spring.jwt.core.key;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import xyz.catuns.spring.jwt.core.TestKeys;

import java.security.KeyPair;
import java.security.KeyPairGenerator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtKeysTest {

    @Test
    void secret_algorithmFollowsLength_likeJjwt() {
        assertThat(JwtKeys.secret("a".repeat(32), null).algorithm()).isEqualTo(MacAlgorithm.HS256);
        assertThat(JwtKeys.secret("a".repeat(48), null).algorithm()).isEqualTo(MacAlgorithm.HS384);
        assertThat(JwtKeys.secret("a".repeat(64), null).algorithm()).isEqualTo(MacAlgorithm.HS512);
    }

    @Test
    void shortOrMissingSecret_isRejected() {
        assertThatThrownBy(() -> JwtKeys.secret("short", null)).hasMessageContaining("at least 256 bits");
        assertThatThrownBy(() -> JwtKeys.secret(" ", null)).hasMessageContaining("missing secret");
    }

    @Test
    void secret_isNeverPublished() {
        JwtKeys keys = JwtKeys.secret(TestKeys.SECRET, "k1");
        assertThat(keys.isAsymmetric()).isFalse();
        assertThat(keys.publicJwkSet().getKeys()).isEmpty();
        assertThat(keys.toString()).doesNotContain(TestKeys.SECRET);
    }

    @Test
    void rsa_publishesOnlyThePublicKey() {
        JwtKeys keys = JwtKeys.keyPair(TestKeys.rsa(), null);
        assertThat(keys.algorithm()).isEqualTo(SignatureAlgorithm.RS256);
        assertThat(keys.keyId()).isNotBlank();
        assertThat(keys.publicJwkSet().getKeys()).singleElement()
                .satisfies(jwk -> assertThat(jwk.isPrivate()).isFalse());
        assertThat(keys.publicJwkSet().toString()).doesNotContain("\"d\"");
    }

    @Test
    void ecAlgorithm_followsCurve() {
        assertThat(JwtKeys.keyPair(TestKeys.ec("secp256r1"), "k").algorithm()).isEqualTo(SignatureAlgorithm.ES256);
        assertThat(JwtKeys.keyPair(TestKeys.ec("secp384r1"), "k").algorithm()).isEqualTo(SignatureAlgorithm.ES384);
        assertThat(JwtKeys.keyPair(TestKeys.ec("secp521r1"), "k").algorithm()).isEqualTo(SignatureAlgorithm.ES512);
    }

    @Test
    void mismatchedKeyPair_isRejected() {
        KeyPair one = TestKeys.rsa();
        KeyPair other = TestKeys.rsa();
        assertThatThrownBy(() -> JwtKeys.keyPair(new KeyPair(other.getPublic(), one.getPrivate()), null))
                .hasMessageContaining("does not match");
    }

    @Test
    void smallRsaKey_isRejected() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        KeyPair small = generator.generateKeyPair();
        assertThatThrownBy(() -> JwtKeys.keyPair(small, null)).hasMessageContaining("at least 2048 bits");
    }

    @Test
    void previousKey_isPublishedForVerification() {
        KeyPair previous = TestKeys.rsa();
        JwtKeys keys = JwtKeys.keyPair(TestKeys.rsa(), "new").withPreviousKey(previous.getPublic(), "old");
        assertThat(keys.keyId()).isEqualTo("new");
        assertThat(keys.publicJwkSet().getKeys()).extracting(jwk -> jwk.getKeyID()).containsExactly("new", "old");
    }

    @Test
    void previousKey_mustMatchTheKind() {
        JwtKeys keys = JwtKeys.secret(TestKeys.SECRET, "k");
        assertThatThrownBy(() -> keys.withPreviousKey(TestKeys.rsa().getPublic(), "old"))
                .hasMessageContaining("same kind");
        assertThatThrownBy(() -> keys.withPreviousSecret(TestKeys.SECRET + "x", "k"))
                .hasMessageContaining("Duplicate key id");
    }
}
