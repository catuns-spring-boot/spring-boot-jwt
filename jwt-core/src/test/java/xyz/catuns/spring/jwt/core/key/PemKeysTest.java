package xyz.catuns.spring.jwt.core.key;

import org.junit.jupiter.api.Test;
import xyz.catuns.spring.jwt.core.TestKeys;

import java.security.KeyPair;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PemKeysTest {

    @Test
    void readsRsaKeyPair_andDerivesThePublicKey() {
        KeyPair keyPair = TestKeys.rsa();
        KeyPair read = PemKeys.keyPair(TestKeys.privatePem(keyPair), null);
        assertThat(read.getPrivate()).isEqualTo(keyPair.getPrivate());
        assertThat(read.getPublic()).isEqualTo(keyPair.getPublic());
    }

    @Test
    void readsEcKeyPair() {
        KeyPair keyPair = TestKeys.ec("secp256r1");
        KeyPair read = PemKeys.keyPair(TestKeys.privatePem(keyPair), TestKeys.publicPem(keyPair));
        assertThat(read.getPublic()).isEqualTo(keyPair.getPublic());
    }

    @Test
    void ecPrivateKeyAlone_isRejected() {
        String pem = TestKeys.privatePem(TestKeys.ec("secp256r1"));
        assertThatThrownBy(() -> PemKeys.keyPair(pem, null))
                .hasMessageContaining("EC private key needs its public key");
    }

    @Test
    void pkcs1Key_isRejectedWithHowToConvert() {
        String pem = TestKeys.pem("RSA PRIVATE KEY", new byte[]{1, 2, 3});
        assertThatThrownBy(() -> PemKeys.privateKey(pem)).hasMessageContaining("openssl pkcs8");
    }

    @Test
    void missingBlock_isRejected() {
        assertThatThrownBy(() -> PemKeys.publicKey("not a key")).hasMessageContaining("BEGIN PUBLIC KEY");
    }
}
