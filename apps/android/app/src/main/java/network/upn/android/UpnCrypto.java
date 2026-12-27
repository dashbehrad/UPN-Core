package network.upn.android;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.modes.ChaCha20Poly1305;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.crypto.params.KeyParameter;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Implements the UPN configuration v1 crypto primitives: Argon2id key
 * derivation and XChaCha20-Poly1305 decryption.
 */
final class UpnCrypto {
    private static final int KEY_SIZE = 32;

    private UpnCrypto() {
    }

    static byte[] deriveKey(String password, byte[] salt, int memoryKiB, int iterations, int parallelism) {
        Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(salt)
                .withIterations(iterations)
                .withMemoryAsKB(memoryKiB)
                .withParallelism(parallelism)
                .build();
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(params);
        byte[] key = new byte[KEY_SIZE];
        generator.generateBytes(password.getBytes(StandardCharsets.UTF_8), key, 0, key.length);
        return key;
    }

    static byte[] hChaCha20(byte[] key, byte[] nonce16) {
        int[] state = new int[16];
        state[0] = 0x61707865;
        state[1] = 0x3320646e;
        state[2] = 0x79622d32;
        state[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) {
            state[4 + i] = leInt(key, i * 4);
        }
        for (int i = 0; i < 4; i++) {
            state[12 + i] = leInt(nonce16, i * 4);
        }
        for (int i = 0; i < 10; i++) {
            quarterRound(state, 0, 4, 8, 12);
            quarterRound(state, 1, 5, 9, 13);
            quarterRound(state, 2, 6, 10, 14);
            quarterRound(state, 3, 7, 11, 15);
            quarterRound(state, 0, 5, 10, 15);
            quarterRound(state, 1, 6, 11, 12);
            quarterRound(state, 2, 7, 8, 13);
            quarterRound(state, 3, 4, 9, 14);
        }
        byte[] out = new byte[32];
        putLeInt(out, 0, state[0]);
        putLeInt(out, 4, state[1]);
        putLeInt(out, 8, state[2]);
        putLeInt(out, 12, state[3]);
        putLeInt(out, 16, state[12]);
        putLeInt(out, 20, state[13]);
        putLeInt(out, 24, state[14]);
        putLeInt(out, 28, state[15]);
        return out;
    }

    static byte[] xChaCha20Poly1305Decrypt(byte[] key, byte[] nonce24, byte[] ciphertext, byte[] aad) throws Exception {
        byte[] subKey = hChaCha20(key, Arrays.copyOfRange(nonce24, 0, 16));
        byte[] ietfNonce = new byte[12];
        System.arraycopy(nonce24, 16, ietfNonce, 4, 8);
        ChaCha20Poly1305 cipher = new ChaCha20Poly1305();
        cipher.init(false, new AEADParameters(new KeyParameter(subKey), 128, ietfNonce, aad));
        byte[] out = new byte[cipher.getOutputSize(ciphertext.length)];
        int len = cipher.processBytes(ciphertext, 0, ciphertext.length, out, 0);
        len += cipher.doFinal(out, len);
        return Arrays.copyOf(out, len);
    }

    private static void quarterRound(int[] s, int a, int b, int c, int d) {
        s[a] += s[b];
        s[d] = Integer.rotateLeft(s[d] ^ s[a], 16);
        s[c] += s[d];
        s[b] = Integer.rotateLeft(s[b] ^ s[c], 12);
        s[a] += s[b];
        s[d] = Integer.rotateLeft(s[d] ^ s[a], 8);
        s[c] += s[d];
        s[b] = Integer.rotateLeft(s[b] ^ s[c], 7);
    }

    private static int leInt(byte[] b, int offset) {
        return (b[offset] & 0xff)
                | ((b[offset + 1] & 0xff) << 8)
                | ((b[offset + 2] & 0xff) << 16)
                | ((b[offset + 3] & 0xff) << 24);
    }

    private static void putLeInt(byte[] b, int offset, int value) {
        b[offset] = (byte) value;
        b[offset + 1] = (byte) (value >>> 8);
        b[offset + 2] = (byte) (value >>> 16);
        b[offset + 3] = (byte) (value >>> 24);
    }
}
