package com.capsara.sdk.internal.crypto;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.modes.GCMModeCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECKeyGenerationParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.FixedPointCombMultiplier;
import org.bouncycastle.util.BigIntegers;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;

/** The suite's primitives from Bouncy Castle's lightweight API, the same on every supported Java version. */
final class BouncyCastleBackend implements Pq1Backend {

    static final BouncyCastleBackend INSTANCE = new BouncyCastleBackend();

    private static final int P384_COORDINATE = 48;
    private static final int P384_POINT = 97;
    private static final int GCM_TAG_BITS = 128;

    private static final X9ECParameters P384 = CustomNamedCurves.getByName("secp384r1");
    private static final ECDomainParameters DOMAIN =
            new ECDomainParameters(P384.getCurve(), P384.getG(), P384.getN(), P384.getH());

    private final SecureRandom random = new SecureRandom();

    private BouncyCastleBackend() {
    }

    @Override
    public byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        random.nextBytes(bytes);
        return bytes;
    }

    @Override
    public byte[] sha256(byte[]... parts) {
        SHA256Digest digest = new SHA256Digest();
        for (byte[] part : parts) {
            digest.update(part, 0, part.length);
        }
        byte[] out = new byte[digest.getDigestSize()];
        digest.doFinal(out, 0);
        return out;
    }

    @Override
    public byte[] sha3256(byte[]... parts) {
        SHA3Digest digest = new SHA3Digest(256);
        for (byte[] part : parts) {
            digest.update(part, 0, part.length);
        }
        byte[] out = new byte[digest.getDigestSize()];
        digest.doFinal(out, 0);
        return out;
    }

    @Override
    public byte[] hmacSha256(byte[] key, byte[] data) {
        HMac mac = new HMac(new SHA256Digest());
        mac.init(new KeyParameter(key));
        mac.update(data, 0, data.length);
        byte[] out = new byte[mac.getMacSize()];
        mac.doFinal(out, 0);
        return out;
    }

    @Override
    public byte[] hkdfSha256(byte[] inputKey, byte[] salt, byte[] info, int length) {
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(inputKey, salt, info));
        byte[] out = new byte[length];
        hkdf.generateBytes(out, 0, length);
        return out;
    }

    @Override
    public byte[] aesGcmEncrypt(byte[] key, byte[] iv, byte[] associatedData, byte[] plaintext) {
        GCMModeCipher cipher = GCMBlockCipher.newInstance(AESEngine.newInstance());
        cipher.init(true, new AEADParameters(new KeyParameter(key), GCM_TAG_BITS, iv, associatedData));
        byte[] out = new byte[cipher.getOutputSize(plaintext.length)];
        int written = cipher.processBytes(plaintext, 0, plaintext.length, out, 0);
        try {
            written += cipher.doFinal(out, written);
        } catch (InvalidCipherTextException e) {
            throw new IllegalStateException("AES-GCM encryption failed", e);
        }
        return written == out.length ? out : Arrays.copyOf(out, written);
    }

    @Override
    public byte[] aesGcmDecrypt(byte[] key, byte[] iv, byte[] associatedData, byte[] ciphertextAndTag) {
        GCMModeCipher cipher = GCMBlockCipher.newInstance(AESEngine.newInstance());
        cipher.init(false, new AEADParameters(new KeyParameter(key), GCM_TAG_BITS, iv, associatedData));
        byte[] out = new byte[cipher.getOutputSize(ciphertextAndTag.length)];
        int written = cipher.processBytes(ciphertextAndTag, 0, ciphertextAndTag.length, out, 0);
        try {
            written += cipher.doFinal(out, written);
        } catch (InvalidCipherTextException e) {
            // Nothing of an unauthenticated plaintext is kept
            Arrays.fill(out, (byte) 0);
            return null;
        }
        return written == out.length ? out : Arrays.copyOf(out, written);
    }

    @Override
    public byte[] mlKemPublicFromSeed(byte[] seed) {
        return new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, seed).getPublicKey();
    }

    @Override
    public boolean mlKemPublicIsValid(byte[] publicKey) {
        try {
            // The library applies the encapsulation key check when the key is imported
            new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_1024, publicKey);
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    @Override
    public KemResult mlKemEncapsulate(byte[] publicKey) {
        MLKEMPublicKeyParameters key = new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_1024, publicKey);
        SecretWithEncapsulation result = new MLKEMGenerator(random).generateEncapsulated(key);
        return new KemResult(result.getEncapsulation(), result.getSecret());
    }

    @Override
    public byte[] mlKemDecapsulate(byte[] seed, byte[] ciphertext) {
        MLKEMPrivateKeyParameters key = new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, seed);
        return new MLKEMExtractor(key).extractSecret(ciphertext);
    }

    @Override
    public byte[] mlDsaPublicFromSeed(byte[] seed) {
        return new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, seed).getPublicKey();
    }

    @Override
    public byte[] mlDsaSign(byte[] seed, byte[] message) {
        MLDSAPrivateKeyParameters key = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, seed);
        MLDSASigner signer = new MLDSASigner();
        // SECURITY: the library signs deterministically unless it is handed a random source; the suite
        // requires hedged signatures. No context parameter is given, which is the empty context.
        signer.init(true, new ParametersWithRandom(key, random));
        signer.update(message, 0, message.length);
        try {
            return signer.generateSignature();
        } catch (Exception e) {
            throw new IllegalStateException("ML-DSA-87 signing failed", e);
        }
    }

    @Override
    public boolean mlDsaVerify(byte[] publicKey, byte[] message, byte[] signature) {
        try {
            MLDSASigner verifier = new MLDSASigner();
            verifier.init(false, new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_87, publicKey));
            verifier.update(message, 0, message.length);
            return verifier.verifySignature(signature);
        } catch (RuntimeException e) {
            return false;
        }
    }

    @Override
    public P384KeyPair p384Generate() {
        ECKeyPairGenerator generator = new ECKeyPairGenerator();
        generator.init(new ECKeyGenerationParameters(DOMAIN, random));
        AsymmetricCipherKeyPair pair = generator.generateKeyPair();
        BigInteger scalar = ((ECPrivateKeyParameters) pair.getPrivate()).getD();
        ECPoint point = ((ECPublicKeyParameters) pair.getPublic()).getQ();
        return new P384KeyPair(BigIntegers.asUnsignedByteArray(P384_COORDINATE, scalar), point.getEncoded(false));
    }

    @Override
    public byte[] p384PublicFromScalar(byte[] scalar) {
        return new FixedPointCombMultiplier().multiply(DOMAIN.getG(), new BigInteger(1, scalar)).getEncoded(false);
    }

    private static ECPublicKeyParameters importPoint(byte[] point) {
        if (point.length != P384_POINT || point[0] != 0x04) {
            throw new IllegalArgumentException("not an uncompressed P-384 point");
        }
        // decodePoint refuses a coordinate that is not a field element and a point off the curve; the
        // key parameters refuse the point at infinity
        return new ECPublicKeyParameters(DOMAIN.getCurve().decodePoint(point), DOMAIN);
    }

    private static ECPrivateKeyParameters importScalar(byte[] scalar) {
        return new ECPrivateKeyParameters(new BigInteger(1, scalar), DOMAIN);
    }

    @Override
    public boolean p384PublicIsValid(byte[] point) {
        try {
            importPoint(point);
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    @Override
    public byte[] p384Ecdh(byte[] scalar, byte[] peerPoint) {
        ECDHBasicAgreement agreement = new ECDHBasicAgreement();
        agreement.init(importScalar(scalar));
        BigInteger shared = agreement.calculateAgreement(importPoint(peerPoint));
        // The agreement returns an integer, which drops leading zero bytes; the secret is always 48 bytes
        return BigIntegers.asUnsignedByteArray(P384_COORDINATE, shared);
    }

    private static byte[] sha384(byte[] message) {
        SHA384Digest digest = new SHA384Digest();
        digest.update(message, 0, message.length);
        byte[] out = new byte[digest.getDigestSize()];
        digest.doFinal(out, 0);
        return out;
    }

    @Override
    public byte[] ecdsaP384Sign(byte[] scalar, byte[] message) {
        ECDSASigner signer = new ECDSASigner();
        signer.init(true, new ParametersWithRandom(importScalar(scalar), random));
        BigInteger[] signature = signer.generateSignature(sha384(message));
        return Bytes.concat(
                BigIntegers.asUnsignedByteArray(P384_COORDINATE, signature[0]),
                BigIntegers.asUnsignedByteArray(P384_COORDINATE, signature[1]));
    }

    @Override
    public boolean ecdsaP384Verify(byte[] publicKey, byte[] message, byte[] signature) {
        if (signature.length != 2 * P384_COORDINATE) {
            return false;
        }
        try {
            ECDSASigner verifier = new ECDSASigner();
            verifier.init(false, importPoint(publicKey));
            BigInteger r = new BigInteger(1, Arrays.copyOfRange(signature, 0, P384_COORDINATE));
            BigInteger s = new BigInteger(1, Arrays.copyOfRange(signature, P384_COORDINATE, 2 * P384_COORDINATE));
            return verifier.verifySignature(sha384(message), r, s);
        } catch (RuntimeException e) {
            return false;
        }
    }
}
