package at.asitplus.attestation;

import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.List;

/**
 * Java code as written for Warden Supreme 1.2, plus the {@code jca} getters that came later. It must keep compiling: only this class notices
 * when a method that Java callers use goes missing. Called by {@code MakotoJavaTypesTest}.
 */
@SuppressWarnings("deprecation")
public class MakotoFromJava {

    /** Takes and returns JCA types, in the parameter order of 1.2. */
    public static KeyAttestation<PublicKey> verify(Makoto makoto, List<X509Certificate> chain, byte[] challenge) {
        return makoto.getAndroid().verifyKeyAttestationBlocking(chain, challenge);
    }

    public static KeyAttestation<PublicKey> verifyLegacyProof(Makoto makoto, List<byte[]> proof, byte[] challenge, PublicKey key) {
        KeyAttestation<PublicKey> result = makoto.verifyKeyAttestation(proof, challenge, key);
        if (makoto.verifyKeyAttestation(proof, challenge, key.getEncoded()).isSuccess() != result.isSuccess())
            throw new AssertionError("the encoded key makes a difference");
        return result;
    }

    public static WardenDebugAttestationStatement debugInfo(Makoto makoto, List<byte[]> proof, byte[] challenge, PublicKey key) {
        return makoto.collectDebugInfo(proof, challenge, key);
    }

    public static List<AttestationResult.Android.Verified> results(List<X509Certificate> chain) {
        return List.of(
                new AttestationResult.Android.Verified(chain),
                AttestationResult.Android.Verified.Companion.fromJcaCertificateChain(chain)
        );
    }

    public static List<Object> jcaGetters(AttestationResult.Android result) {
        return List.of(
                result.getJcaAttestationCertificateChain(),
                result.getJcaAttestationCertificateClosestToRoot(),
                result.getJcaLeafCertificate(),
                result.getAttestationRecord().attestationVersion()
        );
    }
}
