package at.asitplus.attestation;

import at.asitplus.signum.indispensable.Attestation;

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
        KeyAttestation<PublicKey> result = makoto.verifyKeyAttestationBlocking(proof, challenge, key);
        if (makoto.verifyKeyAttestationBlocking(proof, challenge, key.getEncoded()).isSuccess() != result.isSuccess())
            throw new AssertionError("the encoded key makes a difference");
        // deprecated name from 1.2, blocks as well
        if (makoto.verifyKeyAttestation(proof, challenge, key).isSuccess() != result.isSuccess())
            throw new AssertionError("the former name makes a difference");
        return result;
    }

    /** The second one has the deprecated name from 1.2. Its result holds a Signum key now. */
    public static List<KeyAttestation<at.asitplus.signum.indispensable.PublicKey>> verify(
            Makoto makoto, Attestation proof, byte[] challenge
    ) {
        return List.of(makoto.verifyKeyAttestationBlocking(proof, challenge), makoto.verifyKeyAttestation(proof, challenge));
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
