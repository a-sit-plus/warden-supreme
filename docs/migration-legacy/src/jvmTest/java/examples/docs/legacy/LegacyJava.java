package examples.docs.legacy;

import at.asitplus.attestation.AttestationResult;
import at.asitplus.attestation.KeyAttestation;
import at.asitplus.attestation.Makoto;
import at.asitplus.attestation.android.AndroidAttestationConfiguration;
import at.asitplus.signum.indispensable.Attestation;
import at.asitplus.signum.indispensable.CryptoPublicKey;
import at.asitplus.signum.indispensable.JcaExtensionsKt;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.List;

/** Counterpart of supreme/verifier/src/jvmTest/java/examples/javaapi/MigrationJava.java. Keep both in step. */
public final class LegacyJava {
    private LegacyJava() {
    }

    public static KeyAttestation<PublicKey> makoto(
            AndroidAttestationConfiguration configuration, Attestation attestation, byte[] challenge
    ) {
        // --8<-- [start:legacy-java-makoto]
        Makoto makoto = new Makoto(configuration, Duration.ofMinutes(5));

    /* (1)! */ KeyAttestation<PublicKey> result = makoto.verifyKeyAttestation(attestation, challenge);
        PublicKey jcaKey = result.getAttestedPublicKey();

        AttestationResult.Android.Verified details = (AttestationResult.Android.Verified) result.getDetails();
    /* (2)! */ List<X509Certificate> chain = details.getAttestationCertificateChain();
        // --8<-- [end:legacy-java-makoto]
        return new KeyAttestation<>(chain.get(0).getPublicKey().equals(jcaKey) ? jcaKey : null, details);
    }

    public static List<Object> conversions(PublicKey jcaKey, X509Certificate jcaCertificate) {
        // --8<-- [start:legacy-java-conversions]
    /* (1)! */ CryptoPublicKey key = JcaExtensionsKt.toCryptoPublicKey(jcaKey).getOrThrow();
        PublicKey keyAgain = JcaExtensionsKt.toJcaPublicKey(key).getOrThrow();

        at.asitplus.signum.indispensable.pki.X509Certificate certificate =
            /* (2)! */ JcaExtensionsKt.toKmpCertificate(jcaCertificate).getOrThrow();
        X509Certificate certificateAgain = JcaExtensionsKt.toJcaCertificateBlocking(certificate).getOrThrow();
        // --8<-- [end:legacy-java-conversions]
        return List.of(keyAgain, certificateAgain);
    }
}
