package examples.javaapi;

import at.asitplus.attestation.AttestationResult;
import at.asitplus.attestation.KeyAttestation;
import at.asitplus.attestation.Makoto;
import at.asitplus.attestation.android.AndroidAttestationConfiguration;
import at.asitplus.signum.indispensable.Attestation;
import at.asitplus.signum.indispensable.JcaExtensionsKt;
import at.asitplus.signum.indispensable.pki.Certificate;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.List;

/** Counterpart of docs/migration-legacy/src/jvmTest/java/examples/docs/legacy/LegacyJava.java. Keep both in step. */
public final class MigrationJava {
    private MigrationJava() {
    }

    public static KeyAttestation<PublicKey> makoto(
            AndroidAttestationConfiguration configuration, Attestation attestation, byte[] challenge
    ) {
        // --8<-- [start:migration-java-makoto]
        Makoto makoto = new Makoto(configuration, Duration.ofMinutes(5));

        KeyAttestation<at.asitplus.signum.indispensable.PublicKey> result =
            /* (1)! */ makoto.verifyKeyAttestationBlocking(attestation, challenge);
        PublicKey jcaKey = result.toJcaKeyAttestation().getAttestedPublicKey();

        AttestationResult.Android.Verified details = (AttestationResult.Android.Verified) result.getDetails();
    /* (2)! */ List<X509Certificate> chain = details.getJcaAttestationCertificateChain();
        // --8<-- [end:migration-java-makoto]
        return new KeyAttestation<>(chain.get(0).getPublicKey().equals(jcaKey) ? jcaKey : null, details);
    }

    public static List<Object> conversions(PublicKey jcaKey, X509Certificate jcaCertificate) {
        // --8<-- [start:migration-java-conversions]
    /* (1)! */ at.asitplus.signum.indispensable.PublicKey key = JcaExtensionsKt.toPublicKey(jcaKey);
        PublicKey keyAgain = JcaExtensionsKt.toJcaPublicKey(key);

        Certificate certificate =
            /* (2)! */ JcaExtensionsKt.toKmpCertificate(jcaCertificate);
        X509Certificate certificateAgain = JcaExtensionsKt.toJcaCertificateBlocking(certificate);
        // --8<-- [end:migration-java-conversions]
        return List.of(keyAgain, certificateAgain);
    }
}
