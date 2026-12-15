import at.asitplus.attestation.AttestationResult;
import at.asitplus.attestation.AttestationResultKt;
import at.asitplus.attestation.AttestationService;
import at.asitplus.attestation.IosAttestationConfiguration;
import at.asitplus.attestation.KeyAttestation;
import at.asitplus.attestation.Makoto;
import at.asitplus.attestation.android.AndroidAttestationConfiguration;
import at.asitplus.attestation.android.PatchLevel;
import at.asitplus.attestation.android.Roboto;
import at.asitplus.attestation.android.RobotoKt;
import at.asitplus.attestation.android.exceptions.AndroidAttestationException;
import at.asitplus.attestation.android.exceptions.AttestationValueException;
import at.asitplus.attestation.android.exceptions.CertificateInvalidException;
import at.asitplus.attestation.android.exceptions.RevocationException;
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation;
import at.asitplus.signum.indispensable.PublicKey;
import at.asitplus.signum.indispensable.pki.Certificate;
import org.junit.jupiter.api.Assertions;

import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.*;


public class JavaInteropTest {


    public static void testDefaults() {
        Assertions.assertThrows(AndroidAttestationException.class, () -> {
                    new Makoto(
                            new IosAttestationConfiguration(new IosAttestationConfiguration.AppData(
                                    "1234567890",
                                    "at.asitplus.attestation-example")),
                            new AndroidAttestationConfiguration.Builder(new AndroidAttestationConfiguration.AppData(
                                    "at.asitplus.attestation-example", Collections.emptySet())).build());
                },
                "No signature digests specified");

        Assertions.assertThrows(AndroidAttestationException.class, () -> {
                    new Makoto(
                            new IosAttestationConfiguration(new IosAttestationConfiguration.AppData(
                                    "1234567890",
                                    "at.asitplus.attestation-example")),
                            new AndroidAttestationConfiguration.Builder(new AndroidAttestationConfiguration.AppData("at.asitplus.attestation-example",
                                    new HashSet<>()
                            )).build(),

                            Duration.ZERO);
                },
                "No signature digests specified");

        Assertions.assertThrows(AndroidAttestationException.class, () -> {
                    new Makoto(
                            new IosAttestationConfiguration(new IosAttestationConfiguration.AppData(
                                    "1234567890",
                                    "at.asitplus.attestation-example")),
                            new AndroidAttestationConfiguration.Builder(new AndroidAttestationConfiguration.AppData("at.asitplus.attestation-example",
                                    new HashSet<>(),
                                    10)
                            ).build(),

                            Duration.ZERO);
                },
                "No signature digests specified");

        Assertions.assertThrows(AndroidAttestationException.class, () -> {
                    new Makoto(
                            new IosAttestationConfiguration(new IosAttestationConfiguration.AppData(
                                    "1234567890",
                                    "at.asitplus.attestation-example",
                                    true)),
                            new AndroidAttestationConfiguration.Builder(new AndroidAttestationConfiguration.AppData("at.asitplus.attestation-example",
                                    new HashSet<>(),
                                    10,
                                    10000)
                            ).build(),
                            Duration.ZERO);
                },
                "No signature digests specified");

        Assertions.assertThrows(AndroidAttestationException.class, () -> {
                    new Makoto(
                            new IosAttestationConfiguration(new IosAttestationConfiguration.AppData(
                                    "1234567890",
                                    "at.asitplus.attestation-example",
                                    false),
                                    new IosAttestationConfiguration.OsVersions("14.1", "18A8395")),
                            new AndroidAttestationConfiguration.Builder(new AndroidAttestationConfiguration.AppData("at.asitplus.attestation-example",
                                    new HashSet<>()
                            )).build(),
                            Duration.ZERO);
                },
                "No signature digests specified");
    }

    public static void testAttestationCallsJavaFriendliness() throws NoSuchAlgorithmException {
        AttestationService service = new Makoto(
                new IosAttestationConfiguration(new IosAttestationConfiguration.AppData(
                        "1234567890",
                        "at.asitplus.attestation-example",
                        false),
                        new IosAttestationConfiguration.OsVersions("14.1", "18A8395")),
                new AndroidAttestationConfiguration.Builder(new AndroidAttestationConfiguration.AppData("at.asitplus.attestation-example",
                        new HashSet<>(Arrays.asList(new byte[][]{new byte[]{0, 1, 2, 3, 4, 5, 6, 7, 8}})))
                ).build(),
                Duration.ZERO);

        KeyAttestation<ECPublicKey> keyAttestationResult = service.verifyKeyAttestation(Collections.emptyList(),
                new byte[]{0, 2, 3, 2, 2}, (ECPublicKey) KeyPairGenerator.getInstance("EC").
                        generateKeyPair().getPublic());


        Assertions.assertFalse(keyAttestationResult.isSuccess());
        Assertions.assertNull(keyAttestationResult.getAttestedPublicKey());

        // Signum is first-class: the typed proof comes first; the JCA variants take the challenge first
        byte[] challenge = new byte[]{0, 2, 3, 2, 2};
        // a typed proof needs at least one certificate; this one does not parse
        AndroidKeystoreAttestation malformedProof = new AndroidKeystoreAttestation(Collections.singletonList(new byte[]{1}));
        KeyAttestation<PublicKey> signum = service.verifyKeyAttestation(malformedProof, challenge);
        Assertions.assertFalse(signum.isSuccess());
        Assertions.assertTrue(signum.getDetails() instanceof AttestationResult.Error);

        KeyAttestation<java.security.PublicKey> jca = service.verifyKeyAttestation(challenge, malformedProof);
        Assertions.assertFalse(jca.isSuccess());
        Assertions.assertEquals(((AttestationResult.Error) signum.getDetails()).getExplanation(),
                ((AttestationResult.Error) jca.getDetails()).getExplanation());

        KeyAttestation<PublicKey> androidSignum = service.getAndroid().verifyKeyAttestationBlocking(
                Collections.<Certificate>emptyList(), challenge);
        KeyAttestation<java.security.PublicKey> androidJca = service.getAndroid().verifyKeyAttestationBlocking(
                challenge, Collections.<X509Certificate>emptyList());
        Assertions.assertFalse(androidSignum.isSuccess());
        Assertions.assertFalse(androidJca.isSuccess());
        Assertions.assertNull(AttestationResultKt.toJcaKeyAttestation(androidSignum).getAttestedPublicKey());
    }

    public static void javaDemo() {
        byte[] challenge = new byte[]{0, 2, 3, 4, 5, 6};
        List<X509Certificate> certificateChain = Collections.emptyList();

        List<AndroidAttestationConfiguration.AppData> apps = new LinkedList<>();

        apps.add(new AndroidAttestationConfiguration.AppData(
                "at.asitplus.example",
                new HashSet<>(Collections.singletonList(Base64.getDecoder().decode("NLl2LE1skNSEMZQMV73nMUJYsmQg7+Fqx/cnTw0zCtU=")))
        ));
        apps.add(new AndroidAttestationConfiguration.AppData(
                "at.asitplus.anotherexample",
                new HashSet<>(Collections.singletonList(Base64.getDecoder().decode("NLl2LE1skNSEMZQMV73nMUJYsmQg7+Fqx/cnTw0zCtU="))),
                2
        ));
        AndroidAttestationConfiguration config = new AndroidAttestationConfiguration.Builder(apps)
                .androidVersion(11000)
                .patchLevel(new PatchLevel(2023, 03))
                .verificationSecondsOffset(-500) //we to account for time drift
                .build();

        Roboto checker = new Roboto(config);
        try {
            // Roboto's JVM-only Java API: static methods of RobotoKt, taking the Roboto instance first
            RobotoKt.verifyBlocking(checker, certificateChain, new Date().toInstant(), challenge);

            //chose either
            RobotoKt.collectDebugInfo(checker, new LinkedList<X509Certificate>(), new byte[0], Instant.now());
            RobotoKt.collectDebugInfo(checker, new LinkedList<X509Certificate>(), new byte[0], new Date());
            //all good
        } catch (AttestationValueException | CertificateInvalidException | RevocationException e) {
            //untrusted device/app
        }
    }

}
