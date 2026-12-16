import at.asitplus.attestation.AttestationResult;
import at.asitplus.attestation.AttestationResultJca;
import at.asitplus.attestation.AttestationService;
import at.asitplus.attestation.IosAttestationConfiguration;
import at.asitplus.attestation.KeyAttestation;
import at.asitplus.attestation.Makoto;
import at.asitplus.attestation.MakotoKt;
import at.asitplus.attestation.WardenDebugAttestationStatement;
import at.asitplus.attestation.android.AndroidAttestationConfiguration;
import at.asitplus.attestation.android.PatchLevel;
import at.asitplus.attestation.android.Roboto;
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
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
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

        // functions of the Android interface are static methods
        KeyAttestation<PublicKey> androidSignum = MakotoKt.verifyKeyAttestationBlocking(
                service.getAndroid(), Collections.<Certificate>emptyList(), challenge);
        KeyAttestation<java.security.PublicKey> androidJca = MakotoKt.verifyKeyAttestationBlocking(
                service.getAndroid(), challenge, Collections.<X509Certificate>emptyList());
        Assertions.assertFalse(androidSignum.isSuccess());
        Assertions.assertFalse(androidJca.isSuccess());
        Assertions.assertNull(AttestationResultJca.toJcaKeyAttestation(androidSignum).getAttestedPublicKey());
    }

    /** The java.time constructors and the JCA-typed debug method exist for Java only, so nothing else notices if they go missing. */
    public static WardenDebugAttestationStatement testJavaTimeAndDebugInfo() throws NoSuchAlgorithmException {
        IosAttestationConfiguration ios = new IosAttestationConfiguration(new IosAttestationConfiguration.AppData("1234567890", "at.asitplus.example"));
        AndroidAttestationConfiguration android = new AndroidAttestationConfiguration.Builder(
                new AndroidAttestationConfiguration.AppData("at.asitplus.example", Collections.singleton(new byte[32]))).build();
        Duration offset = Duration.ofMinutes(-3);
        Clock clock = Clock.fixed(Instant.parse("2026-01-02T03:04:05Z"), ZoneOffset.UTC);

        for (Makoto fixed : Arrays.asList(
                new Makoto(ios, android, offset, clock), new Makoto(ios, offset, clock), new Makoto(android, offset, clock)))
            Assertions.assertEquals(clock.millis(), fixed.getClock().now().toEpochMilliseconds());

        Makoto androidOnly = new Makoto(android, offset);
        Makoto iosOnly = new Makoto(ios, offset);
        Makoto both = new Makoto(ios, android, offset);
        Assertions.assertNull(androidOnly.getIosAttestationConfiguration());
        Assertions.assertNull(iosOnly.getAndroidAttestationConfiguration());
        Assertions.assertTrue(Math.abs(System.currentTimeMillis() - both.getClock().now().toEpochMilliseconds()) < 60_000);

        java.security.PublicKey key = KeyPairGenerator.getInstance("EC").generateKeyPair().getPublic();
        WardenDebugAttestationStatement statement = new Makoto(ios, android, offset, clock)
                .collectDebugInfo(Collections.<byte[]>emptyList(), new byte[]{1}, key);
        Assertions.assertArrayEquals(key.getEncoded(), statement.getClientData());
        Assertions.assertEquals(WardenDebugAttestationStatement.Method.KEY_ATTESTATION_LEGACY, statement.getMethod());
        return statement;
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
            checker.verifyBlocking(certificateChain, new Date().toInstant(), challenge);

            //chose either
            checker.collectDebugInfo(new LinkedList<X509Certificate>(), new byte[0], Instant.now());
            checker.collectDebugInfo(new LinkedList<X509Certificate>(), new byte[0], new Date());
            //all good
        } catch (AttestationValueException | CertificateInvalidException | RevocationException e) {
            //untrusted device/app
        }
    }

}
