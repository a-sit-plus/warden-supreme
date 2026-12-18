package at.asitplus.attestation.android;

import at.asitplus.KmmResult;
import at.asitplus.attestation.android.exceptions.AttestationValueException;
import at.asitplus.attestation.android.exceptions.CertificateInvalidException;
import at.asitplus.attestation.android.exceptions.RevocationException;

import java.math.BigInteger;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.YearMonth;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Set;

/**
 * Java code as written for Warden Supreme 1.2, plus the {@code jca} getters that came later. It must keep compiling: Kotlin does not see
 * most of the constructors and methods it uses, so only this class notices when one of them goes missing. Called by {@code JavaApiTest}.
 */
@SuppressWarnings("deprecation")
public class RobotoFromJava {

    public static List<TrustedRoot> trustedRoots(X509Certificate root) {
        return List.of(
                new TrustedRoot.Certificate(root),
                new TrustedRoot.Certificate.AndroidSpecific(root, true),
                new TrustedRoot.PublicKey(root.getPublicKey()),
                new TrustedRoot.PublicKey(root.getPublicKey(), root.getSubjectX500Principal()),
                new TrustedRoot.PublicKey.AndroidSpecific(root.getPublicKey(), true),
                new TrustedRoot.PublicKey.AndroidSpecific(root.getPublicKey(), root.getSubjectX500Principal(), true)
        );
    }

    public static AndroidAttestationConfiguration configuration(
            String packageName, byte[] signer, X509Certificate root, AndroidRevocationList.Loader.Configuration<?> revocation
    ) {
        return new AndroidAttestationConfiguration.Builder(
                new AndroidAttestationConfiguration.AppData(packageName, Collections.singleton(signer))
        )
                .hardwareAttestationTrustAnchorPublicKeys(Set.of(root.getPublicKey()))
                .addHardwareAttestationTrustAnchorPublicKey(root.getPublicKey())
                .softwareAttestationTrustAnchorPublicKeys(Set.of(root.getPublicKey()))
                .addSoftwareAttestationTrustAnchorPublicKey(root.getPublicKey())
                .revocation(List.of(revocation))
                .build();
    }

    public static YearMonth patchLevelRoundTrip(YearMonth month) {
        PatchLevel withDefault = new PatchLevel(month);
        PatchLevel withoutLimit = new PatchLevel(month, null);
        if (withDefault.getMaxFuturePatchLevelMonths() != 1 || withoutLimit.getMaxFuturePatchLevelMonths() != null)
            throw new AssertionError("wrong limit");
        return withoutLimit.getAsYearMonth();
    }

    /** Catching exactly the declared exceptions only compiles if the methods declare them. */
    public static List<KmmResult<List<X509Certificate>>> verify(Roboto roboto, List<X509Certificate> chain, byte[] challenge) {
        try {
            return List.of(
                    roboto.verifyBlocking(chain, challenge),
                    roboto.verifyBlocking(chain, Instant.now(), challenge)
            );
        } catch (AttestationValueException | CertificateInvalidException | RevocationException e) {
            throw new AssertionError(e);
        }
    }

    public static List<AndroidDebugAttestationStatement> debugInfo(Roboto roboto, List<X509Certificate> chain, byte[] challenge) {
        return List.of(
                roboto.collectDebugInfoBlocking(chain, challenge),
                roboto.collectDebugInfoBlocking(chain, challenge, Instant.now()),
                // Deprecated names from 1.2. They block as well.
                roboto.collectDebugInfo(chain, challenge, Instant.now()),
                roboto.collectDebugInfo(chain, challenge, new Date())
        );
    }

    public static boolean isListed(AndroidRevocationList list, BigInteger serial) {
        AndroidRevocationList.Entry entry = list.find(serial);
        return list.isRevokedOrSuspended(serial) && entry != null
                && !entry.isExpired(Instant.now()) && !list.isExpired(Instant.now());
    }

    public static List<CertificateInvalidException> exceptions(List<X509Certificate> chain, X509Certificate invalid) {
        CertificateInvalidException.Reason reason = CertificateInvalidException.Reason.TRUST;
        return List.of(
                new CertificateInvalidException("m", null, chain, invalid, reason),
                new CertificateInvalidException.OtherMatchingRoot(
                        "m", null, chain, invalid, CertificateInvalidException.OtherMatchingRoot.Stage.SOFTWARE),
                new CertificateInvalidException.NoMatchingRoot("m", null, chain, invalid),
                new CertificateInvalidException.InvalidRoot("m", null, reason, chain, invalid)
        );
    }

    public static RevocationException.Revoked revoked(
            List<X509Certificate> chain, X509Certificate revoked, AndroidRevocationList.Entry entry
    ) {
        return new RevocationException.Revoked("m", null, chain, revoked, entry);
    }

    public static AndroidRevocationList load(AndroidRevocationList.Loader loader) {
        try {
            return loader.loadBlocking(kotlin.time.Instant.Companion.fromEpochMilliseconds(System.currentTimeMillis()));
        } catch (Throwable e) {
            throw new AssertionError(e);
        }
    }

    public static AndroidAttestationConfiguration yamlRoundTrip(AndroidAttestationConfiguration configuration) {
        return AndroidAttestationConfiguration.Companion.fromYamlString(configuration.toYamlString());
    }

    /** The JCA view of the root, and of the exceptions about it. */
    public static List<Object> jcaGetters(
            TrustedRoot.Certificate root, TrustedRoot.PublicKey key, CertificateInvalidException invalid, RevocationException.Revoked revoked
    ) {
        return List.of(
                root.getJcaCertificate(), root.getJcaPublicKey().getEncoded(), root.getJcaTrustAnchor().getTrustedCert(),
                key.getJcaPublicKey().getEncoded(), key.getJcaCaName(),
                invalid.getJcaCertificateChain(), invalid.getJcaInvalidCertificate(),
                revoked.getJcaCertificateChain(), revoked.getJcaRevokedCertificate()
        );
    }
}
