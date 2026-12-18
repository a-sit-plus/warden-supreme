package at.asitplus.attestation.supreme;

import at.asitplus.attestation.AttestationException;
import at.asitplus.attestation.IosAttestationConfiguration;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/**
 * The constructors used here exist for Java only, so nothing but this class notices when one of them goes missing. The same goes for the
 * static method of {@link SupremeConfiguration.Clock}.
 * Called by {@code SupremeConfigurationJavaTest}.
 */
public class SupremeConfigurationFromJava {

    public static SupremeConfiguration defaults(IosAttestationConfiguration ios) throws AttestationException.Configuration {
        return new SupremeConfiguration(ios, null);
    }

    public static SupremeConfiguration javaClock(IosAttestationConfiguration ios, Clock clock, Duration offset)
            throws AttestationException.Configuration {
        return new SupremeConfiguration(ios, null, clock, offset);
    }

    public static SupremeConfiguration fixedClock(IosAttestationConfiguration ios, Instant instant)
            throws AttestationException.Configuration {
        return new SupremeConfiguration(ios, null, new SupremeConfiguration.Clock.Fixed(instant));
    }

    public static SupremeConfiguration adaptedClock(IosAttestationConfiguration ios, Clock clock, Duration offset)
            throws AttestationException.Configuration {
        return new SupremeConfiguration(ios, null, SupremeConfiguration.Clock.from(clock), offset);
    }
}
