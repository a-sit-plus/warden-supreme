package at.asitplus.attestation.supreme


import at.asitplus.attestation.FixedTimeClock
import at.asitplus.catching
import at.asitplus.signum.indispensable.pki.CertificationRequest
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.TbsCertificationRequest
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import de.infix.testBalloon.framework.core.TestConfig
import de.infix.testBalloon.framework.core.testScope
import at.asitplus.testballoon.matrix.*
import io.kotest.assertions.withClue
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import java.util.*
import java.util.concurrent.atomic.AtomicInteger
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

private val csrKeyPair by lazy { generateRsaKeyPair(1024) }

private fun csrForChallenge(challenge: AttestationChallenge): CertificationRequest {
    val tbsCsr = TbsCertificationRequest(
        subjectName = at.asitplus.signum.indispensable.pki.Name(listOf(RelativeDistinguishedName(challenge.getRdnSerialNumber()))),
        publicKey = csrKeyPair.public.toPublicKey(),
        attributes = emptyList(),
    )
    return CertificationRequest(
        tbsCsr = tbsCsr,
        signatureAlgorithm = RsaAlgorithm.withSHA256andPSSPadding,
        signatureValue = RsaSignature(byteArrayOf(0x01)),
    )
}

val ChallengeVerifierTest by matrixSuite(matrixConfig { testConfig = TestConfig.testScope(isEnabled = true, timeout = 10.minutes) }) {

    "maxChallenges must be positive" {
        val clock = FixedTimeClock(Random.nextLong())

        catching { InMemoryChallengeCache(clock, Duration.ZERO, 0) }.isFailure shouldBe true
        catching { InMemoryChallengeCache(clock, Duration.ZERO, -1) }.isFailure shouldBe true
    }

    "once" {
        val nonce = Random.nextBytes(16)
        val clock = FixedTimeClock(Random.nextLong())
        val challenge = AttestationChallenge.MlDsaAndInfoCapableV4(
            clock.now(),
            1.seconds,
            null,
            nonce,
            "",
            WardenDefaults.OIDs.ATTESTATION_PROOF
        )
        val cache = InMemoryChallengeCache(clock, Duration.ZERO)

        cache.store(challenge)
        val csr = csrForChallenge(challenge)
        val res1 = cache.validate(csr)
        res1.shouldBeInstanceOf<ChallengeValidationResult.Success>()
        res1.validatedChallenge shouldBe challenge
        cache.validate(csr).shouldBeInstanceOf<ChallengeValidationResult.Failure>()
    }

    "twice" {
        val clock = FixedTimeClock(Random.nextLong())
        val cache = InMemoryChallengeCache(clock, Duration.ZERO)

        val nonce = Random.nextBytes(16)
        val challenge1 = AttestationChallenge.MlDsaAndInfoCapableV4(
            clock.now(),
            1.seconds,
            null,
            nonce,
            "",
            WardenDefaults.OIDs.ATTESTATION_PROOF
        )

        val twice = Random.nextBytes(16)
        val challenge2 = AttestationChallenge.MlDsaAndInfoCapableV4(
            clock.now(),
            1.seconds,
            null,
            twice,
            "",
            WardenDefaults.OIDs.ATTESTATION_PROOF
        )


        cache.store(challenge1)
        val csr1 = csrForChallenge(challenge1)
        val csr2 = csrForChallenge(challenge2)
        cache.validate(csr1).let { result ->
            cache.validate(csr2).shouldBeInstanceOf<ChallengeValidationResult.Failure>()
            result.shouldBeInstanceOf<ChallengeValidationResult.Success>()
            result.validatedChallenge shouldBe challenge1
            cache.validate(csr1).shouldBeInstanceOf<ChallengeValidationResult.Failure>()
            cache.validate(csr2).shouldBeInstanceOf<ChallengeValidationResult.Failure>()
        }

        cache.store(challenge2)
        cache.validate(csr2).let { result ->
            cache.validate(csr1).shouldBeInstanceOf<ChallengeValidationResult.Failure>()
            result.shouldBeInstanceOf<ChallengeValidationResult.Success>()
            result.validatedChallenge shouldBe challenge2
            cache.validate(csr2).shouldBeInstanceOf<ChallengeValidationResult.Failure>()
            cache.validate(csr1).shouldBeInstanceOf<ChallengeValidationResult.Failure>()
        }
    }

    "double" {
        val clock = FixedTimeClock(Random.nextLong())
        val cache = InMemoryChallengeCache(clock, Duration.ZERO)

        val nonce = Random.nextBytes(16)
        val challenge1 = AttestationChallenge.MlDsaAndInfoCapableV4(
            clock.now(),
            1.seconds,
            null,
            nonce,
            "",
            WardenDefaults.OIDs.ATTESTATION_PROOF
        )


        cache.store(challenge1)
        cache.store(challenge1)
        val csr = csrForChallenge(challenge1)
        cache.validate(csr).let { result ->
            result.shouldBeInstanceOf<ChallengeValidationResult.Success>()
            result.validatedChallenge shouldBe challenge1
            cache.validate(csr).shouldBeInstanceOf<ChallengeValidationResult.Failure>()
        }

        cache.store(challenge1)
        cache.validate(csr).let { result ->
            result.shouldBeInstanceOf<ChallengeValidationResult.Success>()
            result.validatedChallenge shouldBe challenge1
            cache.validate(csr).shouldBeInstanceOf<ChallengeValidationResult.Failure>()
        }
    }

    "expired" {
        val clock = FixedTimeClock(Random.nextLong())
        val cache = InMemoryChallengeCache(clock, Duration.ZERO)

        val nonce = Random.nextBytes(16)
        val challenge1 = AttestationChallenge.MlDsaAndInfoCapableV4(
            clock.now(),
            1.seconds,
            null,
            nonce,
            "",
            WardenDefaults.OIDs.ATTESTATION_PROOF
        )


        withClue("valid") {
            cache.store(challenge1)
            val csr = csrForChallenge(challenge1)
            cache.validate(csr).let { result ->
                result.shouldBeInstanceOf<ChallengeValidationResult.Success>()
                result.validatedChallenge shouldBe challenge1
                cache.validate(csr).shouldBeInstanceOf<ChallengeValidationResult.Failure>()
            }
        }

        withClue("still valid for 1ms") {
            clock.offsetBy(999.milliseconds)
            cache.store(challenge1)
            val csr = csrForChallenge(challenge1)
            cache.validate(csr).let { result ->
                result.shouldBeInstanceOf<ChallengeValidationResult.Success>()
                result.validatedChallenge shouldBe challenge1
                cache.validate(csr).shouldBeInstanceOf<ChallengeValidationResult.Failure>()
            }
        }

        withClue("still valid for 0ms, but not expired") {

            cache.store(challenge1)
            clock.offsetBy(1.milliseconds)
            val csr = csrForChallenge(challenge1)
            cache.validate(csr).let { result ->
                result.shouldBeInstanceOf<ChallengeValidationResult.Failure>()
                result.reason.message?.lowercase() shouldContain "no challenge"
            }
        }

        withClue("1ms expired") {
            cache.store(challenge1)
            clock.offsetBy(1.milliseconds)
            val csr = csrForChallenge(challenge1)
            cache.validate(csr).let { result ->
                result.shouldBeInstanceOf<ChallengeValidationResult.Failure>()
                result.reason.message?.lowercase() shouldContain "no challenge"
            }
        }
    }

    "capacity rejects distinct unexpired challenges" {
        val clock = FixedTimeClock(Random.nextLong())
        val cache = InMemoryChallengeCache(clock, Duration.ZERO, maxChallenges = 1)
        val challenge1 = AttestationChallenge.MlDsaAndInfoCapableV4(
            clock.now(),
            1.seconds,
            null,
            Random.nextBytes(16),
            "",
            WardenDefaults.OIDs.ATTESTATION_PROOF
        )
        val challenge2 = AttestationChallenge.MlDsaAndInfoCapableV4(
            clock.now(),
            1.seconds,
            null,
            Random.nextBytes(16),
            "",
            WardenDefaults.OIDs.ATTESTATION_PROOF
        )

        cache.store(challenge1)
        catching { cache.store(challenge2) }.exceptionOrNull()
            .shouldBeInstanceOf<InMemoryChallengeCache.ChallengeCacheFullException>()
            .maxChallenges shouldBe 1
        cache.validate(csrForChallenge(challenge1)).shouldBeInstanceOf<ChallengeValidationResult.Success>()
    }

    "capacity allows duplicate nonce overwrite" {
        val clock = FixedTimeClock(Random.nextLong())
        val cache = InMemoryChallengeCache(clock, Duration.ZERO, maxChallenges = 1)
        val challenge = AttestationChallenge.MlDsaAndInfoCapableV4(
            clock.now(),
            1.seconds,
            null,
            Random.nextBytes(16),
            "",
            WardenDefaults.OIDs.ATTESTATION_PROOF
        )

        cache.store(challenge)
        cache.store(challenge)
        cache.validate(csrForChallenge(challenge)).shouldBeInstanceOf<ChallengeValidationResult.Success>()
        cache.validate(csrForChallenge(challenge)).shouldBeInstanceOf<ChallengeValidationResult.Failure>()
    }

    "capacity prunes expired challenges before rejecting" {
        val clock = FixedTimeClock(Random.nextLong())
        val cache = InMemoryChallengeCache(clock, Duration.ZERO, maxChallenges = 1)
        val expired = AttestationChallenge.MlDsaAndInfoCapableV4(
            clock.now(),
            1.seconds,
            null,
            Random.nextBytes(16),
            "",
            WardenDefaults.OIDs.ATTESTATION_PROOF
        )
        val fresh = AttestationChallenge.MlDsaAndInfoCapableV4(
            clock.now() + 2.seconds,
            1.seconds,
            null,
            Random.nextBytes(16),
            "",
            WardenDefaults.OIDs.ATTESTATION_PROOF
        )

        cache.store(expired)
        clock.offsetBy(2.seconds)
        cache.store(fresh)
        cache.validate(csrForChallenge(fresh)).shouldBeInstanceOf<ChallengeValidationResult.Success>()
        cache.validate(csrForChallenge(expired)).shouldBeInstanceOf<ChallengeValidationResult.Failure>()
    }

    "concurrent overflow stays bounded" {
        val attempts = 32
        val maxChallenges = 5
        val clock = FixedTimeClock(Random.nextLong())
        val cache = InMemoryChallengeCache(clock, Duration.ZERO, maxChallenges = maxChallenges)
        val successes = AtomicInteger(0)
        val overflows = AtomicInteger(0)
        val unexpected = AtomicInteger(0)
        val jobs = Stack<Job>()

        repeat(attempts) {
            jobs += launch {
                val challenge = AttestationChallenge.MlDsaAndInfoCapableV4(
                    clock.now(),
                    1.seconds,
                    null,
                    WardenDefaults.nonceGenerator(),
                    "",
                    WardenDefaults.OIDs.ATTESTATION_PROOF
                )
                catching { cache.store(challenge) }.fold(
                    onSuccess = { successes.incrementAndGet() },
                    onFailure = {
                        if (it is InMemoryChallengeCache.ChallengeCacheFullException) overflows.incrementAndGet()
                        else unexpected.incrementAndGet()
                    }
                )
            }
        }

        jobs.joinAll()
        successes.get() shouldBe maxChallenges
        overflows.get() shouldBe attempts - maxChallenges
        unexpected.get() shouldBe 0
    }

    "behaves like a plain map of nonces and expiry times" {
        val random = Random(20261216)
        var now = Instant.fromEpochSeconds(1_800_000_000)
        val capacity = 50
        val cache = InMemoryChallengeCache(object : Clock { override fun now() = now }, Duration.ZERO, capacity)
        val expected = mutableMapOf<String, AttestationChallenge>()
        val issued = mutableListOf<AttestationChallenge>()

        repeat(20_000) {
            now += random.nextInt(0, 400).milliseconds
            expected.values.removeAll { it.validUntil <= now }
            if (random.nextInt(5) < 3 || issued.isEmpty()) {
                // sometimes issue a known nonce again, with a different expiry
                val nonce = if (issued.isNotEmpty() && random.nextInt(10) == 0) issued.random(random).nonce else random.nextBytes(16)
                val challenge = AttestationChallenge.MlDsaAndInfoCapableV4(
                    now, random.nextInt(1, 30).seconds, null, nonce, "", WardenDefaults.OIDs.ATTESTATION_PROOF
                )
                val full = expected.size >= capacity && nonce.toHexString() !in expected
                withClue("step $it") { catching { cache.store(challenge) }.isFailure shouldBe full }
                if (!full) {
                    expected[nonce.toHexString()] = challenge
                    issued += challenge
                }
            } else {
                val challenge = issued.takeLast(100).random(random)
                val result = cache.validate(csrForChallenge(challenge))
                withClue("step $it") {
                    (result as? ChallengeValidationResult.Success)?.validatedChallenge shouldBe expected.remove(challenge.nonce.toHexString())
                }
            }
        }
    }

    "stresstest" - {
        val numberOfNonces = 100_000
        val clock = FixedTimeClock(Random.nextLong())
        val cache = InMemoryChallengeCache(clock, Duration.ZERO)
        val recorded = Channel<AttestationChallenge>(numberOfNonces)
        "Creation" {
            repeat(numberOfNonces) {
                launch {
                    val nonce = WardenDefaults.nonceGenerator()
                    val challenge = AttestationChallenge.MlDsaAndInfoCapableV4(
                        clock.now(),
                        1.seconds,
                        null,
                        nonce,
                        "",
                        WardenDefaults.OIDs.ATTESTATION_PROOF
                    )
                    recorded.send(challenge)
                    cache.store(challenge)
                }
            }
        }
        "Validation" {
            val checkers = Stack<Job>()
            repeat(numberOfNonces) {
                checkers += launch {
                    val challenge = recorded.receive()
                    val result = cache.validate(csrForChallenge(challenge))
                    result.shouldBeInstanceOf<ChallengeValidationResult.Success>()
                    result.validatedChallenge.nonce shouldBe challenge.nonce
                }
            }

            checkers.joinAll()
        }
    }
}
