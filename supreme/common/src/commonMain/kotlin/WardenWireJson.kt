package at.asitplus.attestation.supreme

import kotlinx.serialization.json.Json

/**
 * [Json] instance for Warden Supreme's wire types ([AttestationChallenge], [AttestationResponse]) exchanged between
 * client and verifier.
 *
 * It ignores unknown keys, so that fields added to these types later do not break clients (or servers) built before
 * they were introduced. Strict decoding is what made `AttestationResponse.info` a breaking change for older clients.
 *
 * Internal on purpose: integrators use [AttestationChallenge.toJsonString], [AttestationResponse.toJsonString] and their
 * `fromJsonString` counterparts (or the Ktor and Spring integrations), so there is no format to install or forget.
 */
internal val wardenWireJson: Json = Json { ignoreUnknownKeys = true }
