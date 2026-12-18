import Foundation
// --8<-- [start:swift-import]
import Security
import WardenSupreme
// --8<-- [end:swift-import]

// The Swift examples of the manual (docs/docs/integration/ios.md). They compile with this app, but are never called:
// App Attest needs a real device and a verifier.

private struct AttestKeyExample {
    // --8<-- [start:swift-attest-key]
    let client = IosAttestationClient()
    let alias = "account-signing-key"

    func attestKey() async throws {

        let result = try await client.performAttestation(
            alias: alias,
            challengeEndpoint: URL(string: "https://verifier.example/api/v1/challenge")!
        )

        guard result.successful else {
            print("Attestation rejected: \(result.message)")
            return
        }
    }
    // --8<-- [end:swift-attest-key]

    func useKey() async throws {
        // --8<-- [start:swift-attested-key]
        let privateKey: SecKey = try await client.getAttestedKey(alias: alias)
        let leaf: SecCertificate? = client.getAttestationKeyCertificate(alias: alias)
        let chain: [SecCertificate] = client.getAttestationCertificateChain(alias: alias)
        // --8<-- [end:swift-attested-key]
        _ = (privateKey, leaf, chain)
    }

    func readInfo(result: IosAttestationResult) {
        // --8<-- [start:swift-info]
        if case .string(let deviceId) = result.info["deviceId"] {
            print("Registered as \(deviceId)")
        }
        // --8<-- [end:swift-info]
    }
}

private func pinnedClient() -> IosAttestationClient {
    // --8<-- [start:swift-pinning]
    let client = IosAttestationClient(
        allowCellularAccess: false,
        pins: [
            PinnedCertificate(
                domain: "verifier.example",
                fingerprints: ["sha256/BASE64_SHA256_CERTIFICATE_FINGERPRINT"]
            )
        ]
    )
    // --8<-- [end:swift-pinning]
    return client
}

private struct User {
    let employeeId: String
}

private func attestWithAttributes(
    client: IosAttestationClient,
    alias: String,
    verifierURL: URL,
    currentUser: User
) async throws -> IosAttestationResult {
    // --8<-- [start:swift-attributes]
    let result = try await client.performAttestation(
        alias: alias,
        challengeEndpoint: verifierURL,
        additionalAttributes: { requests in
            requests.map { request -> Primitive? in
                switch (request.name, request.type) {
                case ("employeeId", .string):
                    .string(currentUser.employeeId)
                case ("managedDevice", .boolean):
                    .boolean(true)
                default:
                    nil
                }
            }
        }
    )
    // --8<-- [end:swift-attributes]
    return result
}
