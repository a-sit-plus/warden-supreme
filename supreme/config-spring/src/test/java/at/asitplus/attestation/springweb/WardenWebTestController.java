package at.asitplus.attestation.springweb;

import at.asitplus.attestation.supreme.AttestationChallenge;
import at.asitplus.attestation.supreme.WardenSpring;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.concurrent.CompletableFuture;

import static at.asitplus.attestation.supreme.WardenSpring.respondAttestation;

/**
 * Plain Java controller, as integrators would write it.
 */
@RestController
public class WardenWebTestController {

    @GetMapping("/challenge")
    public ResponseEntity<String> challenge() {
        return respondAttestation(WardenWebFixtures.getChallenge());
    }

    @GetMapping("/challenge-async")
    public CompletableFuture<ResponseEntity<String>> challengeAsync() {
        return CompletableFuture.supplyAsync(WardenWebFixtures::getChallenge).thenApply(WardenSpring::respondAttestation);
    }

    @GetMapping("/failure")
    public ResponseEntity<String> failure() {
        return respondAttestation(WardenWebFixtures.getFailure());
    }

    /** What integrators must not do: hand the object to Spring's converters. */
    @GetMapping("/challenge-object")
    public AttestationChallenge challengeObject() {
        return WardenWebFixtures.getChallenge();
    }

    @GetMapping("/other")
    public Map<String, Object> other() {
        return Map.of("unrelated", 1);
    }
}
