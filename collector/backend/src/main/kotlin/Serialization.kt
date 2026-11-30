package at.asitplus.warden

import at.asitplus.attestation.supreme.wardenWireJson
import io.ktor.serialization.kotlinx.json.*
import io.ktor.server.application.*
import io.ktor.server.plugins.contentnegotiation.*

fun Application.configureSerialization() {
    install(ContentNegotiation) {
        json(wardenWireJson)
    }
}
