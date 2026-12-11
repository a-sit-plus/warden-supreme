package at.asitplus.attestation.android

import io.ktor.client.engine.HttpClientEngineConfig
import io.ktor.client.engine.HttpClientEngineFactory
import io.ktor.client.engine.darwin.Darwin

internal actual fun defaultHttpEngineFactory(): HttpClientEngineFactory<HttpClientEngineConfig> = Darwin
