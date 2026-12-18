package at.asitplus.attestation.supreme

import java.io.File
import java.lang.reflect.InvocationTargetException
import java.util.concurrent.TimeUnit

/**
 * Runs the static [method] of [scenarioClass] with fresh globals, so that its mutations cannot leak into other tests
 * and other tests' mutations cannot leak into it.
 *
 * Modelled on Signum's `isolatedScenario` (`signum/internals-test`), with one difference: Signum loads the scenario in
 * a fresh class loader, which isolates library globals such as Signum's `ServiceLoader` registrations. JCA providers
 * (`java.security.Security`) live in `java.base` and are shared by every class loader of a JVM, so a scenario that
 * needs a particular provider set (with or without BouncyCastle or Google's `KeyAttestation` provider) needs its own
 * JVM. This runs the scenario in a fresh JVM with the current test classpath.
 *
 * The scenario must be a static method (`@JvmStatic` in an `object`) taking only `String` parameters. It fails the
 * calling test by throwing; the child's output is included in the resulting [AssertionError].
 */
fun isolatedScenario(scenarioClass: Class<*>, method: String, vararg arguments: String) {
    val java = File(System.getProperty("java.home"), "bin/java").path
    val process = ProcessBuilder(
        java, "-cp", System.getProperty("java.class.path"),
        IsolatedScenarioMain::class.java.name, scenarioClass.name, method, *arguments,
    ).redirectErrorStream(true).start()
    val output = process.inputStream.bufferedReader().readText()
    if (!process.waitFor(5, TimeUnit.MINUTES)) {
        process.destroyForcibly()
        throw AssertionError("Isolated scenario ${scenarioClass.simpleName}.$method timed out\n$output")
    }
    if (process.exitValue() != 0)
        throw AssertionError("Isolated scenario ${scenarioClass.simpleName}.$method failed (exit ${process.exitValue()})\n$output")
}

/** Entry point of the child JVM started by [isolatedScenario]. */
object IsolatedScenarioMain {
    @JvmStatic
    fun main(args: Array<String>) {
        val (className, method) = args
        val arguments = args.drop(2).toTypedArray()
        try {
            Class.forName(className)
                .getMethod(method, *Array(arguments.size) { String::class.java })
                .invoke(null, *arguments)
        } catch (exception: InvocationTargetException) {
            exception.targetException.printStackTrace()
            System.exit(1)
        } catch (exception: Throwable) {
            exception.printStackTrace()
            System.exit(2)
        }
        System.exit(0)
    }
}
