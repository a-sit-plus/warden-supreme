package at.asitplus.warden.collector.report

import kotlinx.browser.document
import kotlinx.browser.window
import org.khronos.webgl.ArrayBuffer
import org.khronos.webgl.Int8Array
import org.w3c.dom.Element
import org.w3c.dom.HTMLElement
import org.w3c.dom.asList
import org.w3c.fetch.Response

/** How many keys are fetched at the same time. */
private const val MAX_CONCURRENT_FETCHES = 4

/** The browser's IntersectionObserver (declared here to not depend on a particular DOM API binding). */
private external class IntersectionObserver(callback: (Array<IntersectionObserverEntry>, IntersectionObserver) -> Unit) {
    fun observe(target: Element)
    fun unobserve(target: Element)
}

private external interface IntersectionObserverEntry {
    val isIntersecting: Boolean
    val target: Element
}

/**
 * Fills each report cell `td.key[data-key]` with the label of the attested key in that row's key.der (its
 * SubjectPublicKeyInfo). Keys are fetched lazily, when their row scrolls into view, a few at a time. The browser caches
 * key.der, whose content never changes once written.
 */
fun main() {
    val cells = document.querySelectorAll("td.key[data-key]").asList().filterIsInstance<HTMLElement>()
    if (cells.isEmpty()) return
    val queue = ArrayDeque<HTMLElement>()
    var active = 0

    fun pump() {
        while (active < MAX_CONCURRENT_FETCHES && queue.isNotEmpty()) {
            val cell = queue.removeFirst()
            val url = cell.getAttribute("data-key") ?: continue
            active++
            cell.textContent = "…"
            window.fetch(url)
                .then { response: Response ->
                    if (!response.ok) throw IllegalStateException("HTTP ${response.status}")
                    response.arrayBuffer()
                }
                .then { buffer: ArrayBuffer -> keyLabelForSpki(Int8Array(buffer).unsafeCast<ByteArray>()) }
                .catch { UNKNOWN_KEY_LABEL }
                .then { label: String ->
                    cell.textContent = label
                    active--
                    pump()
                }
        }
    }

    val observer = IntersectionObserver { entries, observer ->
        entries.filter { it.isIntersecting }.forEach { entry ->
            observer.unobserve(entry.target)
            queue.addLast(entry.target as HTMLElement)
        }
        pump()
    }
    cells.forEach { observer.observe(it) }
}
