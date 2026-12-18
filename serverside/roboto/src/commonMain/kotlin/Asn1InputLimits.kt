package at.asitplus.attestation

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1EncapsulatingOctetString
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.Asn1Structure
import at.asitplus.awesn1.encoding.parse

/**
 * Limits for DER from clients, checked before it is decoded into certificates or CSRs.
 *
 * Decoding builds sets and maps of the decoded values, and the hashes of those values are under the sender's control.
 * Each colliding member of such a collection costs one comparison with every earlier one, so a single `SET OF` of a
 * few thousand crafted members can cost seconds of CPU. Libraries keep fixing such places; this check bounds every
 * collection before any of them runs. Genuine attestation proofs and certificates have a few dozen children in a
 * constructed element at most.
 */
object Asn1InputLimits {

    /** The most children a constructed element, or an OCTET STRING that encapsulates DER, may have. */
    const val MAX_CHILDREN = 128

    /**
     * Parses [der] into raw TLV elements, in linear time and without recursion, and checks that no constructed
     * element and no OCTET STRING that encapsulates DER holds more than [MAX_CHILDREN] children.
     *
     * @throws Asn1Exception if [der] is not a single DER element, or if an element has too many children
     */
    @Throws(Asn1Exception::class)
    fun requireWithinLimits(der: ByteArray) {
        val pending = ArrayDeque<Asn1Element>()
        pending.add(Asn1Element.parse(der))
        while (pending.isNotEmpty()) {
            val element = pending.removeLast()
            val children = when (element) {
                is Asn1Structure -> element.children
                is Asn1EncapsulatingOctetString -> element.children
                else -> continue
            }
            if (children.size > MAX_CHILDREN) throw Asn1Exception(
                "An element with tag ${element.tag} holds ${children.size} children, more than $MAX_CHILDREN"
            )
            pending.addAll(children)
        }
    }
}
