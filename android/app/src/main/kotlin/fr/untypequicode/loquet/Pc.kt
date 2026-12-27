package fr.untypequicode.loquet

import com.wireguard.config.BadConfigException
import com.wireguard.config.Config
import java.net.Inet4Address
import java.net.InetAddress
import java.net.URI
import java.security.MessageDigest

/** Un PC que ce téléphone peut joindre, tel que le donne `loquet relay phone`. */
class Pc(
    /**
     * Le même tant que les clés et les deux adresses ne changent pas. Celle de ce PC compte :
     * derrière une box, la seule clé est celle de la box, commune à tous ses PC.
     */
    val id: String,
    val name: String,
    /** Son adresse sur le lien. */
    val address: String,
    /** Sa page des membres, s'il en a une. */
    val page: String?,
    val config: Config,
    /** Ce qui est gardé, clé comprise. */
    val text: String,
) {
    enum class Problem { NotAConfig, TakesEverything }

    class Refused(val problem: Problem) : Exception()

    companion object {
        /** Une vraie config de Loquet fait quelques centaines d'octets. */
        const val MAX_LENGTH = 16 * 1024

        private val HEADER = Regex("""^# Loquet = ([A-Za-z0-9-]{1,63})(?: (http://\S{1,200}))?$""")

        fun parse(text: String): Pc {
            if (text.length > MAX_LENGTH) throw Refused(Problem.NotAConfig)
            val config = try {
                Config.parse(text.byteInputStream())
            } catch (_: BadConfigException) {
                throw Refused(Problem.NotAConfig)
            }
            val networks = config.peers.flatMap { it.allowedIps }
            if (networks.isEmpty() || config.`interface`.addresses.isEmpty()) {
                throw Refused(Problem.NotAConfig)
            }
            // Un QR code ne doit pas pouvoir détourner le trafic du téléphone : seulement un relais
            // et un PC, dans le même réseau privé que l'adresse donnée ici, et aucun DNS.
            val own = config.`interface`.addresses.map { it.address }
            val isNarrow = own.size == 1 && networks.size <= 2 &&
                networks.all { it.mask == 32 && areNeighbors(it.address, own.single()) }
            if (!isNarrow || config.`interface`.dnsServers.isNotEmpty()) {
                throw Refused(Problem.TakesEverything)
            }

            val header = text.lineSequence().firstNotNullOfOrNull { HEADER.find(it.trim()) }
            // Le relais d'abord, puis le PC.
            val address = networks.last().address.hostAddress.orEmpty()
            val page = header?.groupValues?.get(2)?.takeIf { hostOf(it) == address }
            val keys = config.peers.map { it.publicKey.toBase64() } +
                config.`interface`.addresses.map { it.toString() } + address
            val digest = MessageDigest.getInstance("SHA-256").digest(keys.joinToString().toByteArray())
            return Pc(
                id = digest.take(6).joinToString("") { "%02x".format(it) },
                name = header?.groupValues?.get(1) ?: address,
                address = address,
                page = page,
                config = config,
                text = text,
            )
        }

        /** Comme les adresses que donne un relais : les deux mêmes premiers octets. */
        private fun areNeighbors(a: InetAddress, b: InetAddress): Boolean =
            a is Inet4Address && b is Inet4Address && a != b && a.isSiteLocalAddress &&
                a.address.take(2) == b.address.take(2)

        fun hostOf(url: String): String? = try {
            URI(url).host
        } catch (_: java.net.URISyntaxException) {
            null
        }
    }
}
