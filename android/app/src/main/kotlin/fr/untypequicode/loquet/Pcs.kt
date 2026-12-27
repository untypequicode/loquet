package fr.untypequicode.loquet

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.SystemClock
import android.util.AtomicFile
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import java.io.File
import java.io.IOException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/** Les PC de ce téléphone, et celui auquel il est relié. Un seul pour toute l'application. */
class Pcs private constructor(context: Context) {
    // Hors des sauvegardes, et lisible par cette application seule.
    private val folder = File(context.noBackupFilesDir, "pcs").apply { mkdirs() }
    private val backend = GoBackend(context)
    private val networks = context.getSystemService(ConnectivityManager::class.java)
    private val tunnels = mutableMapOf<String, Link>()

    /** Le moment du dernier arrêt. */
    private var stopped = -SETTLE

    private val known = MutableStateFlow(load())
    val all: StateFlow<List<Pc>> = known

    private val current = MutableStateFlow<String?>(null)

    /** Celui auquel ce téléphone est relié. */
    val connected: StateFlow<String?> = current

    private inner class Link(val id: String) : Tunnel {
        // Android en refuse de plus longs.
        override fun getName() = id

        override fun onStateChange(newState: Tunnel.State) {
            if (newState == Tunnel.State.UP) {
                current.value = id
            } else {
                current.compareAndSet(id, null)
            }
        }
    }

    private fun load(): List<Pc> {
        val files = folder.listFiles { file -> file.extension == "conf" }.orEmpty()
        return files.mapNotNull { file ->
            try {
                Pc.parse(AtomicFile(file).readFully().decodeToString()).also { rename(file, it) }
            } catch (_: Pc.Refused) {
                null
            } catch (_: IOException) {
                null
            }
        }.sortedBy { it.name.lowercase() }
    }

    private fun file(id: String) = File(folder, "$id.conf")

    /** Un PC déjà connu, avec la même adresse ici, est remplacé. */
    @Synchronized
    fun add(pc: Pc) {
        if (current.value == pc.id) disconnect()
        val file = AtomicFile(file(pc.id))
        val stream = file.startWrite()
        try {
            stream.write(pc.text.toByteArray())
            file.finishWrite(stream)
        } catch (error: IOException) {
            file.failWrite(stream)
            throw error
        }
        known.value = load()
    }

    @Synchronized
    fun remove(pc: Pc) {
        if (current.value == pc.id) disconnect()
        AtomicFile(file(pc.id)).delete()
        known.value = load()
    }

    /** Une adresse de ce PC est aussi celle d'une machine du réseau où est ce téléphone. */
    class AlreadyHere : Exception()

    /** Le Wi-Fi d'ici ne doit pas être détourné vers ce PC. Pas les VPN : celui-ci les remplace. */
    @Suppress("DEPRECATION")
    private fun isHere(pc: Pc): Boolean {
        val targets = pc.config.peers.flatMap { it.allowedIps }.map { it.address }
        val local = networks.allNetworks.filter {
            networks.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false
        }
        val routes = local.flatMap { networks.getLinkProperties(it)?.routes.orEmpty() }
        return routes.any { route -> !route.isDefaultRoute && targets.any(route::matches) }
    }

    /** `VpnService.prepare` doit déjà avoir été accepté. */
    @Synchronized
    fun connect(pc: Pc) {
        if (isHere(pc)) throw AlreadyHere()
        disconnect()
        val link = tunnels.getOrPut(pc.id) { Link(pc.id) }
        // Android arrête le service du lien précédent un peu après, et la bibliothèque ferme
        // alors le lien du moment, donc celui-ci. Il faut attendre, puis vérifier qu'il tient.
        val isSoon = SystemClock.elapsedRealtime() - stopped < SETTLE
        if (isSoon) Thread.sleep(STEP)
        repeat(TRIES) {
            backend.setState(link, Tunnel.State.UP, pc.config)
            if (!isSoon || holds(link)) return
        }
        throw IOException("the tunnel does not hold")
    }

    private fun holds(link: Link): Boolean {
        val until = SystemClock.elapsedRealtime() + HOLD
        while (SystemClock.elapsedRealtime() < until) {
            Thread.sleep(STEP)
            if (backend.getState(link) != Tunnel.State.UP) return false
        }
        return true
    }

    @Synchronized
    fun disconnect() {
        val link = tunnels[current.value ?: return] ?: return
        backend.setState(link, Tunnel.State.DOWN, null)
        stopped = SystemClock.elapsedRealtime()
    }

    companion object {
        private const val SETTLE = 5000L
        private const val HOLD = 800L
        private const val STEP = 200L
        private const val TRIES = 3

        /**
         * Jusqu'à 0.1.2, l'adresse du PC ne comptait pas dans `id`. Sous l'ancien nom, « Retirer »
         * laisserait la clé sur le téléphone.
         */
        internal fun rename(file: File, pc: Pc) {
            val expected = File(file.parentFile, "${pc.id}.conf")
            if (file != expected) file.renameTo(expected)
        }

        @Volatile
        private var only: Pcs? = null

        fun get(context: Context): Pcs = only ?: synchronized(this) {
            only ?: Pcs(context.applicationContext).also { only = it }
        }
    }
}
