package fr.untypequicode.loquet

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.util.AtomicFile
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import java.io.File
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/** Les PC de ce téléphone, et celui auquel il est relié. Un seul pour toute l'application. */
class Pcs private constructor(context: Context) {
    // Hors des sauvegardes, et lisible par cette application seule.
    private val folder = File(context.noBackupFilesDir, "pcs").apply { mkdirs() }
    private val backend = GoBackend(context)
    private val networks = context.getSystemService(ConnectivityManager::class.java)
    private val tunnels = mutableMapOf<String, Link>()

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
                Pc.parse(AtomicFile(file).readFully().decodeToString())
            } catch (_: Pc.Refused) {
                null
            } catch (_: java.io.IOException) {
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
        } catch (error: java.io.IOException) {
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
        backend.setState(tunnels.getOrPut(pc.id) { Link(pc.id) }, Tunnel.State.UP, pc.config)
    }

    @Synchronized
    fun disconnect() {
        val link = tunnels[current.value ?: return] ?: return
        backend.setState(link, Tunnel.State.DOWN, null)
    }

    companion object {
        @Volatile
        private var only: Pcs? = null

        fun get(context: Context): Pcs = only ?: synchronized(this) {
            only ?: Pcs(context.applicationContext).also { only = it }
        }
    }
}
