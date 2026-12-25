package fr.untypequicode.loquet

import android.app.Application
import android.net.Uri
import android.os.SystemClock
import androidx.annotation.StringRes
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Ce que l'écran montre, gardé quand le téléphone tourne. */
class Home(application: Application) : AndroidViewModel(application) {
    private val pcs = Pcs.get(application)
    val all = pcs.all
    val connected = pcs.connected

    private val changing = MutableStateFlow<String?>(null)

    /** Le PC vers lequel une connexion se fait ou se défait. */
    val busy: StateFlow<String?> = changing

    /** Ce qui est ouvert, et à quel moment ce PC l'a dit. */
    data class Seen(val pc: String, val open: List<Opened>, val at: Long)

    private val latest = MutableStateFlow<Seen?>(null)
    val seen: StateFlow<Seen?> = latest

    data class Message(@StringRes val text: Int, val name: String = "")

    private val said = MutableSharedFlow<Message>(
        extraBufferCapacity = 4,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
    )
    val messages: SharedFlow<Message> = said

    fun say(@StringRes text: Int, name: String = "") {
        said.tryEmit(Message(text, name))
    }

    fun add(text: String) {
        viewModelScope.launch {
            try {
                val pc = withContext(Dispatchers.IO) { Pc.parse(text).also(pcs::add) }
                say(R.string.added, pc.name)
            } catch (error: Pc.Refused) {
                say(
                    when (error.problem) {
                        Pc.Problem.NotAConfig -> R.string.not_a_config
                        Pc.Problem.TakesEverything -> R.string.takes_everything
                    },
                )
            } catch (_: IOException) {
                say(R.string.not_a_config)
            }
        }
    }

    fun addFile(file: Uri) {
        viewModelScope.launch {
            val text = withContext(Dispatchers.IO) {
                try {
                    val resolver = getApplication<Application>().contentResolver
                    resolver.openInputStream(file)?.use { stream ->
                        // Un peu plus que permis suffit à le refuser.
                        val buffer = CharArray(Pc.MAX_LENGTH + 1)
                        val reader = stream.reader()
                        var length = 0
                        while (length < buffer.size) {
                            val count = reader.read(buffer, length, buffer.size - length)
                            if (count < 0) break
                            length += count
                        }
                        String(buffer, 0, length)
                    }
                } catch (_: IOException) {
                    null
                } catch (_: SecurityException) {
                    null
                }
            }
            add(text.orEmpty())
        }
    }

    fun connect(id: String) = change(id) { pc -> pcs.connect(pc) }

    fun disconnect(id: String) = change(id) { pcs.disconnect() }

    fun remove(id: String) = change(id) { pc -> pcs.remove(pc) }

    private fun change(id: String, what: (Pc) -> Unit) {
        val pc = all.value.find { it.id == id } ?: return
        if (!changing.compareAndSet(null, id)) return
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { what(pc) }
                latest.value = null
            } catch (error: CancellationException) {
                throw error
            } catch (_: Pcs.AlreadyHere) {
                say(R.string.already_here)
            } catch (_: Exception) {
                // `GoBackend` en lève de plusieurs sortes : sans réseau, ou sans accord.
                say(R.string.cannot_connect)
            } finally {
                changing.value = null
            }
        }
    }

    /** Tant que l'écran est visible et ce téléphone relié. */
    suspend fun follow(pc: Pc) {
        if (pc.page == null) return
        var failures = 0
        while (true) {
            val open = withContext(Dispatchers.IO) {
                try {
                    Opened.fetch(pc)
                } catch (_: IOException) {
                    null
                }
            }
            // La première réponse peut attendre la liaison : une seule erreur ne dit rien.
            failures = if (open == null) failures + 1 else 0
            if (open != null || failures >= 2) {
                latest.value = Seen(pc.id, open.orEmpty(), SystemClock.elapsedRealtime())
            }
            delay(if (failures in 1..5) 1500 else 5000)
        }
    }
}
