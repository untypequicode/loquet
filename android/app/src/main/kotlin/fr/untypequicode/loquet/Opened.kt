package fr.untypequicode.loquet

import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import org.json.JSONException
import org.json.JSONObject

/** Une ligne de ce qu'un PC ouvre à ce téléphone. */
data class Opened(
    val name: String,
    val kind: Kind,
    /** À ouvrir dans un navigateur, sinon [address] se copie. */
    val url: String?,
    val address: String,
    /** Absent si c'est sans limite. */
    val secondsLeft: Long?,
) {
    enum class Kind { Folder, File, Port }

    companion object {
        private const val MAX_BYTES = 256 * 1024
        private const val MAX_ROWS = 500
        private const val TIMEOUT = 4000

        /** Ce que dit la page de ce PC. Une erreur si elle se tait : rien n'est ouvert. */
        fun fetch(pc: Pc): List<Opened> {
            val url = URI(pc.page!!).resolve("/loquet.json").toURL()
            val connection = url.openConnection() as HttpURLConnection
            try {
                connection.connectTimeout = TIMEOUT
                connection.readTimeout = TIMEOUT
                connection.instanceFollowRedirects = false
                connection.useCaches = false
                if (connection.responseCode != 200) throw IOException("HTTP ${connection.responseCode}")
                val bytes = connection.inputStream.use { it.readNBytesCompat(MAX_BYTES + 1) }
                if (bytes.size > MAX_BYTES) throw IOException("too long")
                return parse(bytes.decodeToString(), pc.address)
            } finally {
                connection.disconnect()
            }
        }

        /** Vient d'une autre machine : une adresse qui ne mène pas à ce PC n'est pas un lien. */
        fun parse(text: String, address: String): List<Opened> = try {
            if (isTooDeep(text)) throw IOException("too deep")
            val whole = JSONObject(text)
            val shares = whole.getJSONArray("shares")
            val open = whole.getJSONArray("open")
            val found = mutableListOf<Opened>()
            for (index in 0 until minOf(shares.length(), MAX_ROWS)) {
                val share = shares.getJSONObject(index)
                val url = safe(share.getString("url"), address) ?: continue
                found += Opened(
                    name = clean(share.getString("name")),
                    kind = if (share.getBoolean("is_folder")) Kind.Folder else Kind.File,
                    url = url,
                    address = url,
                    secondsLeft = share.getLong("seconds_left"),
                )
            }
            for (index in 0 until minOf(open.length(), MAX_ROWS)) {
                val access = open.getJSONObject(index)
                val from = access.getInt("from")
                val to = access.getInt("to")
                val port = if (from == to) "$from" else "$from-$to"
                val host = if (':' in address) "[$address]" else address
                val service = if (access.isNull("service")) null else clean(access.getString("service"))
                val udp = if (access.getString("protocol") == "udp") " (UDP)" else ""
                found += Opened(
                    name = service ?: "Port $port$udp",
                    kind = Kind.Port,
                    url = if (access.isNull("url")) null else safe(access.getString("url"), address),
                    address = "$host:$port",
                    secondsLeft = if (access.isNull("seconds_left")) null else access.getLong("seconds_left"),
                )
            }
            found
        } catch (error: JSONException) {
            throw IOException(error)
        }

        /** La lecture s'appelle elle-même à chaque niveau, et déborderait. */
        private fun isTooDeep(text: String): Boolean {
            var depth = 0
            return text.any {
                if (it == '[' || it == '{') depth++ else if (it == ']' || it == '}') depth--
                // Un nom peut contenir quelques crochets.
                depth > 1000
            }
        }

        private fun safe(url: String, address: String): String? =
            url.takeIf { it.startsWith("http://") || it.startsWith("https://") }
                ?.takeIf { Pc.hostOf(it)?.removeSurrounding("[", "]") == address }

        /** Un nom ne doit pas pouvoir en imiter un autre. */
        private fun clean(name: String): String {
            val shown = name.take(200).map {
                val isHidden = it.isISOControl() || Character.getType(it) == Character.FORMAT.toInt()
                if (isHidden) '�' else it
            }
            return shown.joinToString("")
        }
    }
}

/** `InputStream.readNBytes` n'existe qu'à partir d'Android 13. */
private fun java.io.InputStream.readNBytesCompat(most: Int): ByteArray {
    val whole = java.io.ByteArrayOutputStream()
    val chunk = ByteArray(8192)
    while (whole.size() < most) {
        val length = read(chunk, 0, minOf(chunk.size, most - whole.size()))
        if (length < 0) break
        whole.write(chunk, 0, length)
    }
    return whole.toByteArray()
}
