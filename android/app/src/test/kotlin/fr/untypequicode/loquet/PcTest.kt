package fr.untypequicode.loquet

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class PcTest {
    private val key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

    private fun config(
        header: String = "# Loquet = mon-pc http://10.91.0.2:7070/\n",
        allowed: String = "10.91.0.2/32",
        extra: String = "",
    ) = """
$header[Interface]
PrivateKey = $key
Address = 10.91.0.3/32
$extra
[Peer]
PublicKey = 8wRKHSUnkHMSMYp0ObY0uTXmsjnKSZXvzldchvmGGiY=
AllowedIPs = 10.91.0.1/32
Endpoint = relais.example.org:51877
PersistentKeepalive = 25

[Peer]
PublicKey = QfcdgfMDE1opQGr8hoP24oUF8aBFPMlYv2odI8o0JHo=
AllowedIPs = $allowed
Endpoint = relais.example.org:51877
"""

    private fun problem(text: String) =
        assertThrows(Pc.Refused::class.java) { Pc.parse(text) }.problem

    @Test
    fun `a config from Loquet is understood`() {
        val pc = Pc.parse(config())
        assertEquals("mon-pc", pc.name)
        assertEquals("10.91.0.2", pc.address)
        assertEquals("http://10.91.0.2:7070/", pc.page)
        assertEquals(12, pc.id.length)
        assertEquals(pc.id, Pc.parse(config(header = "")).id)
    }

    /** Le même fichier que ce qu'écrit `loquet phone` : voir `src/bin/loquet/phone.rs`. */
    @Test
    fun `a config reduced from the file of a router is understood`() {
        val pc = Pc.parse(java.io.File("../../src/bin/loquet/phone_file.conf").readText())
        assertEquals("mon-pc", pc.name)
        assertEquals("192.168.27.65", pc.address)
        assertEquals("http://192.168.27.65:7070/", pc.page)
    }

    /** Le même fichier de la box, donné à deux PC : tout est pareil, sauf l'adresse du PC. */
    @Test
    fun `two PCs behind the same router are kept apart`() {
        val text = java.io.File("../../src/bin/loquet/phone_file.conf").readText()
        val other = text.replace("AllowedIPs = 192.168.27.65/32", "AllowedIPs = 192.168.27.67/32")
        assertNotEquals(Pc.parse(text).id, Pc.parse(other).id)
    }

    @Test
    fun `a PC kept under its old name is renamed, and only once`() {
        val folder = java.nio.file.Files.createTempDirectory("pcs").toFile()
        try {
            val pc = Pc.parse(config())
            val old = java.io.File(folder, "0123456789ab.conf").apply { writeText(pc.text) }
            Pcs.rename(old, pc)
            val kept = folder.listFiles().orEmpty().single()
            assertEquals("${pc.id}.conf", kept.name)
            Pcs.rename(kept, pc)
            assertEquals(pc.text, kept.readText())
        } finally {
            folder.deleteRecursively()
        }
    }

    @Test
    fun `without a header, the address is the name`() {
        val pc = Pc.parse(config(header = ""))
        assertEquals("10.91.0.2", pc.name)
        assertNull(pc.page)
        assertNull(Pc.parse(config(header = "# Loquet = mon-pc\n")).page)
    }

    @Test
    fun `a page elsewhere is ignored`() {
        for (page in listOf("http://evil.example/", "http://10.91.0.2@evil.example/", "http://10.91.0.1:7070/")) {
            assertNull(page, Pc.parse(config(header = "# Loquet = pc $page\n")).page)
        }
    }

    @Test
    fun `a config never takes more than a few private addresses`() {
        for (allowed in listOf("0.0.0.0/0", "::/0", "10.0.0.0/8", "10.91.0.2/32, 1.1.1.1/32", "1.1.1.1/32",
            "192.168.1.1/32", "10.91.0.2/32, 10.91.0.9/32", "10.92.0.2/32", "10.91.0.3/32", "fd90::2/128")) {
            assertEquals(allowed, Pc.Problem.TakesEverything, problem(config(allowed = allowed)))
        }
        assertEquals(Pc.Problem.TakesEverything, problem(config(extra = "DNS = 1.1.1.1")))
    }

    @Test
    fun `anything else is refused`() {
        for (text in listOf("", "https://example.org", "loquet1-AAAA", "[Interface]\n", "x".repeat(20_000))) {
            assertEquals(Pc.Problem.NotAConfig, problem(text))
        }
    }

    @Test
    fun `what a PC says is only text and links to itself`() {
        val text = """{"pc":"mon-pc",
            "open":[
              {"service":null,"protocol":"tcp","from":3000,"to":3000,"url":"http://10.91.0.2:3000/","seconds_left":60},
              {"service":"Jeu‮","protocol":"udp","from":1,"to":2,"url":null,"seconds_left":null},
              {"service":"X","protocol":"tcp","from":80,"to":80,"url":"http://evil.example/","seconds_left":1}],
            "shares":[
              {"name":"a.txt","is_folder":false,"url":"http://10.91.0.2:8000/a.txt","seconds_left":5},
              {"name":"b","is_folder":false,"url":"intent://x","seconds_left":5}]}"""
        val (file, site, game, trap) = Opened.parse(text, "10.91.0.2")
        assertEquals(Opened("a.txt", Opened.Kind.File, "http://10.91.0.2:8000/a.txt", "http://10.91.0.2:8000/a.txt", 5), file)
        assertEquals("http://10.91.0.2:3000/", site.url)
        assertEquals("Port 3000", site.name)
        assertEquals(Opened("Jeu�", Opened.Kind.Port, null, "10.91.0.2:1-2", null), game)
        assertNull(trap.url)
        for (wrong in listOf("", "[]", "{}", "[".repeat(200_000), """{"open":[{}],"shares":[]}""")) {
            assertThrows(java.io.IOException::class.java) { Opened.parse(wrong, "10.91.0.2") }
        }
    }
}
