package fr.untypequicode.loquet

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.SystemClock
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay

/** Les couleurs des icônes de Loquet : le jaune dit que quelque chose est ouvert. */
@Composable
fun LoquetTheme(content: @Composable () -> Unit) {
    val colors = if (isSystemInDarkTheme()) {
        darkColorScheme(
            primary = Color(0xFFFFC23D),
            onPrimary = Color(0xFF1C1C1E),
            background = Color(0xFF161616),
            surface = Color(0xFF161616),
            surfaceContainerHighest = Color(0xFF262628),
        )
    } else {
        lightColorScheme(
            primary = Color(0xFF7A5200),
            onPrimary = Color.White,
            background = Color.White,
            surface = Color.White,
            surfaceContainerHighest = Color(0xFFF4F4F5),
        )
    }
    MaterialTheme(colorScheme = colors, content = content)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun Screen(home: Home, onScan: () -> Unit, onOpenFile: () -> Unit, onConnect: (Pc) -> Unit) {
    val pcs by home.all.collectAsStateWithLifecycle()
    val connected by home.connected.collectAsStateWithLifecycle()
    val busy by home.busy.collectAsStateWithLifecycle()
    val seen by home.seen.collectAsStateWithLifecycle()
    var removing by rememberSaveable { mutableStateOf<String?>(null) }
    val snackbar = remember { SnackbarHostState() }

    val resources = LocalResources.current
    LaunchedEffect(home, resources) {
        home.messages.collect { snackbar.showSnackbar(resources.getString(it.text, it.name)) }
    }

    val current = pcs.find { it.id == connected }
    val owner = LocalLifecycleOwner.current
    LaunchedEffect(current, owner) {
        if (current != null) owner.repeatOnLifecycle(Lifecycle.State.STARTED) { home.follow(current) }
    }

    Scaffold(
        topBar = { TopAppBar(title = { Text(stringResource(R.string.app_name)) }) },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { inside ->
        Column(
            Modifier.padding(inside).fillMaxWidth(),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            LazyColumn(
                Modifier.widthIn(max = 640.dp).fillMaxWidth(),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                if (pcs.isEmpty()) {
                    item {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(
                                stringResource(R.string.no_pcs_title),
                                Modifier.semantics { heading() },
                                style = MaterialTheme.typography.headlineSmall,
                            )
                            Text(stringResource(R.string.no_pcs))
                        }
                    }
                }
                items(pcs, key = Pc::id) { pc ->
                    PcCard(
                        pc = pc,
                        // Le même PC par deux liens, comme une box et un relais.
                        isTwice = pcs.count { it.name == pc.name } > 1,
                        isOn = pc.id == connected,
                        isBusy = pc.id == busy,
                        canChange = busy == null,
                        seen = seen?.takeIf { it.pc == pc.id },
                        onSwitch = { if (it) onConnect(pc) else home.disconnect(pc.id) },
                        onRemove = { removing = pc.id },
                        say = home::say,
                    )
                }
                item {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (pcs.isEmpty()) {
                            Button(onScan, Modifier.fillMaxWidth()) { Text(stringResource(R.string.scan)) }
                        } else {
                            OutlinedButton(onScan, Modifier.fillMaxWidth()) { Text(stringResource(R.string.scan)) }
                        }
                        TextButton(onOpenFile, Modifier.fillMaxWidth()) { Text(stringResource(R.string.open_file)) }
                        Text(
                            stringResource(R.string.one_vpn),
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            }
        }
    }

    pcs.find { it.id == removing }?.let { pc ->
        AlertDialog(
            onDismissRequest = { removing = null },
            title = { Text(stringResource(R.string.remove_title, pc.name)) },
            text = { Text(stringResource(R.string.remove_text)) },
            confirmButton = {
                TextButton({
                    removing = null
                    home.remove(pc.id)
                }) { Text(stringResource(R.string.remove)) }
            },
            dismissButton = { TextButton({ removing = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}

@Composable
private fun PcCard(
    pc: Pc,
    isOn: Boolean,
    isTwice: Boolean,
    isBusy: Boolean,
    canChange: Boolean,
    seen: Home.Seen?,
    onSwitch: (Boolean) -> Unit,
    onRemove: () -> Unit,
    say: (Int, String) -> Unit,
) {
    Card(Modifier.fillMaxWidth()) {
        Row(
            Modifier
                .fillMaxWidth()
                .toggleable(isOn, enabled = canChange, role = Role.Switch, onValueChange = onSwitch)
                .padding(16.dp),
            horizontalArrangement = Arrangement.spacedBy(16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(pc.name, style = MaterialTheme.typography.titleLarge)
                if (isTwice && pc.name != pc.address) Text(pc.address)
                Text(
                    stringResource(
                        when {
                            isBusy && !isOn -> R.string.connecting
                            isOn -> R.string.connected
                            else -> R.string.disconnected
                        },
                    ),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Switch(isOn, onCheckedChange = null, enabled = canChange)
        }
        if (isOn) {
            HorizontalDivider()
            Open(pc, seen, say)
        }
        HorizontalDivider()
        TextButton(onRemove, Modifier.padding(horizontal = 4.dp), enabled = canChange) {
            Text(stringResource(R.string.remove), color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

/** Ce que ce PC ouvre à ce téléphone, avec le temps qui passe. */
@Composable
private fun Open(pc: Pc, seen: Home.Seen?, say: (Int, String) -> Unit) {
    var now by remember { mutableLongStateOf(SystemClock.elapsedRealtime()) }
    LaunchedEffect(seen) {
        while (true) {
            now = SystemClock.elapsedRealtime()
            delay(1000)
        }
    }
    val spent = seen?.let { (now - it.at).coerceAtLeast(0) / 1000 } ?: 0
    val open = seen?.open.orEmpty().filter { it.secondsLeft == null || it.secondsLeft > spent }

    Column(Modifier.fillMaxWidth()) {
        Text(
            stringResource(R.string.open_now),
            Modifier.padding(start = 16.dp, top = 12.dp, end = 16.dp).semantics { heading() },
            color = MaterialTheme.colorScheme.primary,
            style = MaterialTheme.typography.labelLarge,
        )
        val note = when {
            pc.page == null -> stringResource(R.string.no_page, pc.address)
            seen == null -> stringResource(R.string.looking)
            open.isEmpty() -> stringResource(R.string.nothing_open)
            else -> null
        }
        if (note != null) Text(note, Modifier.padding(16.dp))
        for (one in open) Line(one, one.secondsLeft?.minus(spent), say)
    }
}

@Composable
private fun Line(open: Opened, secondsLeft: Long?, say: (Int, String) -> Unit) {
    val context = LocalContext.current
    Row(
        Modifier
            .fillMaxWidth()
            .clickable {
                if (open.url == null) {
                    copy(context, open.address)
                    // Android 13 et la suite le montrent déjà.
                    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) say(R.string.copied, open.address)
                } else {
                    try {
                        context.startActivity(Intent(Intent.ACTION_VIEW, open.url.toUri()))
                    } catch (_: ActivityNotFoundException) {
                        say(R.string.no_browser, "")
                    }
                }
            }
            .heightIn(min = 56.dp)
            .padding(horizontal = 16.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(16.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(open.name, maxLines = 3, overflow = TextOverflow.Ellipsis)
            val detail = when (open.kind) {
                Opened.Kind.Folder -> stringResource(R.string.folder)
                Opened.Kind.File -> stringResource(R.string.file)
                Opened.Kind.Port -> open.address
            }
            val hint = if (open.url == null) " · " + stringResource(R.string.copy_hint) else ""
            Text(
                detail + hint,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        Text(left(secondsLeft), style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
private fun left(seconds: Long?): String {
    if (seconds == null) return stringResource(R.string.no_limit)
    // Comme sur le PC : la minute commencée compte.
    val minutes = (seconds + 59) / 60
    val parts = listOfNotNull(
        (minutes / 1440).takeIf { it > 0 }?.let { stringResource(R.string.days, it) },
        (minutes / 60 % 24).takeIf { it > 0 }?.let { "$it h" },
        (minutes % 60).takeIf { it > 0 }?.let { "$it min" },
    )
    val time = if (seconds < 60) "$seconds s" else parts.joinToString(" ")
    return stringResource(R.string.left, time)
}

private fun copy(context: Context, text: String) {
    val clipboard = context.getSystemService(ClipboardManager::class.java)
    clipboard.setPrimaryClip(ClipData.newPlainText("Loquet", text))
}
