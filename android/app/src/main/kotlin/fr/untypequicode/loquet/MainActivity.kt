package fr.untypequicode.loquet

import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions

class MainActivity : ComponentActivity() {
    private val home: Home by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            var wanted by rememberSaveable { mutableStateOf<String?>(null) }
            val allow = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
                val id = wanted
                wanted = null
                if (it.resultCode == RESULT_OK && id != null) home.connect(id) else home.say(R.string.refused_vpn)
            }
            val scan = rememberLauncherForActivityResult(ScanContract()) { result ->
                result.contents?.let(home::add)
            }
            val open = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { file ->
                file?.let(home::addFile)
            }
            val context = LocalContext.current
            LoquetTheme {
                Screen(
                    home = home,
                    onScan = {
                        scan.launch(
                            ScanOptions()
                                .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                                .setPrompt("")
                                .setBeepEnabled(false)
                                .setOrientationLocked(false),
                        )
                    },
                    onOpenFile = { open.launch(arrayOf("*/*")) },
                    onConnect = { pc ->
                        // Android demande son accord la première fois.
                        val ask = VpnService.prepare(context)
                        if (ask == null) {
                            home.connect(pc.id)
                        } else {
                            wanted = pc.id
                            allow.launch(ask)
                        }
                    },
                )
            }
        }
    }
}
