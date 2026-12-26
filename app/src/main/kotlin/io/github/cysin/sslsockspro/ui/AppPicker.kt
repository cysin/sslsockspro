package io.github.cysin.sslsockspro.ui

import android.Manifest
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Process
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.Locale

private class AppEntry(val packageName: String, val label: String, val icon: ImageBitmap?, val isSystem: Boolean)

private val PINNED_COMPANIONS = setOf(
    "com.android.providers.downloads",
    "com.google.android.gms",
    "com.google.android.gsf",
    "com.android.vending",
)

/** Chooses the apps routed through the VPN. Apps load off the main thread. */
@Composable
internal fun AppPicker(selected: List<String>, onChange: (List<String>) -> Unit, onDismiss: () -> Unit) {
    val context = LocalContext.current
    val apps by produceState<List<AppEntry>?>(null) {
        value = withContext(Dispatchers.IO) {
            val manager = context.packageManager
            val launcherNames = manager.queryIntentActivities(
                Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER),
                PackageManager.ResolveInfoFlags.of(0),
            ).map { it.activityInfo.packageName }.toSet()
            val installed = runCatching {
                manager.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
            }.getOrDefault(emptyList())
            if (installed.isNotEmpty()) {
                installed.filter { ai ->
                    ai.packageName != context.packageName &&
                        (ai.uid >= Process.FIRST_APPLICATION_UID || ai.packageName in PINNED_COMPANIONS ||
                            manager.checkPermission(Manifest.permission.INTERNET, ai.packageName) == PackageManager.PERMISSION_GRANTED)
                }.distinctBy { it.packageName }.map { ai ->
                    val systemOnly = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                        (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0 &&
                        ai.packageName !in launcherNames
                    val icon = runCatching { manager.getApplicationIcon(ai).toBitmap(96, 96).asImageBitmap() }.getOrNull()
                    AppEntry(ai.packageName, manager.getApplicationLabel(ai).toString(), icon, isSystem = systemOnly)
                }
            } else {
                launcherNames.filter { it != context.packageName }.mapNotNull { pkg ->
                    runCatching {
                        val ai = manager.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0))
                        val icon = runCatching { manager.getApplicationIcon(ai).toBitmap(96, 96).asImageBitmap() }.getOrNull()
                        AppEntry(pkg, manager.getApplicationLabel(ai).toString(), icon, isSystem = false)
                    }.getOrNull()
                }
            }
        }
    }
    var query by remember { mutableStateOf("") }
    var showSystem by remember { mutableStateOf(false) }
    var manual by remember { mutableStateOf("") }
    var manualError by remember { mutableStateOf<String?>(null) }
    val chosen = selected.toSet()
    AlertDialog(onDismissRequest = onDismiss, title = { Text("Choose VPN coverage") }, text = {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                TextButton(onClick = { onChange(emptyList()); onDismiss() }) { Text("Route all apps") }
                FilterChip(selected = showSystem, onClick = { showSystem = !showSystem }, label = { Text("System apps") })
            }
            if (selected.isNotEmpty() && ("com.android.providers.downloads" !in selected || "com.google.android.gms" !in selected)) {
                Text("Per-app mode: apps using Android DownloadManager or Google Play Services send companion traffic outside the VPN unless those system packages are also selected (recommended in isolated secondary users).",
                    color = MaterialTheme.colorScheme.tertiary, style = MaterialTheme.typography.bodySmall)
            }
            SecureTextField(query, { query = it }, "Search apps", Modifier.fillMaxWidth())
            val list = apps
            if (list == null) Box(Modifier.fillMaxWidth().padding(16.dp), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
            else {
                val known = list.map { it.packageName }.toSet()
                val needle = query.trim().lowercase(Locale.ROOT)
                val choices = (list + chosen.filterNot { it in known }.map { AppEntry(it, "$it (not installed)", null, isSystem = false) })
                    .filter { entry ->
                        (showSystem || !entry.isSystem || entry.packageName in chosen || entry.packageName in PINNED_COMPANIONS) &&
                            (needle.isEmpty() || entry.label.lowercase(Locale.ROOT).contains(needle) || entry.packageName.lowercase(Locale.ROOT).contains(needle))
                    }
                    .sortedWith(
                        compareByDescending<AppEntry> { it.packageName in chosen }
                            .thenByDescending { it.packageName in PINNED_COMPANIONS }
                            .thenBy { it.label.lowercase(Locale.ROOT) }
                            .thenBy { it.packageName }
                    )
                LazyColumn(Modifier.heightIn(max = 360.dp)) {
                    items(choices, key = { it.packageName }) { app ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(app.packageName in chosen, { enabled ->
                                onChange(if (enabled) (selected + app.packageName).distinct() else selected - app.packageName)
                            })
                            app.icon?.let { Image(it, null, Modifier.size(32.dp)) } ?: Spacer(Modifier.size(32.dp))
                            Spacer(Modifier.width(8.dp))
                            Column { Text(app.label); Text(app.packageName, style = MaterialTheme.typography.bodySmall) }
                        }
                    }
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                SecureTextField(manual, { manual = it; manualError = null }, "Add by package name", Modifier.weight(1f))
                TextButton(onClick = {
                    val name = manual.trim()
                    manualError = when {
                        !Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+").matches(name) -> "Enter a package name such as org.example.app"
                        name == context.packageName -> "This app is always covered when it needs to be."
                        else -> null
                    }
                    if (manualError == null) { onChange((selected + name).distinct()); manual = "" }
                }) { Text("Add") }
            }
            manualError?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
        }
    }, confirmButton = { TextButton(onClick = onDismiss) { Text("Done") } })
}
