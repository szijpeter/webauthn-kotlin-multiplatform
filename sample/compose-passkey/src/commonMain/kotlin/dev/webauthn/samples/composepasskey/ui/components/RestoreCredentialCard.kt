package dev.webauthn.samples.composepasskey.ui.components

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Backup
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Smartphone
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics

@Composable
internal fun RestoreCredentialCard(
    modifier: Modifier = Modifier,
    available: Boolean,
    verified: Boolean,
    actionsEnabled: Boolean,
    statusMessage: String,
    onCreateRestoreCredential: (Boolean) -> Unit,
    onGetRestoreCredential: () -> Unit,
    onClearRestoreCredential: () -> Unit,
) {
    val canManage = available && actionsEnabled
    DemoCard(modifier) {
        Text(
            "Restore Credentials",
            style = MaterialTheme.typography.titleMedium,
            modifier = Modifier.semantics { heading() },
        )
        Text(
            if (available) {
                "Creating replaces the app’s key. Backup needs a screen lock and backup enabled."
            } else {
                "Restore Credentials are not available on this platform."
            },
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        DemoButton(
            "Create with backup", Icons.Rounded.Backup, { onCreateRestoreCredential(true) },
            modifier = Modifier.fillMaxWidth(), enabled = canManage && verified,
        )
        DemoButton(
            "Device transfer only", Icons.Rounded.Smartphone, { onCreateRestoreCredential(false) },
            modifier = Modifier.fillMaxWidth(), enabled = canManage && verified,
        )
        DemoButton(
            "Test restore key", Icons.Rounded.Key, onGetRestoreCredential,
            modifier = Modifier.fillMaxWidth(), enabled = canManage && verified,
        )
        DemoButton(
            "Clear Restore Key", Icons.Rounded.DeleteOutline, onClearRestoreCredential,
            modifier = Modifier.fillMaxWidth(), enabled = canManage, style = DemoButtonStyle.DESTRUCTIVE,
        )
        Text(statusMessage, style = MaterialTheme.typography.bodySmall)
    }
}
