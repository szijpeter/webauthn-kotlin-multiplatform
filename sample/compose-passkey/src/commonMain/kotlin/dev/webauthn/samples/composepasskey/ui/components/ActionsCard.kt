package dev.webauthn.samples.composepasskey.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

@Composable
fun ActionsCard(
    actionsEnabled: Boolean,
    showRegister: Boolean = true,
    autoCreateAvailable: Boolean = true,
    onRegister: () -> Unit,
    onAutoCreate: () -> Unit,
    onSignIn: () -> Unit,
) {
    ElevatedCard(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.elevatedCardColors(containerColor = MaterialTheme.colorScheme.surface),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (showRegister) {
                    Button(
                        onClick = onRegister,
                        enabled = actionsEnabled,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Register")
                    }
                }
                FilledTonalButton(
                    onClick = onSignIn,
                    enabled = actionsEnabled,
                    modifier = Modifier.weight(1f),
                ) {
                    Text("Sign In")
                }
            }

            if (showRegister) {
                OutlinedButton(
                    onClick = onAutoCreate,
                    enabled = actionsEnabled && autoCreateAvailable,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(if (autoCreateAvailable) "Sign in with saved password" else "Auto Create (Unavailable)")
                }
                if (autoCreateAvailable) {
                    Text("Use a saved demo password. Your provider may add a passkey after sign-in.")
                }
            }
        }
    }
}
