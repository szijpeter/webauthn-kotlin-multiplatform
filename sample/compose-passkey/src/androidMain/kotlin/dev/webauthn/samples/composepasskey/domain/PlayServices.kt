package dev.webauthn.samples.composepasskey.domain

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build

/** Only rules out known-incompatible devices. The provider still decides eligibility. */
internal fun Context.hasPlayServices(minApi: Int, minVersion: Long): Boolean {
    if (Build.VERSION.SDK_INT < minApi) return false
    return try {
        val gms = packageManager.getPackageInfo("com.google.android.gms", 0)
        gms.applicationInfo?.enabled == true && gms.longVersionCode >= minVersion
    } catch (_: PackageManager.NameNotFoundException) {
        false
    }
}
