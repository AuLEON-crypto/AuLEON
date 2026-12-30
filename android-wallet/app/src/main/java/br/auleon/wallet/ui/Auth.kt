package br.auleon.wallet.ui

import android.content.Context
import android.content.ContextWrapper
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity

/**
 * Fingerprint / face / screen-lock gate. Honest scope: it stops someone who picks up an unlocked phone from sending funds or
 * reading the recovery key; the seed itself is protected by the Keystore key, not by this prompt.
 * BIOMETRIC_WEAK | DEVICE_CREDENTIAL is the combination supported on every API level >= 23 (STRONG | CREDENTIAL is not on API 28-29).
 */
object Auth {
    private const val AUTHENTICATORS = BiometricManager.Authenticators.BIOMETRIC_WEAK or BiometricManager.Authenticators.DEVICE_CREDENTIAL

    /** false when the device has no secure lock screen / biometrics enrolled: the gate cannot be used. */
    fun available(ctx: Context) = BiometricManager.from(ctx).canAuthenticate(AUTHENTICATORS) == BiometricManager.BIOMETRIC_SUCCESS

    fun prompt(activity: FragmentActivity, title: String, subtitle: String?, onOk: () -> Unit, onFail: (String) -> Unit) {
        val cb = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = onOk()
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = onFail(errString.toString())
        }
        val info = BiometricPrompt.PromptInfo.Builder().setTitle(title).apply { if (subtitle != null) setSubtitle(subtitle) }
            .setAllowedAuthenticators(AUTHENTICATORS)          // with DEVICE_CREDENTIAL there must be NO negative button
            .build()
        BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), cb).authenticate(info)
    }
}

tailrec fun Context.findActivity(): FragmentActivity? = when (this) {
    is FragmentActivity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}
