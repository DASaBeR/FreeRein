package com.freerein.mobile

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.UiThreadUtil

/**
 * Android BiometricPrompt / device credential unlock bridge for Mobile BiometricGuard
 * (per-session default, opt-in per-permission approval per product decision 2026-12-06).
 */
class FreeReinBiometricModule(private val ctx: ReactApplicationContext) : ReactContextBaseJavaModule(ctx) {

  override fun getName() = "FreeReinBiometric"

  @ReactMethod
  fun authenticate(title: String, subtitle: String, promise: Promise) {
    val activity = ctx.currentActivity as? FragmentActivity
    if (activity == null) {
      promise.reject("NO_ACTIVITY", "No active FragmentActivity for biometric prompt")
      return
    }

    UiThreadUtil.runOnUiThread {
      val executor = ContextCompat.getMainExecutor(activity)
      val callback = object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
          promise.resolve(true)
        }

        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
          promise.resolve(false)
        }

        override fun onAuthenticationFailed() {
          // User may retry until system cancels or succeeds.
        }
      }

      val promptInfo = BiometricPrompt.PromptInfo.Builder()
        .setTitle(title)
        .setSubtitle(subtitle)
        .setAllowedAuthenticators(
          BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL,
        )
        .build()

      BiometricPrompt(activity, executor, callback).authenticate(promptInfo)
    }
  }
}

