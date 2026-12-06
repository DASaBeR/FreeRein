package com.freerein.mobile

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Android Keystore AES-256-GCM wrapping storage for device identity seed and paired PC records (roadmap 8A).
 * The wrapping key lives in AndroidKeyStore (non-exportable, TEE/StrongBox backed when available).
 */
class FreeReinKeystoreModule(private val ctx: ReactApplicationContext) : ReactContextBaseJavaModule(ctx) {

  override fun getName() = "FreeReinKeystore"

  private val prefs by lazy { ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE) }

  private fun getOrCreateMasterKey(): SecretKey {
    val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

    val spec = KeyGenParameterSpec.Builder(
      KEY_ALIAS,
      KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
    )
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256)
      .build()

    return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE).run {
      init(spec)
      generateKey()
    }
  }

  private fun encryptBytes(plain: ByteArray): String {
    val cipher = Cipher.getInstance(TRANSFORMATION)
    cipher.init(Cipher.ENCRYPT_MODE, getOrCreateMasterKey())
    val iv = cipher.iv
    val ct = cipher.doFinal(plain)
    val blob = ByteArray(1 + iv.size + ct.size)
    blob[0] = iv.size.toByte()
    System.arraycopy(iv, 0, blob, 1, iv.size)
    System.arraycopy(ct, 0, blob, 1 + iv.size, ct.size)
    return Base64.encodeToString(blob, Base64.NO_WRAP)
  }

  private fun decryptBytes(encoded: String): ByteArray {
    val blob = Base64.decode(encoded, Base64.NO_WRAP)
    val ivLen = blob[0].toInt() and 0xFF
    val iv = blob.copyOfRange(1, 1 + ivLen)
    val ct = blob.copyOfRange(1 + ivLen, blob.size)
    val cipher = Cipher.getInstance(TRANSFORMATION)
    cipher.init(Cipher.DECRYPT_MODE, getOrCreateMasterKey(), GCMParameterSpec(128, iv))
    return cipher.doFinal(ct)
  }

  @ReactMethod
  fun loadOrCreateIdentitySeed(promise: Promise) {
    try {
      val existing = prefs.getString(KEY_IDENTITY_SEED, null)
      if (existing != null) {
        val raw = decryptBytes(existing)
        promise.resolve(Base64.encodeToString(raw, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP))
        return
      }
      val seed = ByteArray(64)
      SecureRandom().nextBytes(seed)
      prefs.edit().putString(KEY_IDENTITY_SEED, encryptBytes(seed)).apply()
      promise.resolve(Base64.encodeToString(seed, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP))
    } catch (e: Exception) {
      promise.reject("KEYSTORE", e)
    }
  }

  @ReactMethod
  fun saveEncryptedJson(key: String, json: String, promise: Promise) {
    try {
      prefs.edit().putString("data_$key", encryptBytes(json.toByteArray(Charsets.UTF_8))).apply()
      promise.resolve(true)
    } catch (e: Exception) {
      promise.reject("KEYSTORE", e)
    }
  }

  @ReactMethod
  fun loadEncryptedJson(key: String, promise: Promise) {
    try {
      val stored = prefs.getString("data_$key", null)
      if (stored == null) {
        promise.resolve(null)
      } else {
        promise.resolve(String(decryptBytes(stored), Charsets.UTF_8))
      }
    } catch (e: Exception) {
      promise.reject("KEYSTORE", e)
    }
  }

  companion object {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "freerein_master_wrap_v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val PREFS_NAME = "freerein_keystore_prefs"
    private const val KEY_IDENTITY_SEED = "identity_seed_v1"
  }
}

