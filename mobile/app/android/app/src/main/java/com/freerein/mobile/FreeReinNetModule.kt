package com.freerein.mobile

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.util.Base64
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.ReadableMap
import com.facebook.react.bridge.WritableMap
import com.facebook.react.modules.websocket.WebSocketModule
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Production Android network bridge (ADR-011, ADR-013, roadmap 8A):
 * - Non-VPN ConnectivityManager network tracking (observes Wi-Fi/cellular even when a VPN is active)
 * - Platform NsdManager mDNS discovery (_freerein._tcp)
 * - Mandatory SPKI TLS pinning for self-signed Relay certificates (no unpinned bypass)
 */
class FreeReinNetModule(private val ctx: ReactApplicationContext) : ReactContextBaseJavaModule(ctx) {

  override fun getName() = "FreeReinNet"

  init {
    installClientBuilderOnce()
  }

  private fun emit(event: String, data: WritableMap) = ctx.emitDeviceEvent(event, data)

  @ReactMethod
  fun copyToClipboard(text: String) {
    val clipboard = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
    clipboard.setPrimaryClip(ClipData.newPlainText("FreeRein", text))
  }

  @ReactMethod
  fun setPins(pins: ReadableMap) {
    PINS.clear()
    val it = pins.keySetIterator()
    while (it.hasNextKey()) {
      val host = it.nextKey()
      pins.getString(host)?.let { p -> if (p.isNotBlank()) PINS[host] = p.trim() }
    }
  }

  private fun installClientBuilderOnce() {
    if (pinningInstalled) return
    pinningInstalled = true
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
    tmf.init(null as KeyStore?)
    val systemTm = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
    val tm = PinningTrustManager(systemTm)
    val ssl = SSLContext.getInstance("TLS").apply { init(null, arrayOf(tm), null) }
    WebSocketModule.setCustomClientBuilder { b ->
      b.sslSocketFactory(ssl.socketFactory, tm)
      b.connectTimeout(5, TimeUnit.SECONDS)
    }
  }

  private class PinningTrustManager(private val system: X509TrustManager) : X509TrustManager {
    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) =
      system.checkClientTrusted(chain, authType)

    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
      try {
        system.checkServerTrusted(chain, authType)
      } catch (e: CertificateException) {
        val leaf = chain.firstOrNull() ?: throw e
        val pin = "sha256/" + Base64.encodeToString(
          MessageDigest.getInstance("SHA-256").digest(leaf.publicKey.encoded),
          Base64.NO_WRAP,
        )
        if (PINS.values.contains(pin)) {
          leaf.checkValidity()
          return
        }
        throw CertificateException("Untrusted certificate and SPKI pin mismatch (got $pin)", e)
      }
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = system.acceptedIssuers
  }

  private val cm get() = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
  private var netCallback: ConnectivityManager.NetworkCallback? = null

  private fun classifyTransport(caps: NetworkCapabilities?): String {
    if (caps == null) return "none"
    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
      return "wifi_or_ethernet"
    }
    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
      return "cellular"
    }
    return "unknown"
  }

  private fun snapshot(transport: String, available: Boolean): WritableMap = Arguments.createMap().apply {
    putBoolean("available", available)
    putString("transport", transport)
  }

  @ReactMethod
  fun getNetworkState(promise: Promise) {
    try {
      val caps = cm.activeNetwork?.let { cm.getNetworkCapabilities(it) }
      val t = classifyTransport(caps)
      promise.resolve(snapshot(t, t != "none"))
    } catch (e: Exception) {
      promise.reject("NET", e)
    }
  }

  @ReactMethod
  fun startNetworkWatch() {
    if (netCallback != null) return
    val known = ConcurrentHashMap<Network, String>()
    val cb = object : ConnectivityManager.NetworkCallback() {
      override fun onAvailable(network: Network) {
        val t = classifyTransport(cm.getNetworkCapabilities(network))
        known[network] = t
        emit("FreeReinNetChange", snapshot(t, true))
      }

      override fun onLost(network: Network) {
        known.remove(network)
        val remaining = known.values.firstOrNull()
        emit("FreeReinNetChange", snapshot(remaining ?: "none", remaining != null))
      }

      override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
        val t = known[network] ?: classifyTransport(cm.getNetworkCapabilities(network))
        emit("FreeReinNetChange", snapshot(t, t != "none"))
      }
    }
    // NetworkRequest.Builder() excludes VPN by default, tracking underlying Wi-Fi / cellular / ethernet.
    val req = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build()
    cm.registerNetworkCallback(req, cb)
    netCallback = cb
  }

  private val nsd get() = ctx.getSystemService(Context.NSD_SERVICE) as NsdManager
  private var discovery: NsdManager.DiscoveryListener? = null
  private val resolveQueue = ArrayDeque<NsdServiceInfo>()
  private var resolving = false
  private val executor = Executors.newSingleThreadExecutor()

  @ReactMethod
  fun startDiscovery(serviceType: String) {
    stopDiscovery()
    val listener = object : NsdManager.DiscoveryListener {
      override fun onDiscoveryStarted(type: String) {}
      override fun onDiscoveryStopped(type: String) {}
      override fun onStartDiscoveryFailed(type: String, code: Int) {}
      override fun onStopDiscoveryFailed(type: String, code: Int) {}
      override fun onServiceFound(info: NsdServiceInfo) = enqueueResolve(info)
      override fun onServiceLost(info: NsdServiceInfo) {}
    }
    discovery = listener
    nsd.discoverServices(serviceType, NsdManager.PROTOCOL_DNS_SD, listener)
  }

  @ReactMethod
  fun stopDiscovery() {
    discovery?.let { runCatching { nsd.stopServiceDiscovery(it) } }
    discovery = null
    synchronized(resolveQueue) {
      resolveQueue.clear()
      resolving = false
    }
  }

  private fun enqueueResolve(info: NsdServiceInfo) {
    synchronized(resolveQueue) {
      resolveQueue.add(info)
      if (resolving) return
      resolving = true
    }
    resolveNext()
  }

  private fun resolveNext() {
    val info = synchronized(resolveQueue) {
      val n = resolveQueue.poll()
      if (n == null) resolving = false
      n
    } ?: return

    if (Build.VERSION.SDK_INT >= 34) {
      val cb = object : NsdManager.ServiceInfoCallback {
        override fun onServiceInfoCallbackRegistrationFailed(code: Int) = resolveNext()
        override fun onServiceUpdated(si: NsdServiceInfo) {
          emitResolved(si, si.hostAddresses.mapNotNull { it.hostAddress })
          runCatching { nsd.unregisterServiceInfoCallback(this) }
        }
        override fun onServiceLost() {}
        override fun onServiceInfoCallbackUnregistered() = resolveNext()
      }
      nsd.registerServiceInfoCallback(info, executor, cb)
    } else {
      @Suppress("DEPRECATION")
      nsd.resolveService(info, object : NsdManager.ResolveListener {
        override fun onResolveFailed(si: NsdServiceInfo, code: Int) = resolveNext()
        override fun onServiceResolved(si: NsdServiceInfo) {
          @Suppress("DEPRECATION")
          emitResolved(si, listOfNotNull(si.host?.hostAddress))
          resolveNext()
        }
      })
    }
  }

  private fun emitResolved(si: NsdServiceInfo, addresses: List<String>) {
    val m = Arguments.createMap().apply {
      putString("name", si.serviceName)
      putInt("port", si.port)
      val arr = Arguments.createArray()
      addresses.forEach { arr.pushString(it.substringBefore('%')) }
      putArray("addresses", arr)
    }
    emit("FreeReinMdnsResolved", m)
  }

  @ReactMethod fun addListener(eventName: String) {}
  @ReactMethod fun removeListeners(count: Double) {}

  override fun invalidate() {
    stopDiscovery()
    netCallback?.let { runCatching { cm.unregisterNetworkCallback(it) } }
    netCallback = null
    executor.shutdown()
    super.invalidate()
  }

  companion object {
    private val PINS = ConcurrentHashMap<String, String>()
    @Volatile private var pinningInstalled = false
  }
}

