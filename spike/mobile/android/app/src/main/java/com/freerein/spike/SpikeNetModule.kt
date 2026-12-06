package com.freerein.spike

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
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
import java.net.Inet6Address
import java.net.NetworkInterface
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import android.net.NetworkRequest
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Spike native helpers:
 *  - mDNS / DNS-SD discovery with the platform NsdManager (no third-party library)
 *  - SPKI pinning for self-signed Relay certificates (IP-only deployments)
 *  - Read-only network info + change events (Wi-Fi / cellular / VPN)
 *
 * The app never creates a VPN or changes routing. If the user runs Tailscale/WireGuard on the phone,
 * those apps own their VPN interface; we only observe it.
 */
class SpikeNetModule(private val ctx: ReactApplicationContext) : ReactContextBaseJavaModule(ctx) {

  override fun getName() = "SpikeNet"

  init {
    // Install once at startup: 5 s connect timeout (OkHttp default is 10 s) + pin-aware TLS.
    installClientBuilderOnce()
  }

  private fun emit(event: String, data: WritableMap) = ctx.emitDeviceEvent(event, data)

  // ---------------------------------------------------------------- pinning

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

  /**
   * Accepts a chain trusted by the system, OR a leaf whose SPKI hash equals a configured pin.
   * Pinning the public key (not the host) is safe: only the holder of the private key can present it.
   * OkHttp still performs hostname/IP verification against the certificate SAN.
   */
  private class PinningTrustManager(private val system: X509TrustManager) : X509TrustManager {
    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) =
      system.checkClientTrusted(chain, authType)

    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
      try {
        system.checkServerTrusted(chain, authType)
      } catch (e: CertificateException) {
        val leaf = chain.firstOrNull() ?: throw e
        val pin = "sha256/" + Base64.encodeToString(
          MessageDigest.getInstance("SHA-256").digest(leaf.publicKey.encoded), Base64.NO_WRAP)
        if (PINS.values.contains(pin)) {
          leaf.checkValidity()
          return
        }
        throw CertificateException("untrusted certificate and pin mismatch (got $pin)", e)
      }
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = system.acceptedIssuers
  }

  // ---------------------------------------------------------------- network info

  private val cm get() = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
  private var netCallback: ConnectivityManager.NetworkCallback? = null

  private fun describe(caps: NetworkCapabilities?): String {
    if (caps == null) return "none"
    val t = mutableListOf<String>()
    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) t += "wifi"
    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) t += "cellular"
    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) t += "ethernet"
    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) t += "vpn"
    if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) t += "validated"
    return t.joinToString("+").ifEmpty { "other" }
  }

  private fun networkInfo(): WritableMap {
    val m = Arguments.createMap()
    val n = cm.activeNetwork
    m.putString("active", describe(n?.let { cm.getNetworkCapabilities(it) }))
    val ifs = Arguments.createArray()
    NetworkInterface.getNetworkInterfaces()?.toList()?.filter { it.isUp && !it.isLoopback }?.forEach { ni ->
      ni.inetAddresses.toList().forEach { a ->
        val host = a.hostAddress?.substringBefore('%') ?: return@forEach
        val kind = if (a is Inet6Address) (if (a.isLinkLocalAddress) "v6-link" else "v6") else "v4"
        ifs.pushString("${ni.name} $host ($kind)")
      }
    }
    m.putArray("interfaces", ifs)
    return m
  }

  @ReactMethod
  fun getNetworkInfo(promise: Promise) {
    try { promise.resolve(networkInfo()) } catch (e: Exception) { promise.reject("NET", e) }
  }

  @ReactMethod
  fun startNetworkWatch() {
    if (netCallback != null) return
    // Watch the underlying (non-VPN) networks, not the *default* network: when a VPN app is active,
    // the default network is the VPN and does not change when Wi-Fi/cellular change underneath it.
    // (Found in the spike on a phone with a third-party VPN running.)
    val known = java.util.concurrent.ConcurrentHashMap<Network, String>()
    val cb = object : ConnectivityManager.NetworkCallback() {
      override fun onAvailable(network: Network) {
        val d = describe(cm.getNetworkCapabilities(network))
        known[network] = d
        send("available", d)
      }
      override fun onLost(network: Network) = send("lost", known.remove(network) ?: "unknown")
      override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) =
        send("link-changed", known[network] ?: describe(cm.getNetworkCapabilities(network)))
      private fun send(what: String, network: String) {
        val m = networkInfo()
        m.putString("event", what)
        m.putString("network", network)
        emit("SpikeNetChange", m)
      }
    }
    // NetworkRequest.Builder() includes NOT_VPN by default, so this tracks Wi-Fi / cellular / ethernet.
    val req = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build()
    cm.registerNetworkCallback(req, cb)
    netCallback = cb
  }

  // ---------------------------------------------------------------- mDNS (NsdManager)

  private val nsd get() = ctx.getSystemService(Context.NSD_SERVICE) as NsdManager
  private var discovery: NsdManager.DiscoveryListener? = null
  private val resolveQueue = ArrayDeque<NsdServiceInfo>()
  private var resolving = false
  private val executor = Executors.newSingleThreadExecutor()

  private fun nsdEvent(event: String, fill: (WritableMap) -> Unit = {}) {
    val m = Arguments.createMap()
    m.putString("event", event)
    fill(m)
    emit("SpikeNsd", m)
  }

  @ReactMethod
  fun startDiscovery(serviceType: String) {
    stopDiscovery()
    val l = object : NsdManager.DiscoveryListener {
      override fun onDiscoveryStarted(type: String) = nsdEvent("started")
      override fun onDiscoveryStopped(type: String) = nsdEvent("stopped")
      override fun onStartDiscoveryFailed(type: String, code: Int) = nsdEvent("error") { it.putString("detail", "start failed $code") }
      override fun onStopDiscoveryFailed(type: String, code: Int) = nsdEvent("error") { it.putString("detail", "stop failed $code") }
      override fun onServiceFound(info: NsdServiceInfo) {
        nsdEvent("found") { it.putString("name", info.serviceName) }
        enqueueResolve(info)
      }
      override fun onServiceLost(info: NsdServiceInfo) = nsdEvent("lost") { it.putString("name", info.serviceName) }
    }
    discovery = l
    nsd.discoverServices(serviceType, NsdManager.PROTOCOL_DNS_SD, l)
  }

  @ReactMethod
  fun stopDiscovery() {
    discovery?.let { runCatching { nsd.stopServiceDiscovery(it) } }
    discovery = null
    synchronized(resolveQueue) { resolveQueue.clear(); resolving = false }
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
        override fun onServiceInfoCallbackRegistrationFailed(code: Int) {
          nsdEvent("error") { it.putString("detail", "resolve failed $code for ${info.serviceName}") }
          resolveNext()
        }
        override fun onServiceUpdated(si: NsdServiceInfo) {
          resolved(si, si.hostAddresses.mapNotNull { it.hostAddress })
          runCatching { nsd.unregisterServiceInfoCallback(this) }
        }
        override fun onServiceLost() {}
        override fun onServiceInfoCallbackUnregistered() = resolveNext()
      }
      nsd.registerServiceInfoCallback(info, executor, cb)
    } else {
      @Suppress("DEPRECATION")
      nsd.resolveService(info, object : NsdManager.ResolveListener {
        override fun onResolveFailed(si: NsdServiceInfo, code: Int) {
          nsdEvent("error") { it.putString("detail", "resolve failed $code for ${si.serviceName}") }
          resolveNext()
        }
        override fun onServiceResolved(si: NsdServiceInfo) {
          @Suppress("DEPRECATION")
          resolved(si, listOfNotNull(si.host?.hostAddress))
          resolveNext()
        }
      })
    }
  }

  private fun resolved(si: NsdServiceInfo, addresses: List<String>) {
    nsdEvent("resolved") { m ->
      m.putString("name", si.serviceName)
      m.putInt("port", si.port)
      val arr = Arguments.createArray()
      addresses.forEach { arr.pushString(it.substringBefore('%')) }
      m.putArray("addresses", arr)
    }
  }

  // Required by NativeEventEmitter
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
