package com.raspreactnative

import android.os.Build
import android.util.Base64
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Public-key (SPKI) pinning check: opens a real TLS connection to `host`,
 * hashes the leaf certificate's SubjectPublicKeyInfo (SHA-256, base64) and
 * compares it against the caller-supplied pin set. Unlike the other
 * detectors here, this isn't a one-shot background scan — it's invoked on
 * demand (`verifyCertificatePin`) against a specific host.
 */
object SslPinningDetector {
  private const val TLS_PORT = 443
  private const val HANDSHAKE_TIMEOUT_MS = 10_000

  fun isPinMatched(host: String, pins: List<String>): Boolean {
    return pins.contains(fetchLeafSpkiHash(host))
  }

  private fun fetchLeafSpkiHash(host: String): String {
    val plainSocket = Socket()
    plainSocket.connect(InetSocketAddress(host, TLS_PORT), HANDSHAKE_TIMEOUT_MS)

    // Wrapping the already-connected plain socket (rather than letting the
    // factory connect directly) and passing `host` explicitly is what makes
    // SNI and hostname verification use the intended hostname.
    val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
    (factory.createSocket(plainSocket, host, TLS_PORT, true) as SSLSocket).use { socket ->
      socket.soTimeout = HANDSHAKE_TIMEOUT_MS

      // Raw SSLSocket only validates the cert chain against trusted CAs by
      // default — it does NOT check the hostname against the cert's
      // CN/SAN unless told to. API 24+ only; on 23 we fall back to
      // trust-chain validation plus the pin comparison below.
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
        val sslParameters = socket.sslParameters
        sslParameters.endpointIdentificationAlgorithm = "HTTPS"
        socket.sslParameters = sslParameters
      }

      socket.startHandshake()

      val leafCertificate = socket.session.peerCertificates.first()
      val spkiDer = leafCertificate.publicKey.encoded
      val digest = MessageDigest.getInstance("SHA-256").digest(spkiDer)
      return Base64.encodeToString(digest, Base64.NO_WRAP)
    }
  }
}
