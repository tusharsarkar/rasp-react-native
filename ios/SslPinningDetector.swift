import Foundation
import CommonCrypto

enum SslPinningError: Error {
  case invalidHost
  case noServerTrust
  case unsupportedKeyType
}

/// Public-key (SPKI) pinning check: opens a real TLS connection to `host`
/// and hands back the leaf certificate's SHA-256 SPKI hash (base64).
/// Unlike the other detectors here, this isn't a one-shot background scan —
/// it's invoked on demand against a specific host.
final class SslPinningDetector: NSObject, URLSessionDelegate {
  private var completion: ((Result<String, Error>) -> Void)?

  static func fetchLeafSpkiHash(
    host: String,
    completion: @escaping (Result<String, Error>) -> Void
  ) {
    guard let url = URL(string: "https://\(host)/") else {
      completion(.failure(SslPinningError.invalidHost))
      return
    }

    let detector = SslPinningDetector()
    detector.completion = completion

    let session = URLSession(
      configuration: .ephemeral, delegate: detector, delegateQueue: nil
    )
    var request = URLRequest(url: url)
    request.httpMethod = "HEAD"
    request.timeoutInterval = 10

    // We only need the handshake (handled in the delegate callback below),
    // not the response body — the task is left to run to completion/error
    // just to keep the session's delegate reference alive until then.
    let task = session.dataTask(with: request) { _, _, error in
      if let error = error {
        detector.completion?(.failure(error))
        detector.completion = nil
      }
      session.finishTasksAndInvalidate()
    }
    task.resume()
  }

  func urlSession(
    _ session: URLSession,
    didReceive challenge: URLAuthenticationChallenge,
    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
  ) {
    guard
      challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
      let serverTrust = challenge.protectionSpace.serverTrust,
      SecTrustGetCertificateCount(serverTrust) > 0,
      let leafCertificate = SecTrustGetCertificateAtIndex(serverTrust, 0)
    else {
      completion?(.failure(SslPinningError.noServerTrust))
      completion = nil
      completionHandler(.cancelAuthenticationChallenge, nil)
      return
    }

    if let hash = Self.spkiSha256Hash(of: leafCertificate) {
      completion?(.success(hash))
    } else {
      completion?(.failure(SslPinningError.unsupportedKeyType))
    }
    completion = nil

    // The handshake already gave us what we need; don't let the request
    // actually complete.
    completionHandler(.cancelAuthenticationChallenge, nil)
  }

  private static func spkiSha256Hash(of certificate: SecCertificate) -> String? {
    guard
      let publicKey = SecCertificateCopyKey(certificate),
      let keyAttributes = SecKeyCopyAttributes(publicKey) as? [String: Any],
      let keyType = keyAttributes[kSecAttrKeyType as String] as? String,
      let keySizeInBits = keyAttributes[kSecAttrKeySizeInBits as String] as? Int,
      let rawKeyData = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?,
      let asn1Header = spkiHeader(keyType: keyType, keySizeInBits: keySizeInBits)
    else {
      return nil
    }

    var spkiData = Data(asn1Header)
    spkiData.append(rawKeyData)

    var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
    spkiData.withUnsafeBytes { buffer in
      _ = CC_SHA256(buffer.baseAddress, CC_LONG(spkiData.count), &digest)
    }

    return Data(digest).base64EncodedString()
  }

  // `SecKeyCopyExternalRepresentation` returns the raw key, not the full
  // SPKI (SubjectPublicKeyInfo) DER structure hashed for a real pin — these
  // are the fixed ASN.1 headers for the key types/sizes iOS can produce,
  // the same fixed-header technique used by TrustKit/OWASP MSTG SSL-pinning
  // samples.
  private static func spkiHeader(keyType: String, keySizeInBits: Int) -> [UInt8]? {
    switch (keyType, keySizeInBits) {
    case (kSecAttrKeyTypeRSA as String, 2048):
      return [
        0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
        0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00,
      ]
    case (kSecAttrKeyTypeRSA as String, 4096):
      return [
        0x30, 0x82, 0x02, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
        0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x02, 0x0f, 0x00,
      ]
    case (kSecAttrKeyTypeECSECPrimeRandom as String, 256):
      return [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
        0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
        0x42, 0x00,
      ]
    case (kSecAttrKeyTypeECSECPrimeRandom as String, 384):
      return [
        0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
        0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
      ]
    default:
      return nil
    }
  }
}
