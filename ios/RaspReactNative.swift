import Foundation

@objc(RaspReactNative)
class RaspReactNative: RCTEventEmitter {
  private var hasListeners = false

  override static func requiresMainQueueSetup() -> Bool {
    false
  }

  override func supportedEvents() -> [String]! {
    ["threatDetected"]
  }

  override func startObserving() {
    hasListeners = true
  }

  override func stopObserving() {
    hasListeners = false
  }

  @objc(startRasp:)
  func startRasp(_ config: NSDictionary) {
    DispatchQueue.global(qos: .utility).async { [weak self] in
      guard let self = self else { return }

      if JailbreakDetector.isJailbroken() {
        self.emit("privilegedAccess")
      }
      if DebuggerDetector.isDebuggerAttached() {
        self.emit("debug")
      }
      if HookDetector.isHookingDetected() {
        self.emit("hooks")
      }
      if UnofficialStoreDetector.isUnofficialStore() {
        self.emit("unofficialStore")
      }

      if let iosConfig = config["iosConfig"] as? [String: Any],
        let bundleId = iosConfig["appBundleId"] as? String,
        let teamId = iosConfig["appTeamId"] as? String
      {
        let certificateHashes = iosConfig["certificateHashes"] as? [String] ?? []
        if AppIntegrityDetector.isTampered(
          expectedBundleId: bundleId,
          expectedTeamId: teamId,
          expectedCertificateHashes: certificateHashes
        ) {
          self.emit("appIntegrity")
        }
      }
    }
  }

  /**
   * On-demand SPKI pin check against a live TLS connection to `host` — not
   * run as part of `startRasp`. Resolves true/false; rejects (rather than
   * resolving false) on a connection/handshake failure, since that isn't a
   * pin mismatch. Emits `sslPinningFailure` when it resolves false.
   */
  @objc(verifyCertificatePin:pins:resolve:reject:)
  func verifyCertificatePin(
    _ host: String,
    pins: [String],
    resolve: @escaping RCTPromiseResolveBlock,
    reject: @escaping RCTPromiseRejectBlock
  ) {
    SslPinningDetector.fetchLeafSpkiHash(host: host) { [weak self] result in
      switch result {
      case .success(let hash):
        let matched = pins.contains(hash)
        if !matched {
          self?.emit("sslPinningFailure")
        }
        resolve(matched)
      case .failure(let error):
        reject("SSL_PINNING_CHECK_FAILED", "\(error)", error)
      }
    }
  }

  private func emit(_ threatType: String) {
    guard hasListeners else { return }
    sendEvent(withName: "threatDetected", body: threatType)
  }
}
