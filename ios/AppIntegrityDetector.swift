import Foundation
import Security
import CommonCrypto

// MARK: - Undocumented-for-iOS Security framework symbols
//
// `SecTask*` and `SecCode*`/`SecStaticCode*` are exported by iOS's
// Security.framework binary (confirmed via the SDK's Security.tbd) but,
// unlike on macOS, their headers (SecTask.h, SecCode.h, SecStaticCode.h)
// aren't shipped in the iOS SDK, so plain `import Security` can't see them.
// We redeclare the handful of entry points we need via `@_silgen_name` to
// link against the real symbols directly.
//
// `SecTaskCreateFromSelf`/`SecTaskCopyValueForEntitlement` carry an explicit
// `API_AVAILABLE(ios(10.0))` in the (macOS-hosted) header, so they're
// documented-supported on iOS, just missing the convenience header — a
// widely used technique for reading an iOS app's own entitlements/team ID.
//
// `SecStaticCodeCreateWithPath`/`SecCodeCopySigningInformation` (Code
// Signing Services) carry no such annotation; this subsystem may be
// macOS-only in practice despite the symbols existing in the iOS binary.
// `currentSigningCertificateHashes()` below degrades gracefully (returns
// `[]`, which `isTampered` treats as "skip this half of the check") if
// these calls fail at runtime — verify empirically on-device before relying
// on the certificate-hash check in production.

private typealias SecTaskRef = OpaquePointer
private typealias SecStaticCodeRef = OpaquePointer

@_silgen_name("SecTaskCreateFromSelf")
private func SecTaskCreateFromSelf(_ allocator: CFAllocator?) -> SecTaskRef?

@_silgen_name("SecTaskCopyValueForEntitlement")
private func SecTaskCopyValueForEntitlement(
  _ task: SecTaskRef,
  _ entitlement: CFString,
  _ error: UnsafeMutablePointer<Unmanaged<CFError>?>?
) -> CFTypeRef?

@_silgen_name("SecStaticCodeCreateWithPath")
private func SecStaticCodeCreateWithPath(
  _ path: CFURL,
  _ flags: UInt32,
  _ staticCode: UnsafeMutablePointer<SecStaticCodeRef?>
) -> OSStatus

@_silgen_name("SecCodeCopySigningInformation")
private func SecCodeCopySigningInformation(
  _ code: SecStaticCodeRef,
  _ flags: UInt32,
  _ information: UnsafeMutablePointer<CFDictionary?>
) -> OSStatus

/// `OpaquePointer` isn't ARC/CF managed, so handles returned by the two
/// `typealias`-opaque creators above (`SecTaskRef`, `SecStaticCodeRef`) must
/// be released manually — real `CFTypeRef`s (like the `CFDictionary` from
/// `SecCodeCopySigningInformation`) are bridged/managed normally.
private func releaseCFHandle(_ pointer: OpaquePointer?) {
  guard let pointer = pointer else { return }
  Unmanaged<AnyObject>.fromOpaque(UnsafeRawPointer(pointer)).release()
}

/// Flags a repackaged/resigned IPA: the running app's bundle ID, Apple Team
/// ID, or (optionally) code-signing certificate no longer matches what
/// `iosConfig` declares. The team ID is read from the
/// `application-identifier` entitlement (format "TEAMID.bundleId").
enum AppIntegrityDetector {
  static func isTampered(
    expectedBundleId: String,
    expectedTeamId: String,
    expectedCertificateHashes: [String] = []
  ) -> Bool {
    let actualBundleId = Bundle.main.bundleIdentifier
    if actualBundleId != expectedBundleId {
      return true
    }

    guard let actualTeamId = currentTeamId() else {
      // Entitlement unreadable (e.g. ad-hoc/dev edge cases) — don't fail
      // closed on a signal we can't verify.
      return false
    }

    if actualTeamId != expectedTeamId {
      return true
    }

    if expectedCertificateHashes.isEmpty {
      return false
    }

    let actualHashes = currentSigningCertificateHashes()
    if actualHashes.isEmpty {
      // Signing info unreadable — don't fail closed on a signal we can't verify.
      return false
    }

    return actualHashes.allSatisfy { !expectedCertificateHashes.contains($0) }
  }

  private static func currentTeamId() -> String? {
    guard let task = SecTaskCreateFromSelf(nil) else { return nil }
    defer { releaseCFHandle(task) }

    guard
      let appIdentifier = SecTaskCopyValueForEntitlement(
        task, "application-identifier" as CFString, nil
      ) as? String,
      let dotRange = appIdentifier.range(of: ".")
    else {
      return nil
    }

    return String(appIdentifier[..<dotRange.lowerBound])
  }

  /// SHA-256(DER) of each certificate in the app's code signature, base64-encoded.
  private static func currentSigningCertificateHashes() -> [String] {
    var staticCode: SecStaticCodeRef?
    guard
      SecStaticCodeCreateWithPath(Bundle.main.bundleURL as CFURL, 0 /* kSecCSDefaultFlags */, &staticCode)
        == errSecSuccess,
      let code = staticCode
    else {
      return []
    }
    defer { releaseCFHandle(code) }

    var signingInfo: CFDictionary?
    guard
      SecCodeCopySigningInformation(code, 1 << 1 /* kSecCSSigningInformation */, &signingInfo)
        == errSecSuccess,
      let info = signingInfo as? [String: Any],
      let certificates = info["certificates" /* kSecCodeInfoCertificates */] as? [SecCertificate]
    else {
      return []
    }

    return certificates.map { certificate in
      let der = SecCertificateCopyData(certificate) as Data
      return sha256Base64(der)
    }
  }

  private static func sha256Base64(_ data: Data) -> String {
    var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
    data.withUnsafeBytes { buffer in
      _ = CC_SHA256(buffer.baseAddress, CC_LONG(data.count), &digest)
    }
    return Data(digest).base64EncodedString()
  }
}
