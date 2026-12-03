# rasp-react-native

Runtime Application Self-Protection (RASP) for React Native. Native checks run on-device (Kotlin on Android, Swift on iOS) and report back to JS through a single `threatDetected` event.

## Status

Implemented so far:
- `privilegedAccess` — root (Android) / jailbreak (iOS) detection
- `debug` — attached debugger detection
- `appIntegrity` — repackaging/tamper detection: Android checks the installed package name + signing certificate hash against `androidConfig`; iOS checks the bundle ID + Apple Team ID (via the `application-identifier` entitlement), and optionally the code-signing certificate hash, against `iosConfig`
- `hooks` — hooking framework detection (Frida, Xposed/LSPosed, Substrate/Substitute): scans loaded libraries/images, known package names or classes, known file paths, and probes Frida's default listening ports
- `unofficialStore` — sideload detection: Android checks the install source against Google Play + `androidConfig.supportedAlternativeStores`; iOS checks for an App Store/TestFlight receipt
- `sslPinningFailure` — SSL/public-key pinning, but unlike the checks above this one isn't run automatically by `startRasp`. Call `verifyCertificatePin(host, pins)` explicitly wherever you want it enforced (e.g. right before sending credentials); see [SSL pinning](#ssl-pinning) below.

Everything else in [the full threat list](#planned-threats) is reserved API surface (`ThreatType` already includes them) but not yet wired to a native check — see Roadmap.

## Install

```bash
yarn add rasp-react-native
cd ios && pod install
```

## Usage

```tsx
import { useRasp } from 'rasp-react-native';

function App() {
  useRasp(
    {
      androidConfig: {
        packageName: 'com.avibra.lifex',
        certificateHashes: ['<base64-sha256-of-release-cert>'],
      },
      iosConfig: {
        appBundleId: 'com.avibra.lifex',
        appTeamId: '<APPLE_TEAM_ID>',
        certificateHashes: ['<base64-sha256-of-der-signing-cert>'], // optional, see below
      },
      isProd: true,
    },
    {
      privilegedAccess: () => console.warn('Root/Jailbreak detected'),
      debug: () => console.warn('Debugger attached'),
      started: () => console.log('RASP checks running'),
      initializationError: (message) => console.error('RASP init failed', message),
    }
  );

  return /* ... */;
}
```

Class-component equivalent:

```ts
import { startRasp, removeThreatListeners } from 'rasp-react-native';

startRasp(config, actions);
// ...
removeThreatListeners();
```

## SSL pinning

`verifyCertificatePin(host, pins)` opens a real TLS connection to `host` and compares the leaf certificate's **public key** (SPKI) SHA-256 hash, base64-encoded, against `pins`. It's a public-key pin (not a certificate pin), so it survives certificate renewal as long as the key stays the same.

```ts
import { verifyCertificatePin } from 'rasp-react-native';

const pinned = await verifyCertificatePin('api.avibra.com', [
  '<base64-sha256-of-spki>',
  '<base64-sha256-of-backup-spki>', // e.g. a backup/rotation key
]);

if (!pinned) {
  // also emits `sslPinningFailure` through the same listener startRasp/useRasp registers
}
```

Get a host's current SPKI pin to configure (OpenSSL):

```bash
openssl s_client -connect api.avibra.com:443 -servername api.avibra.com < /dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary \
  | openssl enc -base64
```

Notes:
- This is an on-demand check, not a background scan — nothing calls it unless your code does. It does not intercept or block the app's own network stack (fetch/axios/etc.); it's a separate TLS probe against `host`.
- The promise **rejects** (rather than resolving `false`) on a connection/handshake failure (DNS, timeout, untrusted chain) — that's a network problem, not a pin mismatch, so don't treat a rejection as a detected threat.
- Always configure at least one backup pin (e.g. the next key you plan to rotate to) — pinning a single key with no backup means a future key rotation locks out the app until it's updated.

## iOS certificate hash (appIntegrity)

`iosConfig.certificateHashes` is optional and mirrors Android's `certificateHashes`: when set, `appIntegrity` also fires if none of the app's code-signing certificates (SHA-256 of the DER cert, base64-encoded) match the list. Leave it empty/omitted to check only bundle ID + Team ID.

**Caveats:**
- An App Store (or TestFlight) build is re-signed by Apple, so at runtime the certificate is Apple's distribution certificate, not your original developer certificate. This check is only reliable for ad-hoc/enterprise distribution where your own signing certificate is preserved — don't configure it for an App Store build without first confirming what hash Apple's re-signed binary actually reports.
- This (and the existing Team ID check) call Security framework APIs (`SecTask*`, `SecCode*`/`SecStaticCode*`) whose headers aren't shipped in the iOS SDK — they're redeclared manually in `AppIntegrityDetector.swift`. The Team ID APIs are documented-available on iOS (just missing the header); the Code Signing Services APIs used for the certificate hash have no such documented iOS support, so `certificateHashes` degrades gracefully (skips the check, same as leaving it unconfigured) if they don't work at runtime on-device. Verify this empirically before relying on it in production.

Get the hash of a built `.app`/`.ipa`'s signing certificate:

```bash
codesign -d --extract-certificates YourApp.app   # writes codesign0, codesign1, ... (DER certs)
openssl dgst -sha256 -binary codesign0 | openssl enc -base64
```

`codesign0` is typically the leaf (signing) certificate; inspect the others if you need an intermediate.

## Example app

`example/` is a bare React Native app (generated with the RN CLI) wired to this library's source via a `file:..` dependency, for manual testing on a device/emulator. It shows every detected threat on screen (see `example/App.tsx`).

```bash
# one-time setup
npm install            # build this library's lib/ output (postinstall not wired up — run npm run build too)
npm run build
cd example && npm install

# Android
npm run android

# iOS
cd ios && bundle install && bundle exec pod install && cd ..
npm run ios
```

Metro is configured (`example/metro.config.js`) to watch the parent directory, so edits to `src/` are picked up without re-running `npm run build` — only the native Kotlin/Swift changes need an app rebuild. Rebuild `lib/` (`npm run build` at the repo root) before testing a published/packed version.

Most checks won't fire anything on a stock, unrooted emulator/simulator with an ad-hoc debug build — that's expected. `unofficialStore` is likely to fire, since Metro/debug installs aren't installed through the Play Store or an App Store receipt.

## Planned threats

`simulator`, `deviceBinding`, `secureHardwareNotAvailable`, `systemVPN`, `passcode`, `obfuscationIssues`, `devMode`, `adbEnabled`, `screenshot`, `screenRecording`, `multiInstance`, `timeSpoofing`, `locationSpoofing`, `unsecureWifi`, `automation`, `bootloader`.

## Roadmap

1. ~~Root/Jailbreak + debugger detection~~
2. ~~App integrity / signature (tamper) detection~~
3. ~~Hooking framework detection (Frida, Xposed/LSPosed)~~
4. ~~Unofficial store / sideload detection~~
5. ~~SSL pinning (`verifyCertificatePin`)~~
6. Remaining Android-only and iOS-only checks

## Notes

- Detection is heuristic by nature: each check raises the bar against casual bypass but no single signal (or combination) is airtight against a determined attacker with a hiding module (e.g. Magisk Hide / Shamiko). Treat this as defense-in-depth, not a hard guarantee.
- `startRasp` currently runs checks once, off the main/UI thread, shortly after the native module starts — it does not yet poll continuously.
