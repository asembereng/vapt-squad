# Stack: Flutter / Android (and native mobile)

Detected by `pubspec.yaml`, `android/app/build.gradle`, `AndroidManifest.xml`, `ios/Runner`.

## Tools
`flutter analyze`; MobSF (static/dynamic); jadx, apktool; reFlutter/blutter for Flutter snapshots; Frida/objection; adb; an emulator and a rooted test device; Burp with a user CA (and pinning bypass to test whether pinning exists).

## Mandatory coverage (OWASP MASVS 2.x)
- [ ] MASVS-STORAGE: no secrets or sensitive data in shared preferences, logs, backups (`allowBackup=false` or encrypted backup rules), screenshots (`FLAG_SECURE` on sensitive screens)
- [ ] MASVS-CRYPTO: keys in Android Keystore/StrongBox (iOS Keychain/Secure Enclave), not in Dart code or assets; local database key derivation
- [ ] MASVS-AUTH: server decides; biometric/local auth only unlocks a server-issued credential
- [ ] MASVS-NETWORK: TLS only, certificate pinning where the threat model needs it, no `badCertificateCallback` returning true
- [ ] MASVS-PLATFORM: exported activities/receivers/providers, deep links, WebView settings (`setJavaScriptEnabled`, file access), intent redirection
- [ ] MASVS-CODE: debuggable off, minimum SDK, dependency CVEs, no test endpoints in release
- [ ] MASVS-RESILIENCE: root/emulator/tamper detection and Play Integrity or App Attest **verified on the server**, not just in the app
- [ ] Offline queue: tampering, replay, ordering, clock manipulation
- [ ] Device management (MDM): console exposure, enrolment-token reuse, app-push path, kiosk escape, remote wipe
- [ ] Release signing key custody

## Common flaws and fixes
- **Integrity check only on the client** → send the Play Integrity token with each sensitive request; verify it server-side (package name, certificate digest, device verdict, nonce bound to the request) and refuse on failure.
- **API key or signing secret in Dart code** → assume anything in the APK is public; move to per-device credentials issued at enrolment (keypair generated in Keystore, CSR signed by the server).
- **`badCertificateCallback = (_, __, ___) => true`** in release builds → remove; gate any dev override behind `kDebugMode` and a build flavour.
- **Exported component without permission** → `android:exported="false"` or a signature-level permission.
- **Device clock trusted** → server assigns authoritative timestamps; device time kept only as a claim.
