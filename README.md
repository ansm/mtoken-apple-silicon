# Sovereign Token Bridge

Independent setup and diagnostics utility for the Longmai mToken CryptoIDA on Apple Silicon. The app installs Longmai’s signed native PKCS#11 library into your user account. Acrobat loads the library directly and handles signing and PIN entry.

## Install and set up

1. Open the Apple Silicon DMG and drag **Sovereign Token Bridge** to **Applications**.
2. Open the app and click **Download driver**. It downloads the ProDigiSign ZIP and extracts Longmai’s FIPS 140-2 module without running the installer. **Import driver…** accepts the same ZIP or the exact signed `libcryptoida_pkcs11_f2.dylib`. [ProDigiSign macOS driver](https://prodigisign.com/utilities/)
3. Connect one CryptoIDA. With Acrobat closed, click **Test token**. The read-only check reports the number of public certificates.
4. Click **Copy module path**. In Acrobat, go to **Preferences → Signatures → Identities & Trusted Certificates → More → PKCS#11 Modules and Tokens → Attach Module**. If the chooser opens, press **⌘⇧G** and paste the copied path. If upgrading from v0.4, detach the old `libSovereignTokenPKCS11.dylib` registration and attach the native module.
5. Open a PDF, choose **Use a certificate → Digitally sign**, and enter your token PIN in Acrobat. You can close the dashboard before signing. [Adobe signing setup](https://helpx.adobe.com/acrobat/desktop/e-sign-documents/learn-about-signatures/setup-certified-signing.html)

The app bundle and diagnostics run natively on Apple Silicon. The downloaded module is Longmai’s universal library and macOS loads its ARM64 slice in native clients. Setup requires no Rosetta, bridge process, background service, developer tools, or Terminal. Keep macOS and Acrobat security settings enabled. An ad-hoc development DMG may be blocked by Gatekeeper when downloaded.

## Security and compatibility

- The selected library is `libcryptoida_pkcs11_f2.dylib`, verified by SHA-256 and Longmai’s Developer ID. The downloaded ZIP is hash-pinned before extraction. Vendor binaries are obtained at setup and are excluded from this repository and DMG.
- The dashboard supports the tested Longmai mToken CryptoIDA (`055c:0223`). The ARM64 diagnostic reads public certificate objects without logging in, signing, or changing token data.
- The stable module path is `~/Library/Application Support/Sovereign Token Bridge/Native Driver/libcryptoida_pkcs11_f2.dylib`. Acrobat connects directly to the driver at this path.
- See [the test checklist](TEST_PLAN.md) for the verified scope. The previous bridge implementation is preserved under the v0.4.0 Git tag.

## Build from source

Use Xcode Command Line Tools on an Apple Silicon Mac and run `packaging/build-macos.sh` from the repository. It builds the ARM64 dashboard and diagnostic probe and writes the DMG and checksum to `dist/`.

GitHub Actions builds development artifacts on pushes to `main` and on pull requests. A version tag matching `CFBundleShortVersionString` in `packaging/Info.plist` publishes a beta DMG after the build and checksum verification pass. [Build workflow](https://github.com/ansm/mtoken-apple-silicon/actions/workflows/build.yml)

## Optional Apple-notarized builds

Maintainers who have a Developer ID Application signing identity and access
to Apple's notarization service can produce a notarized DMG through the
separate **Build signed and notarized installer** workflow. Configure a GitHub
environment named `release` with the following secrets. [Apple notarization guide](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution/)

| Secret | Meaning |
|---|---|
| APPLE_CERTIFICATE_BASE64 | Base64-encoded Developer ID Application PKCS#12 containing certificate and private key |
| APPLE_CERTIFICATE_PASSWORD | Password for the PKCS#12 |
| APPLE_SIGN_IDENTITY | Exact Developer ID Application signing identity |
| APPLE_ID | Apple ID for notarization |
| APPLE_TEAM_ID | Apple Developer team ID |
| APPLE_APP_PASSWORD | App-specific password for notarization |

Run **Actions → Build signed and notarized installer → Run workflow** from a
reviewed branch. It imports the credentials into a temporary runner keychain,
signs nested code and the app, creates the DMG, submits it for notarization,
staples and validates the ticket, and outputs the notarized artifact and
checksum for a maintainer to test on a clean Apple Silicon Mac and publish
manually.

## Uninstall

Detach the module in Acrobat, quit the app, and move it to Trash. To remove the imported native driver, move the `Native Driver` folder in the Application Support path above to Trash. If upgrading from v0.4, you can also remove its old login item through macOS System Settings.
