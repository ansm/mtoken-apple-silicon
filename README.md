# Sovereign Token Bridge

Independent setup and diagnostics utility for the Longmai mToken CryptoIDA on Apple Silicon. The app installs Longmai’s signed native PKCS#11 library into your user account. It lists connected tokens and public certificates and can sign PDFs locally.

## Install and set up

1. Open the Apple Silicon DMG and drag **Sovereign Token Bridge** to **Applications**.
2. Open the app and click **Download driver**. It downloads the ProDigiSign ZIP and extracts Longmai’s FIPS 140-2 module without running the installer. **Import driver…** accepts the same ZIP or the exact signed `libcryptoida_pkcs11_f2.dylib`. [ProDigiSign macOS driver](https://prodigisign.com/utilities/)
3. Plug in your tokens. Select a token in the sidebar to see the device information and public certificates reported by the driver. The app displays PIN status flags and public memory when available. PKCS#11 does not provide an exact retries-left count.
4. Select a certificate and choose **Sign PDF…**. Open an unencrypted PDF. Choose an existing unsigned signature field or click a page to place a signature. Enter the token PIN in the app and save a signed copy.

For Acrobat, use **Acrobat → Copy module path** in the toolbar. Attach that module under **Acrobat → Preferences → Signatures → Identities & Trusted Certificates → More → PKCS#11 Modules and Tokens**. When upgrading from v0.4, detach the old `libSovereignTokenPKCS11.dylib` registration first. [Adobe signing setup](https://helpx.adobe.com/acrobat/desktop/e-sign-documents/learn-about-signatures/setup-certified-signing.html)

The app, diagnostics, and on-demand PDF signer run natively on Apple Silicon. The downloaded module is Longmai’s universal library and macOS loads its ARM64 slice in native clients. Setup requires no Rosetta, bridge process, background service, developer tools, or Terminal. Keep macOS and Acrobat security settings enabled. An ad-hoc development DMG may be blocked by Gatekeeper when downloaded.

## Security and compatibility

- The selected library is `libcryptoida_pkcs11_f2.dylib`, verified by SHA-256 and Longmai’s Developer ID. The downloaded ZIP is hash-pinned before extraction. Vendor binaries are obtained at setup and are excluded from this repository and DMG.
- The dashboard supports the tested Longmai mToken CryptoIDA (`055c:0223`). The ARM64 diagnostic reads public certificate objects without logging in or changing token data. The signing helper uses pyHanko and the selected token to create an incremental PDF signature. The app sends the PIN to the helper over a local pipe. Private keys stay on the token.
- The stable module path is `~/Library/Application Support/Sovereign Token Bridge/Native Driver/libcryptoida_pkcs11_f2.dylib`. Acrobat connects directly to the driver at this path.
- See [the test checklist](TEST_PLAN.md) for the verified scope. The previous bridge implementation is preserved under the v0.4.0 Git tag.

## Build from source

Use Xcode Command Line Tools and native ARM64 CPython 3.13 on an Apple Silicon Mac.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r packaging/pdf-signer-requirements.txt
PYTHON="$PWD/.venv/bin/python" packaging/build-macos.sh
```

The script bundles the dashboard, diagnostic probe, and signing helper. It writes the DMG and checksum to `dist/`.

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
