# Sovereign Token Bridge

**An independent compatibility utility for Longmai mToken CryptoIDA on Apple Silicon.**

The native macOS dashboard manages a PC/SC bridge and a universal PKCS#11
module for Adobe Acrobat. The installer includes the Intel worker and its
Python runtime. End-user setup takes place in Finder, the dashboard and
Acrobat. This is an independent beta for the CryptoIDA model listed below.

## Download and install

Download the **Apple Silicon beta DMG** and its SHA-256 checksum from the
prerelease on GitHub Releases. Builds from `main` are also available as the
`sovereign-token-bridge-arm64-dev` artifact on successful **Build macOS app**
runs. [GitHub Releases](https://github.com/ansm/mtoken-apple-silicon/releases) · [GitHub Actions builds](https://github.com/ansm/mtoken-apple-silicon/actions/workflows/build.yml)

The beta DMG is **unsigned and unnotarized**. The app inside it is ad-hoc signed.
Gatekeeper may block a downloaded copy. Keep macOS security settings enabled.
You can also [build the app from source](#build-from-source) without an Apple
Developer account or a Developer ID certificate. [Apple’s guidance on opening downloaded apps](https://support.apple.com/en-us/102445)

1. Open the DMG, drag **Sovereign Token Bridge** into **Applications**, and
   eject the disk image.
2. Open the copy in **Applications**. If Rosetta is not installed, click **Set up Rosetta** and
   follow macOS's Rosetta installation prompt. Click **Refresh setup**.
3. Click **Download driver**. The app downloads the original ZIP, verifies
   the supported library against its SHA-256 and saves the library to your
   local Application Support folder. If the download fails, choose **Import
   driver** and select the official ZIP or its original `libcryptoid_pkcs11.dylib`.
   The ZIP is available from the [distributor](https://mtokens.in/download.php).
4. Plug in one mToken CryptoIDA. The service starts automatically after
   verified import and on subsequent app launches. Click **Test token** before
   opening Acrobat. It checks public certificate availability without PIN or
   signing. Closing the window leaves the menu-bar app running. Quit the app
   to stop the service. Optionally enable **Launch when I sign in**.

## Sign in Acrobat

The Acrobat setup is a one-time operation because the application manages its
own PKCS#11 registrations; this project does not alter Adobe preferences.

- Click **Copy module path** while the bridge is ready. Open Acrobat and go
  to **Acrobat → Preferences → Signatures → Identities & Trusted Certificates
  → More → PKCS#11 Modules and Tokens → Attach Module**. Paste the path. If
  Acrobat opens a file picker, use **Command–Shift–G** to go to
  `/Applications/Sovereign Token Bridge.app/Contents/Frameworks/`, then choose
  `libSovereignTokenPKCS11.dylib`. Keep the app in Applications so the path
  stays stable. [Adobe signing setup](https://helpx.adobe.com/acrobat/desktop/e-sign-documents/learn-about-signatures/setup-certified-signing.html)
- Expand the attached module. Confirm the certificate appears. Select
  **Use a certificate → Digitally sign** on an unsigned PDF and enter the
  correct token PIN **only inside Acrobat**. Save a new copy.
- Verify the final signature in Acrobat. Cryptographic integrity, CA chain
  trust and certificate revocation are separate checks.
- Current Acrobat security policies may restrict loading or connecting third-
  party PKCS#11 modules. If the app loads but Acrobat cannot attach it, test
  the token in the dashboard and contact Adobe or use a supported signing
  application. **Do not disable Gatekeeper, SIP, Acrobat's sandbox or other
  system security settings.** This app cannot guarantee every Acrobat version
  will permit this module. Preview integration is not provided.
- Only one active client is supported. Close any previous script-based bridge and other token tools. Close Acrobat before running the public
  certificate test, changing tokens, or stopping the helper. On removal or
  replacement of a token during a session, close and reopen the client.
- An unexpected PIN error is a reason to stop, not retry; incorrect PINs can
  lock the hardware. This utility does not reset PINs or initialize tokens.

## Compatibility

- Apple Silicon Mac, macOS 13 or later, with Rosetta available; ARM64 UI and
  diagnostic tool. Intel Mac is not an application target.
- Longmai mToken CryptoIDA, USB VID/PID `055c:0223`, exact tested card ATR
  `3b9f118131fe9f006a6d546f6b656e2d5000058190006a`.
- Exact original macOS ZIP library `libcryptoid_pkcs11.dylib` (CryptoIDA Tools
  v2.1.19 distribution, SHA-256
  `e97c0e6edaa0df1e9fe3414a93bdc70c106a5afd917f5d3fc6d279bca35bc1a9`).
  Both the original user archive and the distributor download were independently
  checked against this hash. Other token generations, architectures, and driver
  versions are rejected; don't rename or substitute a CryptoIDE driver.
- Native Acrobat, and Intel Acrobat helper processes where permitted.
- RSA PKCS#1 signing and a limited subset of standard PKCS#11 operations.
  Key generation/import/export, token initialization, PIN changes,
  destructive object operations and RSA-PSS are not supported.

## Architecture

```
                   Native SwiftUI dashboard (ARM64)
               manages worker and read-only native probe
                              |
Adobe Acrobat ── universal PKCS#11 dylib (ARM64 / x86_64)
                              |
                  owner-only Unix-domain socket
                              |
             isolated Intel worker (bundled Python, Rosetta)
                              |
      exact original library, patched locally in a temporary directory
                              |
             PC/SC transport adapter ── macOS smart card stack
                              |
                     original CryptoIDA token
```

The transport adapter preserves the original binary's cryptographic behavior and
redirects the known legacy USB calls to PC/SC for this exact version. No card
protocol PIN guessing, key extraction or USB/kernel-driver detachment occurs.
The original vendor library is not shipped or changed on disk; a temporary
hash-locked patched copy is created per client and removed on normal worker exit. A forced kill or crash may leave a temporary copy.

The native dashboard does not collect PINs, signatures or document data.
The local PKCS#11 service forwards the application's signing/PIN requests to
the worker; nothing is sent to an external network. The only network operation
is the user-initiated HTTPS vendor download. The server has no TCP listener,
runs without root, validates same-user socket peers, and only allows one client
at a time. The same-user local trust boundary is **not** isolation from malicious
software already running as that user. PIN requests and signing payloads are not
logged; complete memory-zeroization cannot be guaranteed by the runtime/vendor.
The worker's library-validation exception, when signed with Developer ID, is
scoped to that helper because the imported module is patched in a temporary
copy and ad-hoc signed. No OS-wide security controls are modified.

## Automated beta build

**Build macOS app** runs automatically on pushes to `main` and on pull
requests. You can also start it from **Actions → Build macOS app → Run workflow**.
It runs hardware-free tests on Linux, then builds an ARM64 GUI, native probe, universal
PKCS#11 library and an x86_64 frozen worker on an Intel macOS CI runner. The
output is a drag-to-Applications DMG with a SHA-256 checksum under the
`sovereign-token-bridge-arm64-dev` workflow artifact.

Push a version tag such as `v0.4.0` to publish those two files as a GitHub
prerelease after the tests and build pass. The tag must match
`CFBundleShortVersionString` in `packaging/Info.plist`.

## Build from source

Clone or download this repository and run the commands below from its root.
Use the Xcode Command Line Tools and Intel or universal2 CPython 3.12 or 3.13.
On Apple Silicon, run the dependency install under Rosetta. The build script
automatically launches Python as Intel on Apple Silicon and produces the same
type of beta installer as GitHub Actions.

```sh
python3 -m venv .venv
arch -x86_64 .venv/bin/python -m pip install 'PyInstaller==6.22.3'
PYTHON="$PWD/.venv/bin/python" packaging/build-macos.sh
```

On an Intel Mac, omit `arch -x86_64`. The app bundle is written to `build/`
and the DMG and SHA-256 checksum to `dist/`.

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

Before opening this repository publicly, review the proposed MIT license
attribution, third-party notices, vendor license and permission to use this
version-locked transport adaptation. No proprietary binaries or vendor
assets are included in the repository or DMG. Users obtain the vendor library
directly from its distributor or provide their own copy.

## Verification

The v0.4.0 development DMG was built and installed on an Apple Silicon Mac
running macOS 27.0.1. The dashboard downloaded and verified the original
vendor library, started the worker, and read one public certificate from a
connected CryptoIDA without a PIN. The Intel slice of the PKCS#11 module also
read the public certificate. The device owner confirmed that Adobe Acrobat
attached the module and used the CryptoIDA to sign a PDF.

Hardware-free tests exercise the PKCS#11 proxy with a mock provider, transport
translation and driver import. GitHub Actions passed the Linux tests and built
the beta DMG on a push to `main`. On macOS, seven tests pass and the Linux-only
trampoline test is skipped. The [acceptance checklist](TEST_PLAN.md) tracks
clean-Mac and notarized-build testing.

## Uninstall

Quit the app (close Acrobat first), disable Launch when I sign in, detach
the module from Acrobat, and move Sovereign Token Bridge.app to Trash.
Remove the folder `~/Library/Application Support/Sovereign Token Bridge`
if you no longer need the imported vendor library. The app does not modify
the token's stored key or certificates.
