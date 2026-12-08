# Titanyung Task Windows 3.1.2

This release restores the Windows workbench source and the approved myTV SUPER
embedded playback changes from the chat “规划 BWH 后台迁移”. The original runtime
archive is Castlabs ECS 45.5.0+wvcus win32-x64, SHA-256
`395da63f026e8327dee5dde28f493290ffd8ef6fa7b428dc46fbcd5ab9913dc5`.

The prior chat's original creation command supplies the authentication UI and
main process. Its later patches supply navigation compatibility and Widevine
readiness. One automatic redaction removed the authentication form's JavaScript
expression; it is restored as `password.value`, and the form behavior is tested
with synthetic credentials. This is a source reconstruction; the old binary
`app.asar` was not accessible in this workspace.

The reconstructed authentication files and original main-process baseline were
then checked byte for byte against the full production Windows 3.1.1 installer,
whose SHA-256 is `7f5bc4d91dc7f64e8a2bbf274ba9f417958c3471635091789e7bcdd2f3640d07`.
They match. `artifacts/app.asar` is the rebuilt embedded-playback app and
`artifacts/Titanyung Task.exe.sig` is its runtime's public production VMP
signature, not a private signing key. The signed runtime executable hash and all
artifact hashes are recorded in `recovery.json`.

## Build and sign

1. Extract the verified vendor runtime. Rename `electron.exe` to
   `Titanyung Task.exe` without editing its bytes. Pack `app/` into
   `resources/app.asar` with `@electron/asar`.
2. Use the official `castlabs-evs` client and an authenticated private config:
   `python3 -m castlabs_evs.vmp --no-ask sign-pkg --name-hint 'Titanyung Task' PAYLOAD`.
   Keep passwords, tokens, upload URLs, and signing caches outside Git.
   When rebuilding the exact recorded vendor executable, copy the already
   verified public `.sig` from `artifacts/` instead of requesting a new signature.
3. Run `build.sh PAYLOAD TOOLS_NODE_MODULES OUTPUT` with electron-builder
   26.18.0. The default mode requires a valid production VMP signature before
   building. `candidate` mode permits a local package for review while signing
   is blocked; it must not be published as a signed release.

The NSIS app ID, upgrade GUID, user install mode, shortcuts, and languages match
the prior Windows 3.1.1 installer. Linux builds use electron-builder's built-in
uninstaller extractor instead of Wine. The final payload must be extracted and
checked again, including its VMP signature, before publication. VMP signing does
not supply an Authenticode publisher certificate.

## Checks and publication

Run `node test-auth.cjs` and the recovered embedded-playback regression script.
Read the current production download pages and installer hashes through the
authorized deployment channel before preparing the final page diff. Preserve
both download entry points, back up their current bytes, add the new installer
under its versioned filename, update each page atomically, and verify a full
public HTTPS download against the new SHA-256. Keep the previous installer for
rollback. A Windows playback check remains necessary to establish real TVB
playback, beyond source tests and signature verification.

### Installer revision 2

The revision 2 installer replaces the shell-based directory-prefix process
query with native `nsProcess` checks for the exact `Titanyung Task.exe` image.
It retains the process-close prompt and refuses to proceed when process
enumeration fails. The runtime, application archive, production VMP signature,
version, application ID, and upgrade GUID stay the same. Its filename includes
`3.1.2-r2` so a browser cannot reuse the earlier installer download.

A separate `3.1.2-portable` EXE packages the same signed runtime and app. It
extracts and launches the program without installing or invoking an existing
uninstaller. Both artifacts must be extracted and their payloads compared with
the verified source payload before release. Successful builds and signature
checks do not establish Windows installation or playback success; those checks
still require a Windows machine.

### Installer revision 3

NSIS reuses `appCannotBeClosed` for process-close failures, repeated legacy
uninstaller failures, and copying the extracted 7z payload. Revision 3 uses
the supported ZIP payload with an explicit extraction result check. It avoids
the 7z extract-and-copy retry branch. `configure-nsis.cjs` makes version-pinned
template changes to show installation details, distinguish legacy uninstall
errors, and record stages in `%TEMP%\Titanyung-Task-Install-r3.log`.

The separate standard ZIP contains all 76 verified program files and a short
readme. Extract the complete folder before running `Titanyung Task.exe`; this
package does not run an NSIS launcher. Installation and playback have not been
verified on a Windows machine. Attempts to run installation tests under Wine
failed in the WoW64 loader before entering the installer, so they provide no
installation acceptance evidence.

### Uninstaller integrity repair and revision 4

The Linux `UninstallerReader` path concatenates a PE stub with the uninstaller
data. For these builds, its stored NSIS CRC did not match the resulting file.
NSIS rejects it before running the uninstall script and exits with code 2.
The affected production 3.1.1 uninstaller has SHA-256
`cb0cdb5ee0b301641777bbf5241057167bc2aa508651a9fcc95dc6d404ae9eaf`.

Revision 4 corrects the generated uninstaller CRC before embedding it, then
checks both the final installer and its embedded uninstaller. It repairs a
temporary copy of an affected legacy uninstaller only after an exact SHA-512
match against `legacy-uninstallers.json`. It verifies the complete repaired
file hash before execution. CRC checking stays enabled; only the last four
checksum bytes change. `test-nsis-integrity.cjs` checks all four affected
published uninstallers, unchanged executable bytes, CRC validity, and repeated
repair. Run it with the directory containing the extracted public fixtures.

The small standalone repair tool applies the same guarded repair to the known
installation in `C:\Program Files\Titanyung Task`. It backs up the original
under `C:\ProgramData\Titanyung-Task-Repair` and checks the resulting hash. If
using this tool with the existing r3 installer, run the tool again after
installation to correct r3's newly installed uninstaller too. Revision 4
handles both the legacy copy and its own uninstaller automatically.

### Playback revision 5

The previous permission handler rejected `mediaKeySystem`, which Electron uses
for protected playback. Revision 5 handles both permission checks and requests,
granting this permission only when the requesting and embedding pages are
trusted HTTPS myTV SUPER origins. Camera, microphone, screen capture and other
permissions remain denied. It removes the Electron and app product tokens from
the existing user agent while retaining the actual Chromium version, avoiding
the website's unsupported Electron browser classification.

The navigation menu's playback diagnostics (`Ctrl+Shift+D`) calls the real EME
key-system access and MediaKeys creation APIs, and reports codec support and
the active CDM version. Its copyable report contains origins, without page
paths, query strings, cookies or CDM filesystem paths. Permission tests cover
untrusted subframes and domain lookalikes as well as both Electron handlers.

The small TVB updater checks the existing runtime, public VMP signature and
application archive hashes before making changes. It backs up the old archive,
stages and verifies the new archive, then uses an atomic Windows file replace.
It includes the legacy uninstaller CRC repair. Installed users can use this
small updater rather than downloading the complete runtime again.

### Playback revision 6

The session user agent configured in revision 5 did not apply to the first
request or `navigator.userAgent` of a native `target="_blank"` popup. Revision 6
sets Electron's application fallback before creating the workbench window. A
loopback test with Castlabs ECS 45.5.0 exercises the first popup request and the
renderer value. This verifies the browser identification fix. A real myTV SUPER
playback test on Windows is still required.

The revision 6 updater accepts the verified original and r5 `app.asar` files,
keeps a backup by checksum, and displays the installation it updated.

The prepared deployment bundle includes `manifest.json`, the installer, both
updated download pages and `publish.py`. On the target server, run
`python3 publish.py` for read-only validation, followed by
`python3 publish.py --apply` through the authorized deployment channel. The
publisher requires both live page hashes to match its captured baseline, keeps
private backups, verifies complete public HTTPS downloads, and restores the
pages if verification fails. Its rollback and concurrent-change behavior are
covered by `test_publish.py`.
