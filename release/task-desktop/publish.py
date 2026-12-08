#!/usr/bin/env python3
"""Publish the verified installer and its two download-page updates on DMIT."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
from urllib.request import urlopen

PAGE_NAMES = ('index.html', 'clients/index.html')
INSTALLER = 'Titanyung-Task-Setup-3.1.2-windows-x64.exe'
REPAIR_INSTALLER = 'Titanyung-Task-Setup-3.1.2-r2-windows-x64.exe'
DIAGNOSTIC_INSTALLER = 'Titanyung-Task-Setup-3.1.2-r3-windows-x64.exe'
CRC_FIXED_INSTALLER = 'Titanyung-Task-Setup-3.1.2-r4-windows-x64.exe'
PLAYBACK_INSTALLER = 'Titanyung-Task-Setup-3.1.2-r5-windows-x64.exe'
POPUP_COMPAT_INSTALLER = 'Titanyung-Task-Setup-3.1.2-r6-windows-x64.exe'
PORTABLE = 'Titanyung-Task-3.1.2-portable-windows-x64.exe'
UNPACKED_ZIP = 'Titanyung-Task-3.1.2-windows-x64.zip'
PLAYBACK_ZIP = 'Titanyung-Task-3.1.2-r5-windows-x64.zip'
POPUP_COMPAT_ZIP = 'Titanyung-Task-3.1.2-r6-windows-x64.zip'


def release_artifacts(manifest):
    installer = manifest.get('installer', INSTALLER)
    extras = manifest.get('extra_artifacts', [])
    supported_installers = (
        INSTALLER, REPAIR_INSTALLER, DIAGNOSTIC_INSTALLER, CRC_FIXED_INSTALLER,
        PLAYBACK_INSTALLER, POPUP_COMPAT_INSTALLER,
    )
    if installer not in supported_installers or extras not in ([], [PORTABLE], [UNPACKED_ZIP], [PLAYBACK_ZIP], [POPUP_COMPAT_ZIP]):
        raise RuntimeError('Unexpected release artifacts')
    return (installer, *extras)


def digest(path):
    with Path(path).open('rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()


def verify_public(manifest):
    for name in (*PAGE_NAMES, *release_artifacts(manifest)):
        url = 'https://task.titanyung.top/downloads/' + name
        with urlopen(url, timeout=90) as response:
            if response.status != 200:
                raise RuntimeError('Public download verification failed')
            actual = hashlib.file_digest(response, 'sha256').hexdigest()
        if actual != manifest['files'][name]['sha256']:
            raise RuntimeError('Public SHA-256 mismatch: ' + name)


def publish(web, bundle, backup_root, apply=False, verifier=verify_public):
    web, bundle = Path(web), Path(bundle)
    manifest = json.loads((bundle / 'manifest.json').read_text())
    if manifest.get('production_vmp_verified') is not True:
        raise RuntimeError('A verified production VMP signature is required')
    artifacts = release_artifacts(manifest)
    names = (*PAGE_NAMES, *artifacts)
    if set(manifest['files']) != set(names):
        raise RuntimeError('Unexpected release files')
    for name in names:
        source = bundle / name
        if source.is_symlink() or digest(source) != manifest['files'][name]['sha256']:
            raise RuntimeError('Release file mismatch: ' + name)
    for name in PAGE_NAMES:
        target = web / name
        if target.is_symlink() or digest(target) != manifest['files'][name]['previous_sha256']:
            raise RuntimeError('Production page changed: ' + name)
    if any((web / name).exists() for name in artifacts):
        raise RuntimeError('Versioned artifact already exists; reconcile before retrying')
    if not apply:
        return {'status': 'validated', 'installer': artifacts[0]}

    backup_root = Path(backup_root)
    backup_root.mkdir(parents=True, exist_ok=True)
    backup = Path(tempfile.mkdtemp(prefix='task-desktop-3.1.2-', dir=backup_root))
    stage = Path(tempfile.mkdtemp(prefix='.task-desktop-release-', dir=web.parent))
    published_pages = []
    published_artifacts = []
    try:
        for name in PAGE_NAMES:
            saved = backup / name
            saved.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(web / name, saved)
        for name in names:
            staged = stage / name
            staged.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(bundle / name, staged)
            staged.chmod(0o644)
        for name in artifacts:
            os.replace(stage / name, web / name)
            published_artifacts.append(name)
        for name in PAGE_NAMES:
            os.replace(stage / name, web / name)
            published_pages.append(name)
        verifier(manifest)
        result = {'status': 'published', 'backup': str(backup), 'files': manifest['files']}
        (backup / 'receipt.json').write_text(json.dumps(result, indent=2) + '\n')
        return result
    except Exception:
        for name in reversed(published_pages):
            restore = stage / ('restore-' + name.replace('/', '-'))
            shutil.copy2(backup / name, restore)
            os.replace(restore, web / name)
        for name in reversed(published_artifacts):
            (web / name).unlink()
        raise
    finally:
        shutil.rmtree(stage)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--bundle', type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    # Shared with the previous workbench publishers; take the lock before reading
    # current page hashes and retain it until verification or rollback completes.
    with open('/run/lock/task-system-home-release.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        result = publish('/opt/task-system/web/html/downloads', args.bundle,
                         '/var/backups', apply=args.apply)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
