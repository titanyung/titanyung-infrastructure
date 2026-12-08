import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('publisher', Path(__file__).with_name('publish.py'))
publisher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publisher)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.web, self.bundle, self.backups = root/'web', root/'bundle', root/'backups'
        self.original = {}
        manifest = {'production_vmp_verified': True, 'files': {}}
        for name in publisher.PAGE_NAMES:
            old, new = self.web/name, self.bundle/name
            old.parent.mkdir(parents=True, exist_ok=True)
            new.parent.mkdir(parents=True, exist_ok=True)
            self.original[name] = ('previous ' + name).encode()
            old.write_bytes(self.original[name])
            new.write_bytes(('new ' + name).encode())
            manifest['files'][name] = {'previous_sha256': publisher.digest(old), 'sha256': publisher.digest(new)}
        binary = self.bundle/publisher.INSTALLER
        binary.write_bytes(b'MZ fixture installer')
        manifest['files'][publisher.INSTALLER] = {'sha256': publisher.digest(binary)}
        (self.bundle/'manifest.json').write_text(json.dumps(manifest))
        (self.web/'previous-installer.exe').write_bytes(b'keep previous installer')

    def test_changed_baseline_stops_before_publication(self):
        (self.web/'index.html').write_bytes(b'concurrent change')
        with self.assertRaisesRegex(RuntimeError, 'Production page changed'):
            publisher.publish(self.web, self.bundle, self.backups, apply=True)
        self.assertFalse((self.web/publisher.INSTALLER).exists())
        self.assertEqual((self.web/'clients/index.html').read_bytes(), self.original['clients/index.html'])
        self.assertFalse(self.backups.exists())

    def test_failed_endpoint_check_restores_pages_and_preserves_previous_installer(self):
        def fail(_):
            raise RuntimeError('fixture endpoint failed')
        with self.assertRaisesRegex(RuntimeError, 'fixture endpoint failed'):
            publisher.publish(self.web, self.bundle, self.backups, apply=True, verifier=fail)
        for name, value in self.original.items():
            self.assertEqual((self.web/name).read_bytes(), value)
        self.assertFalse((self.web/publisher.INSTALLER).exists())
        self.assertEqual((self.web/'previous-installer.exe').read_bytes(), b'keep previous installer')
        backup = next(self.backups.iterdir())
        self.assertEqual((backup/'index.html').read_bytes(), self.original['index.html'])

    def test_success_keeps_rollback_receipt(self):
        checked = []
        result = publisher.publish(self.web, self.bundle, self.backups, apply=True,
                                   verifier=lambda manifest: checked.append(manifest))
        self.assertEqual(result['status'], 'published')
        self.assertEqual(len(checked), 1)
        self.assertTrue((Path(result['backup'])/'receipt.json').exists())
        self.assertEqual((self.web/'clients/index.html').read_bytes(), (self.bundle/'clients/index.html').read_bytes())

    def repair_bundle(self):
        path = self.bundle/'manifest.json'
        manifest = json.loads(path.read_text())
        (self.bundle/publisher.INSTALLER).rename(self.bundle/publisher.REPAIR_INSTALLER)
        manifest['files'][publisher.REPAIR_INSTALLER] = manifest['files'].pop(publisher.INSTALLER)
        portable = self.bundle/publisher.PORTABLE
        portable.write_bytes(b'MZ fixture portable')
        manifest['installer'] = publisher.REPAIR_INSTALLER
        manifest['extra_artifacts'] = [publisher.PORTABLE]
        manifest['files'][publisher.PORTABLE] = {'sha256': publisher.digest(portable)}
        path.write_text(json.dumps(manifest))

    def test_failed_repair_release_removes_both_new_artifacts(self):
        self.repair_bundle()
        def fail(_):
            self.assertTrue((self.web/publisher.PORTABLE).exists())
            self.assertTrue((self.web/publisher.REPAIR_INSTALLER).exists())
            raise RuntimeError('fixture endpoint failed')
        with self.assertRaisesRegex(RuntimeError, 'fixture endpoint failed'):
            publisher.publish(self.web, self.bundle, self.backups, apply=True, verifier=fail)
        for name, value in self.original.items():
            self.assertEqual((self.web/name).read_bytes(), value)
        self.assertFalse((self.web/publisher.REPAIR_INSTALLER).exists())
        self.assertFalse((self.web/publisher.PORTABLE).exists())

    def test_existing_portable_is_preserved_before_any_writes(self):
        self.repair_bundle()
        (self.web/publisher.PORTABLE).write_bytes(b'existing artifact')
        with self.assertRaisesRegex(RuntimeError, 'already exists'):
            publisher.publish(self.web, self.bundle, self.backups, apply=True)
        self.assertEqual((self.web/publisher.PORTABLE).read_bytes(), b'existing artifact')
        self.assertEqual((self.web/'index.html').read_bytes(), self.original['index.html'])
        self.assertFalse(self.backups.exists())

    def test_diagnostic_installer_and_standard_zip_release(self):
        self.repair_bundle()
        manifest_path = self.bundle/'manifest.json'
        manifest = json.loads(manifest_path.read_text())
        for before, after in ((publisher.REPAIR_INSTALLER, publisher.DIAGNOSTIC_INSTALLER),
                              (publisher.PORTABLE, publisher.UNPACKED_ZIP)):
            (self.bundle/before).rename(self.bundle/after)
            manifest['files'][after] = manifest['files'].pop(before)
        manifest.update(installer=publisher.DIAGNOSTIC_INSTALLER, extra_artifacts=[publisher.UNPACKED_ZIP])
        manifest_path.write_text(json.dumps(manifest))
        result = publisher.publish(self.web, self.bundle, self.backups, apply=True, verifier=lambda _: None)
        self.assertEqual(result['status'], 'published')
        for name in (publisher.DIAGNOSTIC_INSTALLER, publisher.UNPACKED_ZIP):
            self.assertEqual((self.web/name).read_bytes(), (self.bundle/name).read_bytes())


if __name__ == '__main__':
    unittest.main()
