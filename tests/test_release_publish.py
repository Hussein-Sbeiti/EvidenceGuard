import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from desktop.publish_release import TARGETS, package_lab, publish, verified_files, write_checksum


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.commit = 'a' * 40
        self.tag = 'v0.2.0-preview'
        for target in TARGETS:
            self.package(target)

    def package(self, target, **changes):
        system, arch, suffix, info_path, executable = target
        path = self.root / f'EvidenceGuard-{system}-{arch}{suffix}'
        info = dict(platform=system, architecture=arch, release={'app_version': self.tag[1:]},
                    source_commit=self.commit, source_tree_dirty=False)
        info.update(changes)
        content = json.dumps(info).encode()
        if suffix == '.tar.gz':
            with tarfile.open(path, 'w:gz') as archive:
                for name, data in [(info_path, content), (executable, b'placeholder')]:
                    member = tarfile.TarInfo(name)
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
        else:
            with zipfile.ZipFile(path, 'w') as archive:
                archive.writestr(info_path, content)
                archive.writestr(executable, b'placeholder')
        write_checksum(path)
        return path

    def test_all_four_platforms_and_checksums_required(self):
        files = verified_files(self.root, self.tag, self.commit)
        self.assertEqual(len(files), 8)
        files[-1].unlink()
        with self.assertRaises(FileNotFoundError):
            verified_files(self.root, self.tag, self.commit)

    def test_metadata_must_match_version_platform_and_clean_source_commit(self):
        for changes in [{'source_commit': 'b' * 40}, {'source_tree_dirty': True},
                        {'architecture': 'other'}, {'release': {'app_version': '0.1.0-preview'}}]:
            with self.subTest(changes=changes):
                self.package(TARGETS[0], **changes)
                with self.assertRaises(ValueError):
                    verified_files(self.root, self.tag, self.commit)

    def test_modified_package_fails_checksum(self):
        path = self.package(TARGETS[1])
        path.write_bytes(path.read_bytes() + b'changed')
        with self.assertRaisesRegex(ValueError, 'Checksum'):
            verified_files(self.root, self.tag, self.commit)

    def test_check_only_never_calls_github(self):
        with patch('desktop.publish_release.subprocess.run') as gh:
            result = publish(self.root, self.tag, '', self.commit, self.root, check_only=True)
        gh.assert_not_called()
        self.assertFalse(result['published'])

    def test_published_release_or_wrong_tag_commit_never_uploads(self):
        for responses in [[json.dumps({'isDraft': False, 'assets': []})],
                          [json.dumps({'isDraft': True, 'assets': []}), 'b' * 40]]:
            with self.subTest(responses=responses):
                with patch('desktop.publish_release.subprocess.run') as gh:
                    gh.side_effect = [type('Response', (), {'stdout': value})() for value in responses]
                    with self.assertRaises(ValueError):
                        publish(self.root, self.tag, 'owner/repo', self.commit, self.root)
                self.assertFalse(any('upload' in call.args[0] for call in gh.call_args_list))

    def test_lab_is_ten_files_and_excludes_bytecode(self):
        project = Path(__file__).resolve().parents[1]
        files = package_lab(project, self.root)
        with zipfile.ZipFile(files[0]) as archive:
            self.assertEqual(len(archive.namelist()), 10)
            self.assertTrue(all(name.startswith('evidence_guard_lab/') for name in archive.namelist()))
        self.assertEqual(files[1].read_text().split(), [hashlib.sha256(files[0].read_bytes()).hexdigest(), files[0].name])

    def test_publication_is_after_verified_uploads(self):
        project = Path(__file__).resolve().parents[1]
        with patch('desktop.publish_release.subprocess.run') as gh:
            gh.side_effect = [type('Response', (), {'stdout': value})() for value in
                              [json.dumps({'isDraft': True, 'assets': []}), self.commit, '', '']]
            result = publish(self.root, self.tag, 'owner/repo', self.commit, project)
        self.assertTrue(result['published'])
        self.assertEqual(len(result['files']), 10)
        commands = [call.args[0] for call in gh.call_args_list]
        self.assertEqual(commands[-2][:3], ['gh', 'release', 'upload'])
        self.assertEqual(commands[-1][:3], ['gh', 'release', 'edit'])
        self.assertIn('--draft=false', commands[-1])
        self.assertNotIn('--clobber', commands[-2])
