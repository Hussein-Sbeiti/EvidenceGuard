"""Verify native artifacts from one tagged commit before publishing a draft preview."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import zipfile

TARGETS = (
    ('linux', 'x86_64', '.tar.gz', 'EvidenceGuard/build-info.json', 'EvidenceGuard/EvidenceGuard'),
    ('windows', 'x86_64', '.zip', 'EvidenceGuard/build-info.json', 'EvidenceGuard/EvidenceGuard.exe'),
    ('darwin', 'arm64', '.zip', 'EvidenceGuard.app/Contents/Resources/build-info.json', 'EvidenceGuard.app/Contents/MacOS/EvidenceGuard'),
    ('darwin', 'x86_64', '.zip', 'EvidenceGuard.app/Contents/Resources/build-info.json', 'EvidenceGuard.app/Contents/MacOS/EvidenceGuard'),
)


def checksum(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def write_checksum(path):
    sidecar = path.with_name(path.name + '.sha256')
    sidecar.write_text(checksum(path) + '  ' + path.name + '\n')
    return sidecar


def verified_files(directory, tag, commit):
    if not re.fullmatch(r'v\d+\.\d+\.\d+-preview(?:\.\d+)?', tag):
        raise ValueError('Use a versioned preview tag.')
    if not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise ValueError('Expected source commit must be a full SHA.')
    directory = Path(directory)
    files = []
    for system, arch, suffix, metadata_path, executable in TARGETS:
        archive = directory / f'EvidenceGuard-{system}-{arch}{suffix}'
        sidecar = archive.with_name(archive.name + '.sha256')
        if sidecar.read_text().split() != [checksum(archive), archive.name]:
            raise ValueError('Checksum mismatch: ' + archive.name)
        if suffix == '.tar.gz':
            with tarfile.open(archive) as source:
                source.getmember(executable)
                with source.extractfile(metadata_path) as stream:
                    metadata = json.load(stream)
        else:
            with zipfile.ZipFile(archive) as source:
                if executable not in source.namelist():
                    raise ValueError('Executable missing: ' + archive.name)
                metadata = json.loads(source.read(metadata_path))
        if (metadata.get('platform'), metadata.get('architecture')) != (system, arch):
            raise ValueError('Platform/architecture mismatch: ' + archive.name)
        if metadata.get('release', {}).get('app_version') != tag[1:]:
            raise ValueError('Release version mismatch: ' + archive.name)
        if metadata.get('source_commit') != commit or metadata.get('source_tree_dirty') is not False:
            raise ValueError('Artifacts must come from the same clean tagged commit.')
        files.extend((archive, sidecar))
    return files


def package_lab(root, directory):
    root = Path(root)
    lab = root / 'examples/evidence_guard_lab'
    paths = sorted(path for path in lab.rglob('*') if path.is_file() and '__pycache__' not in path.parts)
    if len(paths) != 10:
        raise ValueError('Expected exactly ten lab files.')
    archive = Path(directory) / 'EvidenceGuard-vulnerable-lab.zip'
    with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED) as output:
        for path in paths:
            output.write(path, 'evidence_guard_lab/' + path.relative_to(lab).as_posix())
    return [archive, write_checksum(archive)]


def publish(directory, tag, repo, commit, root, check_only=False):
    files = verified_files(directory, tag, commit)
    if check_only:
        return {'published': False, 'verified_files': [path.name for path in files]}
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repo):
        raise ValueError('Use OWNER/REPO.')
    def gh(*args):
        return subprocess.run(['gh', *args], check=True, capture_output=True, text=True).stdout
    release = json.loads(gh('release', 'view', tag, '--repo', repo, '--json', 'isDraft,assets'))
    if not release['isDraft']:
        raise ValueError('Only an unpublished draft release can be published by this workflow.')
    tagged_commit = gh('api', f'repos/{repo}/commits/{tag}', '--jq', '.sha').strip()
    if tagged_commit != commit:
        raise ValueError('Release tag does not point to the artifact source commit.')
    files.extend(package_lab(root, directory))
    existing = {asset['name'] for asset in release['assets']}
    if existing.intersection(path.name for path in files):
        raise ValueError('Assets already exist; refusing to overwrite.')
    gh('release', 'upload', tag, *map(str, files), '--repo', repo)
    # Publication is last, after all platform jobs, checksums, and uploads pass.
    gh('release', 'edit', tag, '--repo', repo, '--draft=false', '--prerelease')
    return {'published': True, 'tag': tag, 'source_commit': commit, 'files': [path.name for path in files]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--tag', required=True)
    parser.add_argument('--repo', default='')
    parser.add_argument('--commit', required=True)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--check-only', action='store_true')
    args = parser.parse_args()
    print(json.dumps(publish(args.directory, args.tag, args.repo, args.commit, args.root, args.check_only), indent=2))


if __name__ == '__main__':
    main()
