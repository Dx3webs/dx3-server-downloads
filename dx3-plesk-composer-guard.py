#!/usr/bin/env python3
"""Update production Composer 2 PHARs on Plesk for Linux and optionally maintain the patch."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import errno
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zlib


RELEASE = "2.11.4"
RELEASE_SHA256 = "564e8ef1c09f08d3e3244b652e61379ee5153a8ea014debce0490ac9f81ec8de"
SYSTEM_PREFIX = Path("/usr")
LOCAL_PREFIX = SYSTEM_PREFIX / "local"
CLI = LOCAL_PREFIX / "bin/composer"
PLESK_ROOTS = (Path("/opt/psa"), Path("/usr/local/psa"))
PLESK_PHARS = tuple(map(Path, (
    "/opt/psa/var/modules/composer/composer.phar",
    "/usr/local/psa/var/modules/composer/composer.phar",
    "/usr/lib/plesk-9.0/composer.phar",
    "/usr/lib64/plesk-9.0/composer.phar",
)))
STATE = Path("/var/lib/dx3-composer-guard")
UNIT = "dx3-plesk-composer-guard"
SYSTEMD = Path("/etc/systemd/system")
SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
MAX_PHAR = 16 * 1024 * 1024


def digest(data):
    return hashlib.sha256(data).hexdigest()


def log(message):
    print(f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} {message}", flush=True)


def command(*args, **kwargs):
    executable = shutil.which(args[0], path=SAFE_PATH)
    if executable is None:
        raise ValueError(f"Required executable not found: {args[0]}")
    return subprocess.run((trusted(Path(executable)), *args[1:]), check=kwargs.pop("check", True),
                          timeout=kwargs.pop("timeout", 60), **kwargs)


@lru_cache(maxsize=1)
def root_group_is_restricted():
    import grp
    import pwd

    group = grp.getgrgid(0)
    return (group.gr_name == "root" and set(group.gr_mem) <= {"root"}
            and not any(account.pw_gid == 0 and account.pw_uid != 0 for account in pwd.getpwall()))


def root_controlled_directory(path, info, fd=None):
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o002:
        return False
    if not info.st_mode & 0o020:
        return True
    if info.st_gid != 0 or not (path == SYSTEM_PREFIX or SYSTEM_PREFIX in path.parents):
        return False
    # Group-write under /usr is safe here only if the root group has no
    # non-root members and an extended ACL cannot grant others write access.
    try:
        os.getxattr(fd if fd is not None else path, "system.posix_acl_access")
    except OSError as exc:
        if exc.errno not in (errno.ENODATA, errno.ENOTSUP):
            raise
        return root_group_is_restricted()
    return False


def directory_error(path, info):
    return ValueError(f"Unsafe parent directory: {path} (uid={info.st_uid}, gid={info.st_gid}, mode={stat.S_IMODE(info.st_mode):04o})")


def trusted(path, *, directory=False):
    path = path.resolve(strict=True)
    info = path.stat()
    if directory:
        if not root_controlled_directory(path, info):
            raise directory_error(path, info)
    elif not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError(f"Unexpected ownership, permissions or type: {path}")
    for parent in path.parents:
        info = parent.stat()
        if not root_controlled_directory(parent, info):
            raise directory_error(parent, info)
    return path


def read_phar_bytes(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_PHAR + 1)
    if len(data) > MAX_PHAR:
        raise ValueError(f"Unexpected Composer file size: {path}")
    return data


def plesk_service_ids():
    import grp
    import pwd

    try:
        return pwd.getpwnam("psaadm").pw_uid, grp.getgrnam("psaadm").gr_gid
    except KeyError:
        return None, None


@contextmanager
def composer_parent(path):
    """Open the exact Composer parent without following path changes or symlinks."""
    if path not in (*PLESK_PHARS, CLI):
        raise ValueError(f"Unexpected Composer path: {path}")
    module_dirs = {base / relative for base in PLESK_ROOTS for relative in (
        "var", "var/modules", "var/modules/composer",
    ) if path == base / "var/modules/composer/composer.phar"}
    service_uid, service_gid = plesk_service_ids() if module_dirs else (None, None)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open("/", flags)
    prefix = Path("/")
    try:
        for name in path.parent.parts[1:]:
            child = os.open(name, flags, dir_fd=directory)
            os.close(directory)
            directory = child
            prefix /= name
            info = os.fstat(directory)
            if root_controlled_directory(prefix, info, directory):
                continue
            if (prefix in module_dirs and info.st_uid in (0, service_uid)
                    and not info.st_mode & 0o002
                    and (not info.st_mode & 0o020 or info.st_gid == service_gid)):
                continue
            raise directory_error(prefix, info)
        yield directory
    finally:
        os.close(directory)


def composer_snapshot(directory, name):
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not before.st_mode & 0o111 or before.st_uid != 0 or before.st_mode & 0o7022:
            raise ValueError(f"Expected a root-owned regular Composer executable: {name}")
        data = stream.read(MAX_PHAR + 1)
        attrs = file_metadata(fd)
        if attrs[3].get("security.capability") is not None:
            raise ValueError(f"Composer executable capabilities require manual review: {name}")
        identity = file_identity(before)
        if len(data) > MAX_PHAR or file_identity(os.fstat(fd)) != identity:
            raise ValueError(f"Composer is oversized or changed while reading: {name}")
        return data, identity, attrs


def inspect_composer(path):
    with composer_parent(path) as directory:
        return composer_snapshot(directory, path.name)


def composer_version(data):
    """Read the release constant from Composer's native PHAR without executing it."""
    stub = re.search(rb"__HALT_COMPILER\(\);(?: ?\?>\r?\n)?", data[:65536])
    if not stub or not data.endswith(b"GBMB"):
        raise ValueError("Expected a native Composer PHAR with a signature trailer")
    position = stub.end()

    def read_uint32():
        nonlocal position
        value = struct.unpack_from("<I", data, position)[0]
        position += 4
        return value

    try:
        manifest_size = read_uint32()
        content = position + manifest_size
        count = read_uint32()
        position += 6  # API version and global flags
        alias_size = read_uint32()
        position += alias_size
        metadata_size = read_uint32()
        position += metadata_size
        if not (position <= content <= len(data) and 0 < count <= manifest_size // 24):
            raise ValueError("Invalid PHAR manifest")
        for _ in range(count):
            length = read_uint32()
            name = data[position:position + length]
            position += length
            size, _, stored, crc, flags, metadata = struct.unpack_from("<6I", data, position)
            position += 24 + metadata
            if position > stub.end() + 4 + manifest_size or content + stored > len(data):
                raise ValueError("Invalid PHAR file entry")
            if name == b"src/Composer/Composer.php":
                if size > 128 * 1024:
                    raise ValueError("Unexpected Composer version file size")
                source = data[content:content + stored]
                compression = flags & 0x3000
                if compression == 0x1000:
                    source = zlib.decompressobj(-15).decompress(source, size + 1)
                elif compression:
                    raise ValueError("Unsupported Composer PHAR compression")
                if len(source) != size or zlib.crc32(source) != crc:
                    raise ValueError("Invalid Composer PHAR version file")
                match = re.search(rb"^\s*(?:public\s+)?const\s+VERSION\s*=\s*'([0-9]+\.[0-9]+\.[0-9]+)';", source, re.M)
                if match:
                    return match[1].decode("ascii")
                break
            content += stored
    except (struct.error, zlib.error) as exc:
        raise ValueError("Invalid Composer PHAR") from exc
    raise ValueError("Stable Composer release version could not be identified")


def supported_version(version):
    major, minor, patch = map(int, version.split("."))
    if major != 2 or minor < 3:
        raise ValueError(f"Composer {version} needs a separate migration or LTS update")
    return major, minor, patch


def targets():
    detected = {}
    for candidate in PLESK_PHARS:
        if candidate.exists() or candidate.is_symlink():
            target = candidate.resolve(strict=True)
            if target not in PLESK_PHARS:
                raise ValueError(f"Unexpected Plesk Composer path: {candidate} -> {target}")
            detected[candidate] = target

    with composer_parent(CLI) as directory:
        cli_stat = os.stat(CLI.name, dir_fd=directory, follow_symlinks=False)
        if stat.S_ISLNK(cli_stat.st_mode):
            link = os.readlink(CLI.name, dir_fd=directory)
            cli_target = (CLI.parent / link).resolve(strict=True)
        else:
            cli_target = CLI
    if cli_target in detected.values():
        effective = cli_target
    elif cli_target == CLI:
        data, _, _ = inspect_composer(cli_target)
        if data.startswith(b"#!") and data.endswith(b"GBMB"):
            effective = cli_target
        else:
            # Recognise the Plesk shell wrapper by its literal path. Do not execute wrappers as root.
            matches = {
                target for path, target in detected.items()
                if re.search(rb"(?<![\w/])" + re.escape(os.fsencode(path)) + rb"(?=[\s'\";)]|$)", data)
            }
            if len(data) > 65536 or not data.startswith(b"#!") or len(matches) != 1:
                raise ValueError(f"Cannot identify the Plesk Composer target for {CLI}")
            effective = matches.pop()
    else:
        raise ValueError(f"Unsupported Composer target: {CLI} -> {cli_target}")
    return effective, sorted({effective, *detected.values()})


def file_metadata(fd):
    info = os.fstat(fd)
    return info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), {
        key: os.getxattr(fd, key) for key in os.listxattr(fd)
    }


def file_identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def write_atomic(path, data, mode):
    with tempfile.TemporaryDirectory(prefix=".dx3-composer-", dir=path.parent) as directory:
        stage = Path(directory) / path.name
        stage.write_bytes(data)
        stage.chmod(mode)
        os.replace(stage, path)


def trusted_state():
    trusted(STATE.parent, directory=True)
    STATE.mkdir(mode=0o700, exist_ok=True)
    if STATE.is_symlink() or trusted(STATE, directory=True).stat().st_mode & 0o077:
        raise ValueError(f"Expected a root-only state directory: {STATE}")


def payload(work):
    cache = STATE / f"composer-{RELEASE}.phar"
    if cache.exists() or cache.is_symlink():
        if trusted(cache) != cache or digest(read_phar_bytes(cache)) != RELEASE_SHA256:
            raise ValueError(f"Cached Composer PHAR failed verification: {cache}")
    else:
        stage = work / "download.phar"
        command("curl", "-q", "--fail", "--silent", "--show-error", "--compressed", "--proto", "=https",
                "--connect-timeout", "15", "--max-time", "90", "--max-filesize", str(MAX_PHAR),
                "--output", str(stage), f"https://getcomposer.org/download/{RELEASE}/composer.phar", timeout=100)
        data = read_phar_bytes(stage)
        if digest(data) != RELEASE_SHA256 or composer_version(data) != RELEASE:
            raise ValueError("Downloaded Composer PHAR failed release verification")
        write_atomic(cache, data, 0o600)
    return cache


def check_php(phar, work):
    home = work / "home"
    home.mkdir(mode=0o700)
    env = {"PATH": SAFE_PATH, "HOME": str(home), "COMPOSER_HOME": str(home), "COMPOSER_ALLOW_SUPERUSER": "1"}
    system_php = SYSTEM_PREFIX / "bin/php"
    candidates = [system_php] if system_php.exists() else sorted(Path("/opt/plesk/php").glob("*/bin/php"), reverse=True)
    for candidate in candidates:
        php = trusted(candidate)
        result = subprocess.run([php, phar, "--no-plugins", "--no-scripts", "--no-ansi", "--version"],
                                cwd=work, env=env, capture_output=True, timeout=30)
        if result.returncode == 0 and f"Composer version {RELEASE} ".encode() in result.stdout:
            log(f"Verified upstream Composer {RELEASE} with {php}")
            return
    raise ValueError("The approved PHAR did not run under the system PHP CLI or available Plesk PHP CLI")


def write_preserved(directory, name, contents, expected_meta):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as stream:
        uid, gid, mode, attributes = expected_meta
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
        for key in set(os.listxattr(fd)) - attributes.keys():
            os.removexattr(fd, key)
        for key, value in attributes.items():
            if key not in os.listxattr(fd) or os.getxattr(fd, key) != value:
                os.setxattr(fd, key, value)
        stream.write(contents)
        stream.flush()
        os.fsync(fd)
        if file_metadata(fd) != expected_meta:
            raise ValueError(f"Could not preserve Composer executable metadata: {name}")


def same_directory(fd, other):
    return os.path.samestat(os.fstat(fd), os.fstat(other))


def replace_phar(path, snapshot, backup, contents, expected_meta):
    with composer_parent(path) as directory:
        stage_name = ".dx3-composer-" + secrets.token_hex(12)
        os.mkdir(stage_name, 0o700, dir_fd=directory)
        stage = os.open(stage_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
        try:
            stage_info = os.fstat(stage)
            if stage_info.st_uid != 0 or stage_info.st_mode & 0o777 != 0o700:
                raise ValueError(f"Invalid staging directory for {path}")
            os.fchmod(stage, 0o700)
            write_preserved(stage, path.name, contents, expected_meta)
            if composer_snapshot(stage, path.name)[0] != contents:
                raise ValueError(f"Staged Composer bytes differ for {path}")
            with composer_parent(path) as current_directory:
                if not same_directory(directory, current_directory) or composer_snapshot(directory, path.name) != snapshot:
                    raise ValueError(f"Composer changed during preflight; retry after Plesk maintenance: {path}")
                os.replace(path.name, path.name, src_dir_fd=stage, dst_dir_fd=directory)
        finally:
            try:
                stage_info = os.fstat(stage)
                if stage_info.st_uid == 0 and stage_info.st_mode & 0o777 == 0o700:
                    try:
                        os.unlink(path.name, dir_fd=stage)
                    except FileNotFoundError:
                        pass
                    try:
                        if os.path.samestat(stage_info, os.stat(stage_name, dir_fd=directory, follow_symlinks=False)):
                            os.rmdir(stage_name, dir_fd=directory)
                    except FileNotFoundError:
                        pass
            finally:
                os.close(stage)
    actual, _, attributes = inspect_composer(path)
    if actual != contents or attributes != expected_meta:
        raise ValueError(f"Post-write check failed for {path}. Verified backup: {backup.parent}")


def read_backup(backup):
    with backup.open("rb") as stream:
        return stream.read(MAX_PHAR + 1), file_metadata(stream.fileno())


def repair(path, snapshot, approved, hostname):
    old, _, prior_meta = snapshot
    backup_dir = Path(tempfile.mkdtemp(prefix="backup-", dir=STATE))
    backup = backup_dir / "composer.before"
    directory = os.open(backup_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        write_preserved(directory, backup.name, old, prior_meta)
    finally:
        os.close(directory)
    if read_backup(backup) != (old, prior_meta):
        raise ValueError(f"Could not verify the backup of {path}")
    (backup_dir / "restore.json").write_text(json.dumps({
        "hostname": hostname, "target": str(path), "original_sha256": digest(old),
        "installed_sha256": RELEASE_SHA256,
    }, indent=2) + "\n", encoding="utf-8")
    replace_phar(path, snapshot, backup, approved, prior_meta)
    log(f"Patched {path} to {RELEASE}; verified backup: {backup_dir}")


def restore(directory, hostname):
    directory = trusted(directory, directory=True)
    if directory.parent != STATE or not directory.name.startswith("backup-"):
        raise ValueError(f"Choose a backup directory under {STATE}")
    if Path("/run/systemd/system").is_dir():
        for name in (f"{UNIT}.timer", f"{UNIT}.service"):
            status = command("systemctl", "is-active", "--quiet", name, check=False, timeout=15).returncode
            if status not in (3, 4):
                raise ValueError(f"Stop {UNIT}.timer and {UNIT}.service and verify their state before restoring")
    manifest = json.loads(trusted(directory / "restore.json").read_text(encoding="utf-8"))
    backup = trusted(directory / "composer.before")
    path = Path(manifest.get("target", ""))
    if manifest.get("hostname") != hostname or path not in targets()[1]:
        raise ValueError("Backup host or Composer path does not match this server")
    snapshot = inspect_composer(path)
    current, _, current_meta = snapshot
    original, original_meta = read_backup(backup)
    if digest(current) != manifest.get("installed_sha256") or digest(original) != manifest.get("original_sha256"):
        raise ValueError("Installed Composer or backup checksum differs from the change record")
    if current_meta != original_meta:
        raise ValueError(f"Composer permissions have changed since this backup: {path}")
    replace_phar(path, snapshot, backup, original, original_meta)
    log(f"Restored {path} to Composer {composer_version(original)}; this release may be vulnerable")


def unit_files(hostname):
    service = f"""[Unit]
Description=Restore the approved Plesk Composer release if downgraded
After=local-fs.target

[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/bin/python3 -I {STATE}/guard.py --apply --host {hostname}
"""
    timer = f"""[Unit]
Description=Check Plesk Composer every five minutes

[Timer]
OnBootSec=2min
OnUnitInactiveSec=5min
AccuracySec=15s
Unit={UNIT}.service

[Install]
WantedBy=timers.target
"""
    return {SYSTEMD / f"{UNIT}.service": service.encode(), SYSTEMD / f"{UNIT}.timer": timer.encode()}


def guard_preflight(hostname):
    if not Path("/run/systemd/system").is_dir() or not Path("/usr/bin/python3").is_file():
        raise ValueError("Installing the timer requires systemd and /usr/bin/python3")
    trusted(SYSTEMD, directory=True)
    command("systemctl", "list-timers", "--no-pager", stdout=subprocess.DEVNULL)
    files = unit_files(hostname)
    files[STATE / "guard.py"] = trusted(Path(__file__)).read_bytes()
    for path, data in files.items():
        if path.is_symlink() or (path.exists() and (trusted(path) != path or path.read_bytes() != data)):
            raise ValueError(f"Existing, different guard file needs review: {path}")
    return files


def install_guard(files):
    for path, data in files.items():
        if not path.exists():
            write_atomic(path, data, 0o600 if path.parent == STATE else 0o644)
    command("systemctl", "daemon-reload")
    command("systemctl", "enable", "--now", f"{UNIT}.timer")
    command("systemctl", "is-active", f"{UNIT}.timer")
    log("Composer guard timer active; check details in the systemd journal")


def run(args, hostname):
    effective, paths = targets()
    pending = []
    for path in paths:
        snapshot = inspect_composer(path)
        version = composer_version(snapshot[0])
        log(f"{path}: {version}" + (f" (selected by {CLI})" if path == effective else ""))
        if supported_version(version) < supported_version(RELEASE):
            pending.append((path, snapshot))
    if not args.apply and not args.install_guard:
        return 2 if pending else 0

    files = guard_preflight(hostname) if args.install_guard else None
    if pending:
        with tempfile.TemporaryDirectory(prefix="verify-", dir=STATE) as directory:
            work = Path(directory)
            phar = payload(work)
            approved = read_phar_bytes(phar)
            if digest(approved) != RELEASE_SHA256:
                raise ValueError("Approved Composer PHAR changed during verification")
            local = work / "composer.phar"
            local.write_bytes(approved)
            check_php(local, work)
            for path, snapshot in pending:
                repair(path, snapshot, approved, hostname)

    final_effective, final_paths = targets()
    if final_effective != effective or final_paths != paths:
        raise ValueError("Plesk changed the Composer paths during the run; check again after maintenance")
    for path in final_paths:
        if supported_version(composer_version(inspect_composer(path)[0])) < supported_version(RELEASE):
            raise ValueError(f"Composer below the approved version after verification: {path}")
    if files:
        install_guard(files)
    log(f"Verified Composer {RELEASE} or newer on all detected paths")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--check", action="store_true", help="Inspect only (default)")
    action.add_argument("--apply", action="store_true", help="Patch Composer and keep verified backups")
    action.add_argument("--install-guard", action="store_true", help="Patch and enable recurring repair with systemd")
    action.add_argument("--restore", type=Path, metavar="BACKUP_DIR", help="Restore a verified pre-upgrade backup")
    parser.add_argument("--host", help="Expected hostname from hostname -f; required to apply changes")
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:
        parser.error("Run as root on Plesk for Linux")
    changing = args.apply or args.install_guard or args.restore is not None
    if changing and not args.host:
        parser.error("--host is required to apply changes")
    os.environ["PATH"] = SAFE_PATH
    os.umask(0o077)
    hostname = command("hostname", "-f", capture_output=True, text=True).stdout.strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", hostname) or args.host not in (None, hostname):
        raise ValueError(f"Hostname check failed; observed {hostname!r}")
    if not shutil.which("plesk") and not Path("/etc/psa/psa.conf").is_file():
        raise ValueError("Plesk for Linux could not be identified")
    log(f"Observed hostname: {hostname}")
    if not changing:
        return run(args, hostname)

    import fcntl

    trusted_state()
    fd = os.open(STATE / "lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.restore:
            restore(args.restore, hostname)
            return 0
        return run(args, hostname)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"Composer guard stopped: {error}")
