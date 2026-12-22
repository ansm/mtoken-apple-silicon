"""Install only the hash-locked vendor module, never run the vendor installer."""
import hashlib
import os
import pathlib
import stat
import tempfile
import zipfile

from transport import EXPECTED_SHA

MAX_ARCHIVE = 32 * 1024 * 1024
MAX_DYLIB = 4 * 1024 * 1024
NAME = "libcryptoid_pkcs11.dylib"

def verified_bytes(source):
    source = pathlib.Path(source)
    if not source.is_file() or source.stat().st_size > MAX_ARCHIVE:
        raise ValueError("Choose the official CryptoID macOS ZIP or its PKCS#11 library (max 32 MB).")
    if zipfile.is_zipfile(source):
        with zipfile.ZipFile(source) as archive:
            matches = [i for i in archive.infolist()
                       if not i.is_dir() and pathlib.PurePosixPath(i.filename).name == NAME
                       and i.file_size <= MAX_DYLIB]
            if len(matches) != 1:
                raise ValueError("The ZIP must contain exactly one compatible library.")
            with archive.open(matches[0]) as member:
                data = member.read(MAX_DYLIB + 1)
    else:
        with source.open("rb") as f:
            data = f.read(MAX_DYLIB + 1)
    if len(data) > MAX_DYLIB or hashlib.sha256(data).hexdigest() != EXPECTED_SHA:
        raise ValueError("Unsupported driver version. The expected CryptoIDA v2.1.19 ZIP library SHA-256 does not match.")
    return data

def install(source, destination):
    data = verified_bytes(source)
    destination = pathlib.Path(destination)
    parent = destination.parent
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    s = parent.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.getuid() or s.st_mode & 0o077:
        raise ValueError("Unsafe driver storage directory.")
    with tempfile.NamedTemporaryFile(dir=parent, prefix=".import-", delete=False) as temp:
        tmp = pathlib.Path(temp.name)
        try:
            os.fchmod(temp.fileno(), 0o600)
            temp.write(data)
            temp.flush()
            os.fsync(temp.fileno())
            temp.close()
            os.replace(tmp, destination)
        finally:
            tmp.unlink(missing_ok=True)
