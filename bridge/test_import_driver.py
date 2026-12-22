import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from import_driver import verified_bytes, install, NAME, MAX_DYLIB

DATA=b"synthetic test driver, not vendor code"
SHA=hashlib.sha256(DATA).hexdigest()

class ImportTests(unittest.TestCase):
    @patch("import_driver.EXPECTED_SHA",SHA)
    def test_zip_import_only_target(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); archive=root/"driver.zip"; target=root/"private"/NAME
            with zipfile.ZipFile(archive,"w") as z:
                z.writestr("upmac/"+NAME, DATA)
                z.writestr("../../never-extract", b"no")
                z.writestr("setup.pkg",b"not installed")
            install(archive,target)
            self.assertEqual(target.read_bytes(),DATA)
            self.assertEqual(target.stat().st_mode&0o777,0o600)
            self.assertFalse((root/"never-extract").exists())
            self.assertFalse((root/"private"/"setup.pkg").exists())
    @patch("import_driver.EXPECTED_SHA",SHA)
    def test_reject_wrong_hash_without_replacing(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); bad=root/"bad.dylib"; good=root/NAME
            bad.write_bytes(b"wrong"); good.write_bytes(DATA)
            with self.assertRaises(ValueError): install(bad,good)
            self.assertEqual(good.read_bytes(),DATA)
    @patch("import_driver.EXPECTED_SHA",SHA)
    def test_duplicate_or_oversize(self):
        with tempfile.TemporaryDirectory() as td:
            zpath=Path(td)/"bad.zip"
            with zipfile.ZipFile(zpath,"w") as z:
                z.writestr("a/"+NAME,DATA); z.writestr("b/"+NAME,DATA)
            with self.assertRaises(ValueError): verified_bytes(zpath)
            with zipfile.ZipFile(zpath,"w") as z:
                z.writestr(NAME,b"x"*(MAX_DYLIB+1))
            with self.assertRaises(ValueError): verified_bytes(zpath)
    @patch("import_driver.EXPECTED_SHA",SHA)
    def test_insecure_directory(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); source=root/"source"; source.write_bytes(DATA)
            dest=root/"unsafe"; dest.mkdir(mode=0o755)
            with self.assertRaises(ValueError): install(source,dest/NAME)

if __name__=="__main__": unittest.main()
