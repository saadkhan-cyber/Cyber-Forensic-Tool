"""Vercel/local storage behavior tests. Run with: python -m unittest discover tests"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import config, db  # noqa: E402


class StoragePathTests(unittest.TestCase):
    def setUp(self):
        self.old_path = db._path
        self.old_ready = db._ready
        self.old_data_dir = config.DATA_DIR
        db._path = None
        db._ready = False

    def tearDown(self):
        db._path = self.old_path
        db._ready = self.old_ready
        config.DATA_DIR = self.old_data_dir

    def test_vercel_uses_tmp_without_creating_deployed_data_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            config.DATA_DIR = Path(tmp) / "read-only-app-data"
            with mock.patch.dict(os.environ, {"VERCEL": "1"}, clear=False):
                path = db._db_path()
            self.assertEqual(path, Path("/tmp/forensic.db"))
            self.assertFalse(config.DATA_DIR.exists())

    def test_local_uses_data_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            config.DATA_DIR = Path(tmp) / "data"
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("VERCEL", None)
                os.environ.pop("FORENSIC_DB", None)
                path = db._db_path()
            self.assertEqual(path, config.DATA_DIR / "forensic.db")
            self.assertTrue(config.DATA_DIR.exists())

    def test_vercel_settings_are_not_written_to_read_only_env_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            original_env_file = config.ENV_FILE
            config.ENV_FILE = Path(tmp) / ".env"
            try:
                with mock.patch.dict(os.environ, {"VERCEL": "1"}, clear=False):
                    with self.assertRaisesRegex(RuntimeError, "Vercel cannot save settings"):
                        config.set_values({"SUPABASE_URL": "https://example.supabase.co"})
                self.assertFalse(config.ENV_FILE.exists())
            finally:
                config.ENV_FILE = original_env_file


if __name__ == "__main__":
    unittest.main()
