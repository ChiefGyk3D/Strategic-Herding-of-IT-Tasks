"""Transaction properties required by the store migration."""

import sqlite3
import tempfile
import unittest
from pathlib import Path

import _bootstrap  # noqa: F401
from v1_fixture import build_v1_store, verify_v1_fixture


class MigrationTransactionTests(unittest.TestCase):
    def test_user_version_is_rolled_back_with_transaction(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'store.sqlite3'
            build_v1_store(path)
            conn = sqlite3.connect(path, isolation_level=None)
            try:
                conn.execute('BEGIN IMMEDIATE')
                conn.execute('PRAGMA user_version = 2')
                self.assertEqual(conn.execute('PRAGMA user_version').fetchone()[0], 2)
                conn.execute('ROLLBACK')
                self.assertEqual(conn.execute('PRAGMA user_version').fetchone()[0], 1)
            finally:
                conn.close()
            self.assertTrue(verify_v1_fixture(path))


if __name__ == '__main__':
    unittest.main()
