import tempfile
import unittest
from pathlib import Path

from timevault import Vault, VaultError


class TestVault(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.vault = Vault(Path(self.tmp.name) / "v.db")

    def tearDown(self):
        self.vault.close()
        self.tmp.cleanup()

    def test_create_and_read(self):
        eid, token, _ = self.vault.create("hunter2-demo")
        self.assertEqual(self.vault.read(eid, token), "hunter2-demo")

    def test_token_not_stored(self):
        # The raw DB must not contain the token or the plaintext.
        eid, token, _ = self.vault.create("super-secret-value-123")
        other = Vault(Path(self.tmp.name) / "v.db")
        raw = Path(self.tmp.name, "v.db").read_bytes()
        other.close()
        self.assertNotIn(token.encode(), raw)
        self.assertNotIn(b"super-secret-value-123", raw)

    def test_wrong_token_rejected(self):
        eid, token, _ = self.vault.create("data")
        with self.assertRaises(ValueError):
            self.vault.read(eid, token + "wrong")

    def test_max_views_one_burns(self):
        eid, token, _ = self.vault.create("once", max_views=1)
        self.assertEqual(self.vault.read(eid, token), "once")
        with self.assertRaises(VaultError):
            self.vault.read(eid, token)

    def test_max_views_two(self):
        eid, token, _ = self.vault.create("twice", max_views=2)
        self.assertEqual(self.vault.read(eid, token), "twice")
        self.assertEqual(self.vault.read(eid, token), "twice")
        with self.assertRaises(VaultError):
            self.vault.read(eid, token)

    def test_expiry(self):
        eid, token, exp = self.vault.create("short", ttl_seconds=10, now=1000.0)
        self.assertEqual(exp, 1010.0)
        self.assertEqual(self.vault.read(eid, token, now=1005.0), "short")
        with self.assertRaises(VaultError):
            self.vault.read(eid, token, now=1011.0)

    def test_expiry_boundary(self):
        eid, token, _ = self.vault.create("edge", ttl_seconds=10, now=1000.0)
        with self.assertRaises(VaultError):
            self.vault.read(eid, token, now=1010.0)

    def test_burn(self):
        eid, token, _ = self.vault.create("bye")
        self.assertTrue(self.vault.burn(eid))
        self.assertFalse(self.vault.burn(eid))
        with self.assertRaises(VaultError):
            self.vault.read(eid, token)

    def test_purge_expired(self):
        self.vault.create("a", ttl_seconds=5, now=1000.0)
        eid2, _, _ = self.vault.create("b", now=1000.0)
        self.assertEqual(self.vault.purge_expired(now=2000.0), 1)
        ids = [e.id for e in self.vault.list_entries(now=2000.0)]
        self.assertEqual(ids, [eid2])

    def test_list_metadata(self):
        eid, _, _ = self.vault.create("x", max_views=3, label="api-key", now=500.0)
        entries = self.vault.list_entries(now=600.0)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].id, eid)
        self.assertEqual(entries[0].label, "api-key")
        self.assertEqual(entries[0].views, 0)

    def test_views_counter(self):
        eid, token, _ = self.vault.create("countme")
        self.vault.read(eid, token)
        self.vault.read(eid, token)
        self.assertEqual(self.vault.list_entries()[0].views, 2)

    def test_unicode_secret(self):
        eid, token, _ = self.vault.create("pässwörd-🔑-密码")
        self.assertEqual(self.vault.read(eid, token), "pässwörd-🔑-密码")

    def test_missing_entry(self):
        with self.assertRaises(VaultError):
            self.vault.read("nope", "whatever")


if __name__ == "__main__":
    unittest.main()
