"""The image carries the server modules and the grange package (plan phase 0)."""
import importlib
import importlib.util
import os
import unittest


class LayoutTest(unittest.TestCase):
    def test_grange_package_imports(self):
        importlib.import_module("grange")

    def test_freshness_imports(self):
        importlib.import_module("freshness")

    def test_entry_scripts_are_present(self):
        # Present, not imported: healthcheck.py makes a request and entrypoint.py
        # execs a command as soon as they run.
        for name in ("check_config", "entrypoint", "healthcheck", "server"):
            self.assertIsNotNone(importlib.util.find_spec(name), name)

    @unittest.skipUnless(os.path.isdir("/app/grange"), "about the image: the host run has no /app")
    def test_python_files_are_compiled_when_the_image_is_built(self):
        """R8.15. Each module's compiled file is there and matches its source,
        so Python uses it and neither recompiles nor tries to write one. The
        healthcheck is a Python start every 2 seconds; without this each start
        recompiled what it imported and left the kernel a new cache entry per
        module."""
        names = ("json", "urllib.request", "http.client", "socket", "threading",       # the standard library
                 "freshness", "grange", "grange.state", "grange.gossip", "grange.tailnet")
        for name in names:
            module = importlib.import_module(name)
            cached = importlib.util.cache_from_source(module.__file__)
            self.assertTrue(os.path.exists(cached), f"{name}: no compiled file at {cached}")
            with open(cached, "rb") as f:
                head = f.read(16)
            source = os.stat(module.__file__)
            self.assertEqual(int.from_bytes(head[4:8], "little"), 0, f"{name}: not a timestamp-checked file")
            self.assertEqual(int.from_bytes(head[8:12], "little"), int(source.st_mtime) & 0xFFFFFFFF,
                             f"{name}: compiled from a different version of its source")
            self.assertEqual(int.from_bytes(head[12:16], "little"), source.st_size & 0xFFFFFFFF, name)


if __name__ == "__main__":
    unittest.main()
