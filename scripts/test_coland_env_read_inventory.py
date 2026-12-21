"""Regression coverage for the Station environment boundary."""
import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import coland_env_read_inventory as gate


class EnvironmentBoundary(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.pg = self.root / "storage-postgres/src/lib.rs"
        self.write("storage-postgres/src/lib.rs", '#[cfg(any(test, feature = "test-support"))]\npub mod test_database;')
        self.write("server/src/process_config.rs", "fn load() { std::env::vars(); }")
        self.write("storage-postgres/src/test_database.rs", 'std::env::var("SLOTS")')
        self.write("test-support/src/native_tls.rs", 'std::env::var("SSL_CERT_FILE")')
        self.write("http/Cargo.toml", "[dev-dependencies]\ncoland-test-support.workspace = true")
        self.enterContext(patch.object(gate, "CRATES", self.root))

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def check(self):
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            return gate.check(*gate.scan()[:2])

    def test_only_runtime_gateway(self):
        self.write("http/src/policy.rs", '#[cfg(test)] fn f() { std::env::var("TEST"); }')
        self.assertEqual(self.check(), 0)
        for read in [
            'std::env::var_os("SSL_CERT_FILE")',
            'use std::env; env::var("KEY")',
            'use std::env::{var as lookup}; lookup("KEY")',
            'use std::env as process; process::vars()',
            'std::env::var(variable)',
        ]:
            with self.subTest(read=read):
                self.write("http/src/policy.rs", read)
                self.assertEqual(self.check(), 1)

    def test_harness_still_needs_explicit_values(self):
        self.write("http/src/probe.rs", '#[cfg(feature = "conformance-harness")] fn f() { std::env::var("PAUSE"); }')
        self.assertEqual(self.check(), 1)

    def test_database_module_cannot_escape_test_feature(self):
        self.pg.write_text("pub mod test_database;", encoding="utf-8")
        self.assertEqual(self.check(), 1)

    def test_test_support_cannot_become_a_runtime_dependency(self):
        self.write("http/Cargo.toml", '[dependencies]\nfixture = { package = "coland-test-support" }')
        self.assertEqual(self.check(), 1)
