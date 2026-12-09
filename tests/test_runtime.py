import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from build_rootfs import dependencies
from runtime_check import validate
from audit_image import coverage


class RuntimeClosureTests(unittest.TestCase):
    def test_extracts_libraries_and_elf_interpreter_without_virtual_entries(self):
        text = ("linux-vdso.so.1 (0x1234)\n"
                "libssl.so.3 => /opt/pqtls/lib/libssl.so.3 (0x1234)\n"
                "libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x1234)\n"
                " /lib64/ld-linux-x86-64.so.2 (0x1234)\n")
        self.assertEqual(dependencies(text), {
            "/opt/pqtls/lib/libssl.so.3", "/lib/x86_64-linux-gnu/libc.so.6",
            "/lib64/ld-linux-x86-64.so.2",
        })

    def test_missing_dependency_fails_closed(self):
        with self.assertRaises(ValueError):
            dependencies("libssl.so.3 => not found\n")

    def test_runtime_rejects_untracked_elf_and_modified_libraries(self):
        manifest = {"files": {"/usr/sbin/nginx": {"sha256": "a"}}, "packages": {"nginx": {}}}
        errors = validate({"usr/sbin/nginx": "b", "bin/sh": "c"},
                          {"usr/sbin/nginx", "bin/sh"}, manifest)
        self.assertIn("Unexpected runtime utility: bin/sh", errors)
        self.assertIn("Missing or modified manifested file: /usr/sbin/nginx", errors)
        self.assertIn("ELF file without provenance: bin/sh", errors)

    def test_empty_scan_cannot_be_reported_as_zero_vulnerabilities(self):
        runtime = {"manifest": {"packages": {"libc6:amd64": {}}, "source_built_openssl": "3.5.10"}}
        with self.assertRaises(ValueError):
            coverage(runtime, {"Results": []}, {"components": []})
