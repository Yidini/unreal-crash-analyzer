"""Regression tests with entirely synthetic reports."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest

import crash_analyzer as app

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
FILENAME = "CrashContext.runtime-xml"


def document(runtime, engine=""):
    return ("<FGenericCrashContext><RuntimeProperties>" + runtime +
            "</RuntimeProperties><EngineData>" + engine + "</EngineData></FGenericCrashContext>")


def run(*args):
    stdout, stderr = StringIO(), StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        status = app.main(list(map(str, args)))
    return status, stdout.getvalue(), stderr.getvalue()


class Reports(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def add(self, folder, content):
        path = self.root / folder / FILENAME
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode() if isinstance(content, str) else content)
        return path

    def test_exact_example_summary_and_json(self):
        args = (EXAMPLES, "--strict", "--min-count", "2")
        rc, text, err = run(*args)
        self.assertEqual((rc, err), (0, ""))
        self.assertIn("Reports 4  Signatures 3  Duplicates 0  Skipped 0", text)
        report = json.loads(run(*args, "--json")[1])
        self.assertEqual(len(report["groups"]), 1)
        group = report["groups"][0]
        self.assertIn(group["id"], text)
        self.assertEqual((group["reason"], group["count"]), ("device_hung", 2))
        self.assertEqual(group["hardware"]["gpu_vendor"], {"NVIDIA": 1, "AMD": 1})
        self.assertEqual(report["hardware"]["gpu_vendor"]["Unknown"], 1)
        self.assertEqual(run(*args, "--json"), run(*args, "--json"))

    def test_classification_prioritizes_signed_detailed_reason(self):
        for raw in ("0x887A0006", "-2005270522", "2289696774"):
            self.assertEqual(app.reason({"GPUCrash.D3DDeviceRemovedReason": raw,
                                         "ErrorMessage": "DXGI_ERROR_DEVICE_REMOVED"}), "device_hung")
        self.assertEqual(app.reason({"ErrorMessage": "DXGI_ERROR_DEVICE_REMOVED"}), "device_removed")

    def test_identical_hash_different_reason_is_separate(self):
        groups = app.analyze(EXAMPLES)["groups"]
        self.assertEqual({g["reason"] for g in groups}, {"device_hung", "device_reset", "ensure"})
        self.assertEqual(len({g["id"] for g in groups}), 3)

    def test_guid_deduplication_and_missing_guid(self):
        for i in range(4):
            guid = "<CrashGUID>demo-guid</CrashGUID>" if i < 2 else ""
            self.add(str(i), document("<CrashType>Crash</CrashType>" + guid))
        report = app.analyze(self.root)
        self.assertEqual((report["reports"], report["duplicates"]), (3, 1))
        self.assertEqual(report["groups"][0]["basis"], "category")

    def test_symbols_ignore_addresses_and_paths(self):
        def frame(name, address):
            return app.signature({"CallStack": f"{address} App!{name}() [example.cpp:{address}]"})
        self.assertEqual(frame("Tick", "11"), frame("Tick", "22"))
        self.assertNotEqual(frame("Tick", "11"), frame("Draw", "11"))

    def test_portable_frame_ignores_load_address(self):
        def stack(base, offset):
            xml = document(f"<PCallStack>Example.exe  0x{base} + {offset}</PCallStack>")
            return app.signature(app.parse(xml.encode()))
        self.assertEqual(stack("1234", "0abc"), stack("9999", "ABC"))
        self.assertNotEqual(stack("1234", "abc"), stack("1234", "def"))
        self.assertEqual(stack("1234", "abc")[3], "module_offsets")

    def test_unknown_fields_and_paths_are_never_echoed(self):
        secret = "SensitiveSample42"
        runtime = "".join(f"<{field}>{secret}</{field}>" for field in (
            "CrashType", "CrashGUID", "CommandLine", "LoginId", "ErrorMessage",
            "PlatformName", "PCallStackHash", "Misc.PrimaryGPUBrand"))
        runtime += f"<CallStack>Demo!{secret}() [private/path.cpp:55]</CallStack>"
        self.add(secret, document(runtime, f"<RHI.RHIName>{secret}</RHI.RHIName>"))
        for args in [(), ("--json",)]:
            rc, text, err = run(self.root, *args)
            self.assertEqual(rc, 0)
            self.assertNotIn(secret, text + err)
            self.assertNotIn("private", text + err)
            self.assertIn("Unknown", text)

    def test_malformed_and_mixed_directories(self):
        self.add("broken", "<oops")
        self.add("other", "<Other/>")
        self.add("empty", document(""))
        self.add("duplicate", document("<CrashType>Crash</CrashType>" * 2))
        self.add("ok", document("<CrashType>GPUCrash</CrashType>"))
        (self.root / "ignored.xml").write_text("<a>")
        rc, text, _ = run(self.root, "--json")
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(text)["skipped"],
                         {"malformed_xml": 1, "not_context": 1, "missing_runtime": 1, "ambiguous_fields": 1})
        self.assertEqual(run(self.root, "--strict")[0], 1)

    def test_limits_and_doctype_even_in_utf16(self):
        self.add("oversize", b"x" * (app.MAX_BYTES + 1))
        self.add("nested", document("<x>" * 65 + "</x>" * 65))
        xml = '<!DOCTYPE x [<!ENTITY test "x">]>' + document("<ErrorMessage>&test;</ErrorMessage>")
        self.add("entity", xml.encode("utf-16"))
        self.assertEqual(app.analyze(self.root)["skipped"],
                         {"oversize": 1, "complex_xml": 1, "doctype": 1})

    def test_namespace_utf16_and_single_file(self):
        xml = document("<CrashType>Hang</CrashType><Misc.PrimaryGPUBrand>Intel Arc</Misc.PrimaryGPUBrand>")
        path = self.add("utf16", xml.replace("<FGenericCrashContext>", '<FGenericCrashContext xmlns="urn:test">').encode("utf-16"))
        group = app.analyze(path)["groups"][0]
        self.assertEqual(group["hardware"]["gpu_vendor"], {"Intel": 1})
        self.assertEqual(group["type"], "Hang")

    def test_empty_or_unreadable(self):
        self.assertEqual(run(self.root)[0], 1)
        rc, out, err = run(self.root / "SecretFolder")
        self.assertEqual(rc, 1)
        self.assertIn("unreadable", out)
        self.assertNotIn("SecretFolder", out + err)

    def test_invalid_option_does_not_echo_input(self):
        err = StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as stop:
            app.main(["--private-path", "SecretFolder"])
        self.assertEqual(stop.exception.code, 2)
        self.assertNotIn("SecretFolder", err.getvalue())
        self.assertNotIn("private-path", err.getvalue())


if __name__ == "__main__":
    unittest.main()
