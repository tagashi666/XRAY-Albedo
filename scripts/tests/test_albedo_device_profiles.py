"""Opt-in mobile compatibility without changing historical device fixtures."""

import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch


def load(name):
    path = Path(__file__).resolve().parents[1] / (name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


base = load("run-v07-apple-protocol-fixture")
apple = load("run-v08-apple-acceptance-fixture")
trial = load("run-v012-tun-fixture")
matrix = load("run-v09-android-device-matrix")


class AlbedoDeviceTests(unittest.TestCase):
    def test_reference_requires_clean_stamp_even_with_matching_hash(self):
        path = Path(__file__)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()

        def stamp(commit, dirty="false"):
            return f"build\tvcs.revision={commit}\nbuild\tvcs.modified={dirty}\n"

        with patch.object(base.subprocess, "check_output", return_value=stamp(base.REFERENCE)):
            base.verify_reference(path)
            with self.assertRaisesRegex(ValueError, "v26.12.22"):
                base.verify_reference(path, digest, albedo=True)
        with patch.object(base.subprocess, "check_output", return_value=stamp(base.ALBEDO_REFERENCE)):
            base.verify_reference(path, digest, albedo=True)
            with self.assertRaisesRegex(ValueError, "v26.11.9"):
                base.verify_reference(path)
        with patch.object(base.subprocess, "check_output", return_value=stamp(base.ALBEDO_REFERENCE, "true")):
            with self.assertRaisesRegex(ValueError, "v26.12.22"):
                base.verify_reference(path, albedo=True)

    @unittest.skipUnless(shutil.which("openssl"), "requires openssl")
    def test_combined_and_trial_profiles(self):
        for writer, options in [(apple.write_legacy, {}), (trial.configure, {}),
                                (trial.configure, {"stream_one": True})]:
            with self.subTest(writer=writer.__name__, options=options), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                writer(root, "127.0.0.1", 18001, 18002, 18003, protocol="both", port=None,
                       mode="smoke", probe_host="fixture.test", **options)
                path = root / "v07-probe.json"
                before = json.loads(path.read_text())
                base.prepare_albedo_profiles(path)
                after = json.loads(path.read_text())
                for old, new in zip(before["cases"], after["cases"], strict=True):
                    config = json.loads(old.pop("configJSON"))
                    client = config["outbounds"][0]
                    endpoint, = client["settings"]["vnext"]
                    user, = endpoint.pop("users")
                    client["settings"] = {**endpoint, **user}
                    self.assertEqual(config, json.loads(new.pop("configJSON")))
                    self.assertEqual(old, new)
                base.prepare_albedo_profiles(path)

    def test_refuse_ambiguous_endpoint_without_rewriting(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "probe.json"
            outbound = {"protocol": "vless", "settings": {"vnext": [{}, {}]}}
            original = json.dumps({"cases": [{"configJSON": json.dumps({"outbounds": [outbound]})}]})
            path.write_text(original)
            with self.assertRaisesRegex(ValueError, "one legacy VLESS endpoint"):
                base.prepare_albedo_profiles(path)
            self.assertEqual(path.read_text(), original)

    def test_only_probe_uid_for_both_connect_paths(self):
        for enabled in (False, True):
            device = matrix.Device("serial", "adb", ".albedo" if enabled else ".v09", None,
                                   probe_only=enabled)
            with patch.object(device, "shell") as shell:
                for command in ("connect", "rapid-stop", "disconnect"):
                    device.command(device.host, command)
                    args = shell.call_args.args
                    if enabled and command != "disconnect":
                        self.assertEqual(args[-3:], ("--ez", "probe-only", "true"))
                    else:
                        self.assertNotIn("probe-only", args)
        with patch.object(device, "shell"), patch.object(device, "wait", return_value={"state": "running"}):
            with self.assertRaisesRegex(RuntimeError, "probe-only"):
                device.start("file-descriptor")


if __name__ == "__main__":
    unittest.main()
