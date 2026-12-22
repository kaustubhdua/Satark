"""Adversarial regressions for file_guard/pickle_scan.py (kept in step with web/tests/security-review-overnight.test.mjs).

Fixtures are serialised by hand as bytes; nothing here ever unpickles or loads anything.
"""
import json
import random
import shutil
import struct
import subprocess
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from file_guard.pickle_scan import classify_import, inspect_pickle_file, parse_npy_header  # noqa: E402

EVASIONS = [
    ("collections", "abc.sys"), ("numpy", "os.system"), ("numpy", "lib.npyio.os.system"), ("functools", "sys.modules"),
    ("joblib", "subprocess.Popen"), ("torch", "os.system"), ("x", "a.builtins.eval"), ("pathlib", "os.system"),
    ("posixpath", "os.system"), ("_operator", "attrgetter"), ("_operator", "methodcaller"), ("builtins", "map"),
    ("codecs", "open"), ("pathlib", "Path.write_text"), ("argparse", "FileType"), ("numpy", "save"), ("numpy", "fromfile"),
    ("numpy", "memmap"), ("pandas", "read_csv"), ("pandas", "eval"), ("torch", "save"), ("huggingface_hub", "hf_hub_download"),
    ("_posixsubprocess", "fork_exec"), ("pydoc", "pipepager"), ("builtins", "__build_class__"), ("numpy", "__builtins__"),
    ("sklearn.datasets", "fetch_openml"), ("keras.layers", "Lambda"), ("tensorflow.io", "read_file"),
]
BENIGN = [
    ("collections", "OrderedDict"), ("torch._utils", "_rebuild_tensor_v2"), ("numpy.core.multiarray", "_reconstruct"),
    ("sklearn.linear_model._logistic", "LogisticRegression"), ("scipy.signal._ltisys", "TransferFunction"),
    ("scipy.sparse._csr", "csr_matrix"), ("torch.nn.modules.linear", "Linear"), ("builtins", "set"),
    ("numpy.random._pickle", "__randomstate_ctor"), ("pandas.core.frame", "DataFrame"),
]


def _short_unicode(text: str) -> bytes:
    raw = text.encode()
    return b"\x8c" + bytes([len(raw)]) + raw


class PickleHardeningTests(unittest.TestCase):
    def test_dotted_name_evasions_are_dangerous(self):
        for module, name in EVASIONS:
            with self.subTest(f"{module}.{name}"):
                self.assertEqual(classify_import(module, name)["risk"], "dangerous")

    def test_ordinary_model_imports_stay_out_of_the_dangerous_group(self):
        for module, name in BENIGN:
            with self.subTest(f"{module}.{name}"):
                self.assertNotEqual(classify_import(module, name)["risk"], "dangerous")

    def test_real_stack_global_stream_with_dotted_name(self):
        data = b"\x80\x04" + _short_unicode("numpy") + _short_unicode("os.system") + b"\x93" + _short_unicode("echo hi") + b"\x85R."
        result = inspect_pickle_file(data, "model.pkl")
        self.assertTrue(any(f["code"] == "PICKLE_DANGEROUS_IMPORT" and f["severity"] == "high" for f in result["findings"]))

    def test_enormous_reused_module_name_is_truncated_and_fast(self):
        big = 1024 * 1024
        parts = [b"\x80\x04", b"X" + struct.pack("<I", big), b"a" * big, b"\x94"]
        for i in range(200):
            parts += [b"h\x00", _short_unicode(f"n{i}"), b"\x930"]
        parts.append(b"N.")
        started = time.monotonic()
        result = inspect_pickle_file(b"".join(parts), "model.pkl")
        self.assertLess(time.monotonic() - started, 5)
        for item in result["details"]["imports"]:
            self.assertLessEqual(len(item["full"]), 600)
        self.assertTrue(any(f["code"] == "PICKLE_DANGEROUS_IMPORT" for f in result["findings"]))

    def test_numpy_header_cannot_cause_regex_backtracking(self):
        header = b"'descr':[" * 12_000
        data = b"\x93NUMPY\x02\x00" + struct.pack("<I", len(header)) + header
        started = time.monotonic()
        result = parse_npy_header(data)
        self.assertLess(time.monotonic() - started, 0.5)
        self.assertIn("error", result)
        good = b"{'descr': [('a', '<i4'), ('b', '|O')], 'fortran_order': False, 'shape': (3,), }" + b" " * 40 + b"\n"
        ok = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(good)) + good
        self.assertTrue(parse_npy_header(ok)["object"])

    def test_random_and_mutated_streams_stay_within_the_time_box(self):
        rng = random.Random(0xC0FFEE)
        seeds = [b"\x80\x04" + _short_unicode("os") + _short_unicode("system") + b"\x93\x85R.", b"\x80\x02cos\nsystem\n(X\x01\x00\x00\x00xtR.",
                 b"PK\x03\x04" + bytes(60), b"\x93NUMPY\x01\x00 \x00" + bytes(40)]
        started = time.monotonic()
        runs = 0
        while time.monotonic() - started < 3 and runs < 400:
            base = bytearray(rng.randbytes(rng.randint(1, 300)) if rng.random() < 0.5 else rng.choice(seeds))
            for _ in range(rng.randint(1, 5)):
                base[rng.randrange(len(base))] = rng.randrange(256)
            one = time.monotonic()
            inspect_pickle_file(bytes(base), rng.choice(["a.pkl", "a.pt", "a.npz", "a.npy", "a.bin", "a.joblib"]))
            self.assertLess(time.monotonic() - one, 3)
            runs += 1
        self.assertGreater(runs, 30)

    @unittest.skipUnless(shutil.which("node"), "node is needed for the JS parity check")
    def test_javascript_and_python_classifiers_agree_on_the_hardened_cases(self):
        pairs = EVASIONS + BENIGN
        script = (
            "import { classifyImport } from 'file:///" + (ROOT / "web" / "src" / "lib" / "pickle-guard.mjs").as_posix() + "';"
            "const pairs = JSON.parse(process.argv[1]);"
            "console.log(JSON.stringify(pairs.map(([m, n]) => classifyImport(m, n).risk)));"
        )
        out = subprocess.run(["node", "--input-type=module", "-e", script, json.dumps(pairs)], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        js = json.loads(out.stdout)
        py = [classify_import(m, n)["risk"] for m, n in pairs]
        self.assertEqual(js, py)


if __name__ == "__main__":
    unittest.main()
