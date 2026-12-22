"""Static, bounded inspection of Python pickle data and pickle-based model files.

Covers raw pickles (.pkl/.pickle), joblib files (raw or zlib/gzip/bz2/lzma/xz compressed),
PyTorch checkpoints (ZIP with data.pkl, and the legacy magic-number format) and NumPy
.npy/.npz files that embed pickled Python objects.

Nothing is ever unpickled or executed: opcodes are decoded with ``pickletools.genops`` and a
small, inert stack/memo model tracks just enough to read STACK_GLOBAL arguments and the size of
joblib's inline array data. ``pickle.load``/``pickle.loads`` are never called. Mirrors
web/src/lib/pickle-guard.mjs. A clean result is never a safety guarantee.
"""
from __future__ import annotations

import bz2
import io
import lzma
import pickletools
import re
import time
import zipfile
import zlib
from pathlib import PurePath

MAX_INSPECT_BYTES = 64 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024
MAX_OPS = 5_000_000
MAX_STREAMS = 64
MAX_MEMBERS = 16
MAX_SECONDS = 4.0
MAX_STACK_ITEMS = 1_000_000
MAX_MARK_DEPTH = 100_000
MAX_MEMO_ENTRIES = 1_000_000
MAX_CONTAINER_ITEMS = 256
MAX_NESTED_DEPTH = 4
MAX_REPORTED_IMPORTS = 200
MAX_IMPORT_ENTRIES = 20_000
MAX_NAME_CHARS = 300
MAX_NPY_HEADER_BYTES = 64 * 1024

PICKLE_EXTENSIONS = {".pkl", ".pickle", ".joblib", ".pt", ".pth", ".ckpt", ".bin", ".npy", ".npz", ".sav"}
_NAMED_PICKLE_EXTENSIONS = {".pkl", ".pickle", ".joblib", ".pt", ".pth", ".ckpt", ".sav"}
_TORCH_ZIP_EXTENSIONS = {".pt", ".pth", ".ckpt", ".bin", ".pkl", ".tar"}

# ------------------------------------------------------------------ import classification

_COMPAT_MODULES = {"__builtin__": "builtins", "copy_reg": "copyreg", "cPickle": "pickle", "exceptions": "builtins"}

_DANGER_GROUPS = [
    ("run system commands", ["os", "posix", "nt", "subprocess", "pty", "commands", "popen2", "platform",
                             "multiprocessing", "asyncio", "signal", "pexpect", "sh"]),
    ("run hidden Python code", ["builtins.eval", "builtins.exec", "builtins.execfile", "builtins.compile",
                                "builtins.__import__", "code", "codeop", "runpy", "importlib", "imp", "zipimport",
                                "pkgutil", "timeit", "cProfile", "profile", "trace", "pdb", "bdb", "marshal",
                                "ctypes", "_ctypes", "types.CodeType", "types.FunctionType", "types.LambdaType",
                                "types.MethodType", "types.ModuleType", "dill", "cloudpickle", "numpy.testing",
                                "numpy.f2py", "numpy.distutils", "numpy.ctypeslib", "torch.utils.cpp_extension",
                                "torch.jit", "torch.package", "torch._dynamo", "torch.compile", "torch._inductor",
                                "torch.utils.bottleneck", "torch.utils.collect_env", "dataclasses.make_dataclass",
                                "typing.ForwardRef", "typing.get_type_hints", "typing._eval_type", "logging.config",
                                "pydoc", "lib2to3", "distutils", "setuptools", "pip", "ensurepip", "venv", "cmd",
                                "idlelib", "doctest", "unittest", "rlcompleter", "faulthandler", "pstats", "IPython",
                                "ipykernel", "jupyter_client", "nbconvert", "cffi", "_posixsubprocess", "_winapi",
                                "msvcrt", "winreg", "_winreg", "pandas.eval", "keras.layers.Lambda",
                                "tf_keras.layers.Lambda", "tensorflow.keras.layers.Lambda"]),
    ("reach into other code to call it", ["builtins.getattr", "builtins.setattr", "builtins.delattr",
                                          "builtins.globals", "builtins.locals", "builtins.vars",
                                          "operator.attrgetter", "operator.methodcaller", "operator.call", "_operator.attrgetter",
                                          "_operator.methodcaller", "_operator.call", "builtins.map", "builtins.filter",
                                          "builtins.next", "builtins.iter", "builtins.dir", "builtins.hasattr",
                                          "builtins.super", "builtins.classmethod", "builtins.staticmethod",
                                          "builtins.property", "builtins.print", "builtins.format",
                                          "builtins.__build_class__", "builtins.__loader__", "builtins.__spec__"]),
    ("read, change or delete files", ["builtins.open", "builtins.file", "io.open", "io.FileIO", "io.open_code",
                                      "_io", "shutil", "tempfile", "glob", "fileinput", "codecs.open", "codecs.EncodedFile",
                                      "argparse.FileType", "zipfile", "tarfile", "sqlite3", "scipy.io", "numpy.save",
                                      "numpy.savez", "numpy.savez_compressed", "numpy.savetxt", "numpy.fromfile",
                                      "numpy.memmap", "numpy.loadtxt", "numpy.genfromtxt", "numpy.fromregex",
                                      "numpy.DataSource", "numpy.lib.format", "numpy.lib._datasource",
                                      "numpy.core.records.fromfile", "torch.save", "joblib.dump",
                                      "joblib.numpy_pickle.dump", "sklearn.externals.joblib.dump"]),
    ("connect to the internet or open web pages", ["socket", "_socket", "ssl", "urllib", "urllib2", "urllib3",
                                                   "http", "httplib", "ftplib", "smtplib", "telnetlib", "poplib",
                                                   "imaplib", "nntplib", "xmlrpc", "xmlrpclib", "requests", "httpx",
                                                   "aiohttp", "webbrowser", "paramiko", "sklearn.datasets",
                                                   "huggingface_hub.hf_hub_download",
                                                   "huggingface_hub.snapshot_download", "huggingface_hub.login",
                                                   "huggingface_hub.HfApi", "keras.utils.get_file", "tensorflow.io",
                                                   "tensorflow.python.lib.io", "tensorflow.python.ops.gen_io_ops",
                                                   "keras.models.load_model", "tensorflow.keras.models.load_model"]),
    ("load another file that can hide code", ["pickle", "_pickle", "shelve", "joblib.load",
                                              "joblib.numpy_pickle.load", "torch.load", "torch.serialization.load",
                                              "torch.hub", "torch.storage._load_from_bytes", "numpy.load",
                                              "sklearn.externals.joblib.load",
                                              "sklearn.externals.joblib.numpy_pickle.load", "joblib.Parallel",
                                              "joblib.parallel", "joblib.externals",
                                              "numpy.lib.npyio", "numpy.lib._npyio_impl", "pandas.read_pickle",
                                              "pandas.io.pickle"]),
    ("control the Python program itself", ["sys", "builtins.breakpoint", "builtins.input", "builtins.raw_input",
                                           "builtins.exit", "builtins.quit", "builtins.help", "gc", "atexit", "site",
                                           "sysconfig", "resource", "threading", "_thread", "thread", "concurrent"]),
]
_DANGEROUS = [(prefix, reason) for reason, prefixes in _DANGER_GROUPS for prefix in prefixes]
# Pattern rules for families too wide to list one by one (kept identical to web/src/lib/pickle-guard.mjs).
_DANGER_PATTERNS = [
    (re.compile(r"^pathlib\.(?:\w+\.)*(?:write_text|write_bytes|open|unlink|rmdir|rename|replace|touch|mkdir|symlink_to"
                r"|hardlink_to|chmod|lchmod|read_text|read_bytes|glob|rglob|iterdir|walk)$"),
     "read, change or delete files"),
    (re.compile(r"^pandas\.(?:read_\w+|io\.(?!pickle)\S+|(?:\w+\.)*to_(?:csv|pickle|json|excel|parquet|hdf|sql|feather"
                r"|stata|html|latex|markdown|xml|clipboard|orc|gbq))$"),
     "read, change or delete files"),
    (re.compile(r"(?:^|\.)(?:from_pretrained|hf_hub_download|snapshot_download|cached_download|push_to_hub|upload_file"
                r"|upload_folder|load_dataset)$"),
     "connect to the internet or open web pages"),
    (re.compile(r"^(?:tensorflow|keras|tf_keras)\b.*(?:\.Lambda$|lambda_layer|load_model$|get_file$|gen_io_ops|py_func$"
                r"|py_function$|PyFunc)"),
     "run hidden Python code"),
]
_EXCEPTION_NAME = re.compile(r"^[A-Z]\w*(?:Error|Exception|Warning|Exit|Interrupt)$")

_SAFE_IMPORTS = {
    "collections.OrderedDict", "collections.defaultdict", "collections.Counter", "collections.deque",
    "copyreg._reconstructor", "copyreg.__newobj__", "copyreg.__newobj_ex__", "_codecs.encode",
    "builtins.set", "builtins.frozenset", "builtins.slice", "builtins.complex", "builtins.bytearray", "builtins.range",
    "builtins.bytes", "builtins.str", "builtins.int", "builtins.float", "builtins.bool", "builtins.dict",
    "builtins.list", "builtins.tuple", "builtins.object",
    "datetime.datetime", "datetime.date", "datetime.time", "datetime.timedelta", "datetime.timezone",
    "decimal.Decimal", "fractions.Fraction", "uuid.UUID",
    "torch._utils._rebuild_tensor", "torch._utils._rebuild_tensor_v2", "torch._utils._rebuild_tensor_v3",
    "torch._utils._rebuild_parameter", "torch._utils._rebuild_parameter_with_state", "torch._utils._rebuild_qtensor",
    "torch._utils._rebuild_sparse_tensor", "torch._utils._rebuild_meta_tensor_no_storage",
    "torch._utils._rebuild_nested_tensor", "torch._utils._rebuild_device_tensor_from_numpy",
    "torch._utils._rebuild_wrapper_subclass", "torch._utils._rebuild_device_tensor_from_cpu_tensor",
    "torch._tensor._rebuild_from_type", "torch._tensor._rebuild_from_type_v2", "torch.Size", "torch.device",
    "torch.serialization._get_layout", "torch.nn.parameter.Parameter",
    "numpy.core.multiarray._reconstruct", "numpy._core.multiarray._reconstruct", "numpy.core.multiarray.scalar",
    "numpy._core.multiarray.scalar", "numpy.dtype", "numpy.ndarray", "numpy.core.numeric._frombuffer",
    "numpy._core.numeric._frombuffer", "numpy.ma.core._mareconstruct", "numpy.random._pickle.__randomstate_ctor",
    "numpy.random._pickle.__generator_ctor", "numpy.random._pickle.__bit_generator_ctor",
    "joblib.numpy_pickle.NumpyArrayWrapper", "joblib.numpy_pickle.NDArrayWrapper", "joblib.numpy_pickle.ZNDArrayWrapper",
    "sklearn.externals.joblib.numpy_pickle.NumpyArrayWrapper", "sklearn.externals.joblib.numpy_pickle.NDArrayWrapper",
    "sklearn.externals.joblib.numpy_pickle.ZNDArrayWrapper",
}
_SAFE_PATTERNS = [
    re.compile(r"^torch\.\w*Storage$"),
    re.compile(r"^torch\.(float|double|half|bfloat16|uint8|uint16|uint32|uint64|int8|int16|int32|int64|short|int|long"
               r"|bool|complex32|complex64|complex128|cfloat|cdouble|chalf|qint8|quint8|qint32|quint4x2|quint2x4"
               r"|float16|float32|float64|float8_\w+|bits\w+)$"),
    re.compile(r"^torch\.(strided|sparse_coo|sparse_csr|sparse_csc|sparse_bsr|sparse_bsc|_mkldnn|per_tensor_affine"
               r"|per_channel_affine|per_tensor_symmetric|per_channel_symmetric|per_channel_affine_float_qparams"
               r"|contiguous_format|channels_last|channels_last_3d|preserve_format)$"),
    re.compile(r"^numpy\.dtypes\.\w+DType$"),
]
_LIBRARY_PREFIXES = [
    "numpy", "torch", "sklearn", "scipy", "pandas", "xgboost", "lightgbm", "catboost", "transformers", "tokenizers",
    "sentence_transformers", "huggingface_hub", "keras", "tensorflow", "tf_keras", "jax", "jaxlib", "flax", "joblib",
    "statsmodels", "collections", "datetime", "functools", "enum", "typing", "argparse", "pathlib", "omegaconf",
    "pytorch_lightning", "lightning", "lightning_fabric", "timm", "torchvision", "torchaudio", "torchtext", "peft",
    "accelerate", "diffusers", "safetensors", "gensim", "nltk", "spacy", "fastai", "numbers", "decimal", "re",
    "copyreg", "_codecs", "codecs", "dataclasses", "uuid", "fractions",
]


def _under(full: str, prefix: str) -> bool:
    return full == prefix or full.startswith(prefix + ".")


def _dangerous_reason(path: str):
    for prefix, reason in _DANGEROUS:
        if _under(path, prefix):
            return reason
    for pattern, reason in _DANGER_PATTERNS:
        if pattern.search(path):
            return reason
    return None


def classify_import(raw_module, raw_name) -> dict:
    """Classify one imported callable: risk is dangerous / unknown / library / safe. Never imports anything.

    Python resolves a dotted `name` by walking attributes (protocol 4 STACK_GLOBAL), so "numpy" + "os.system" is
    really os.system: every tail of a dotted name is judged on its own as well as the whole path.
    """
    module_text = str(raw_module)
    module = _COMPAT_MODULES.get(module_text, module_text)
    name = str(raw_name)
    if len(module) > MAX_NAME_CHARS or len(name) > MAX_NAME_CHARS:
        m = module[:100] + ("..." if len(module) > 100 else "")
        n = name[:100] + ("..." if len(name) > 100 else "")
        return {"module": m, "name": n, "full": f"{m}.{n} ({len(module)} + {len(name)} characters)", "risk": "dangerous",
                "reason": "use names far too long to be real Python names, which only serves to hide or crash a checker"}
    full = f"{module}.{name}"

    def out(risk, reason):
        return {"module": module, "name": name, "full": full, "risk": risk, "reason": reason}

    if not module or not name:
        return out("unknown", "has an empty module or function name")
    segments = name.split(".")
    dunder = any(seg.startswith("__") for seg in segments)
    if len(segments) > 1 and dunder:
        return out("dangerous", "reach into hidden parts of Python")
    direct = _dangerous_reason(full)
    if direct:
        return out("dangerous", direct)
    if len(segments) > 1:
        for i in range(len(segments)):
            tail = _dangerous_reason(".".join(segments[i:]))
            if tail:
                return out("dangerous", tail)
    if full in _SAFE_IMPORTS or any(p.match(full) for p in _SAFE_PATTERNS):
        return out("safe", "is a standard building block for saved data")
    if dunder and module != "__main__":
        return out("dangerous", "reach into hidden parts of Python")
    if module == "builtins" and name != "type" and not _EXCEPTION_NAME.match(name):
        return out("dangerous", "reach into core Python functions that real model files do not need")
    if any(_under(module, p) for p in _LIBRARY_PREFIXES):
        return out("library", "belongs to a common data or machine-learning library")
    return out("unknown", "is not a recognised part of common model formats")


# ------------------------------------------------------------------ opcode walk

class _Stop(Exception):
    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind  # "malformed" | "limit"


def _malformed(msg):
    return _Stop("malformed", msg)


def _limited(msg):
    return _Stop("limit", msg)


_OTHER = ("other",)
_COUNTED = {"GLOBAL", "STACK_GLOBAL", "INST", "OBJ", "REDUCE", "BUILD", "NEWOBJ", "NEWOBJ_EX", "EXT1", "EXT2", "EXT4",
            "PERSID", "BINPERSID", "NEXT_BUFFER"}
_PUSH_OTHER = {"NONE", "NEWTRUE", "NEWFALSE", "EMPTY_SET", "NEXT_BUFFER", "BINFLOAT", "FLOAT", "BINBYTES",
               "SHORT_BINBYTES", "BINBYTES8", "BYTEARRAY8"}
_PUSH_STR = {"STRING", "BINSTRING", "SHORT_BINSTRING", "UNICODE", "BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8"}
_PUSH_INT = {"INT", "LONG", "BININT", "BININT1", "BININT2", "LONG1", "LONG4"}


def _new_record():
    return {"imports": {}, "counts": {}, "protocol": 0, "embedded": 0, "extensions": 0}


def _record_import(rec, module, name):
    c = classify_import(module, name)
    prev = rec["imports"].get(c["full"])
    if prev:
        prev["count"] += 1
    else:
        if len(rec["imports"]) >= MAX_IMPORT_ENTRIES:
            raise _limited("the pickle names too many different Python functions to list them all")
        rec["imports"][c["full"]] = dict(c, count=1)
    return c


def _merge(acc, rec):
    for key, value in rec["imports"].items():
        if key in acc["imports"]:
            acc["imports"][key]["count"] += value["count"]
        else:
            acc["imports"][key] = dict(value)
    for key, value in rec["counts"].items():
        acc["counts"][key] = acc["counts"].get(key, 0) + value
    acc["protocol"] = max(acc["protocol"], rec["protocol"])
    acc["embedded"] += rec["embedded"]
    acc["extensions"] += rec["extensions"]


def _cap(items):
    return items[:MAX_CONTAINER_ITEMS]


def _dict_get(d, key):
    if isinstance(d, dict) and d.get("t") == "dict":
        for k, v in d["entries"]:
            if isinstance(k, dict) and k.get("t") == "str" and k["v"] == key:
                return v
    return None


def _is_global(v):
    return isinstance(v, dict) and v.get("t") == "global"


def _dtype_info(v):
    if not (isinstance(v, dict) and v.get("t") == "call" and _is_global(v["fn"]) and v["fn"]["name"] == "dtype"
            and _under(v["fn"]["module"], "numpy")):
        return None
    args = v.get("args")
    first = args["items"][0] if isinstance(args, dict) and args.get("t") == "tuple" and args["items"] else None
    if not (isinstance(first, dict) and first.get("t") == "str"):
        return None
    m = re.fullmatch(r"([A-Za-z?])(\d*)", first["v"])
    if not m:
        return None
    itemsize = int(m.group(2)) if m.group(2) else None
    state = v.get("state")
    if isinstance(state, dict) and state.get("t") == "tuple" and len(state["items"]) > 5:
        elsize = state["items"][5]
        if isinstance(elsize, dict) and elsize.get("t") == "int" and elsize["v"] > 0:
            itemsize = elsize["v"]
    return {"object": m.group(1) == "O", "itemsize": itemsize}


def _is_joblib_wrapper(v):
    return (isinstance(v, dict) and v.get("t") == "call" and _is_global(v["fn"])
            and v["fn"]["name"] == "NumpyArrayWrapper" and re.search(r"(^|\.)numpy_pickle$", v["fn"]["module"]))


def _parse_stream(data: bytes, start: int, acc: dict, rec: dict, depth: int):
    """Walk one pickle stream with pickletools.genops. Returns (ok, end, error)."""
    stream = io.BytesIO(data)
    stream.seek(start)
    length = len(data)
    stack: list = []
    metastack: list = []
    memo: dict = {}

    def pop():
        if not stack:
            raise _malformed("an instruction uses a value that is not there (stack underflow)")
        return stack.pop()

    def top():
        if not stack:
            raise _malformed("an instruction uses a value that is not there (stack underflow)")
        return stack[-1]

    def push(v):
        if len(stack) >= MAX_STACK_ITEMS:
            raise _limited("the pickle is too large to walk completely")
        stack.append(v)

    def pop_mark():
        nonlocal stack
        if not metastack:
            raise _malformed("a closing instruction has no matching MARK")
        items = stack
        stack = metastack.pop()
        return items

    def memo_put(k, v):
        if k not in memo and len(memo) >= MAX_MEMO_ENTRIES:
            raise _limited("the pickle remembers too many values to walk completely")
        memo[k] = v

    def call_of(fn, args):
        return {"t": "call", "fn": fn if _is_global(fn) else _OTHER, "args": args, "state": None}

    ops = pickletools.genops(stream)
    try:
        while True:
            if stream.tell() >= length:
                raise _malformed("an embedded pickle ends before its STOP marker" if depth
                                 else "the pickle ends before its STOP marker")
            acc["ops"] += 1
            if acc["ops"] > MAX_OPS:
                raise _limited("the pickle has too many instructions to walk completely")
            if (acc["ops"] & 0x1FFF) == 0 and time.monotonic() > acc["deadline"]:
                raise _limited("the time limit for checking this file was reached")
            try:
                opcode, arg, at = next(ops)
            except StopIteration:
                raise _malformed("the pickle ends before its STOP marker")
            except (ValueError, UnicodeDecodeError, OverflowError, EOFError) as exc:
                text = str(exc)
                if "unknown" in text and "opcode" in text:
                    raise _malformed(f"unknown instruction byte at byte {stream.tell() - 1}")
                raise _malformed(f"an instruction is damaged or cut off (byte {stream.tell()})")
            name = opcode.name
            if name in _COUNTED:
                rec["counts"][name] = rec["counts"].get(name, 0) + 1
            if name == "PROTO":
                if arg > 5:
                    raise _malformed(f"unsupported pickle protocol {arg}")
                rec["protocol"] = max(rec["protocol"], arg)
            elif name == "FRAME":
                pass  # frame length is advisory here; truncation is caught by later reads
            elif name == "STOP":
                pop()
                return True, stream.tell(), None
            elif name == "MARK":
                if len(metastack) >= MAX_MARK_DEPTH:
                    raise _limited("the pickle nests too deeply to walk completely")
                metastack.append(stack)
                stack = []
            elif name == "POP":
                if stack:
                    stack.pop()
                else:
                    pop_mark()
            elif name == "POP_MARK":
                pop_mark()
            elif name == "DUP":
                push(top())
            elif name in _PUSH_OTHER:
                push(_OTHER)
            elif name in _PUSH_INT:
                if type(arg) is bool:
                    push(_OTHER)
                elif name in ("LONG1", "LONG4") and not -(2 ** 47) <= arg < 2 ** 47:
                    push(_OTHER)
                else:
                    push({"t": "int", "v": int(arg)})
            elif name in _PUSH_STR:
                push({"t": "str", "v": str(arg)})
            elif name == "READONLY_BUFFER":
                top()
            elif name == "PERSID":
                push(_OTHER)
            elif name == "BINPERSID":
                pop()
                push(_OTHER)
            elif name in ("GLOBAL", "INST"):
                module, _, fname = str(arg).partition(" ")
                c = _record_import(rec, module, fname)
                g = {"t": "global", "module": c["module"], "name": c["name"]}
                if name == "GLOBAL":
                    push(g)
                else:
                    push(call_of(g, {"t": "tuple", "items": _cap(pop_mark())}))
            elif name == "STACK_GLOBAL":
                fname = pop()
                module = pop()
                if (isinstance(module, dict) and module.get("t") == "str"
                        and isinstance(fname, dict) and fname.get("t") == "str"):
                    c = _record_import(rec, module["v"], fname["v"])
                    push({"t": "global", "module": c["module"], "name": c["name"]})
                else:
                    rec["counts"]["HIDDEN_IMPORT"] = rec["counts"].get("HIDDEN_IMPORT", 0) + 1
                    push(_OTHER)
            elif name in ("EXT1", "EXT2", "EXT4"):
                if arg <= 0:
                    raise _malformed("an extension reference has an invalid code")
                rec["extensions"] += 1
                push(_OTHER)
            elif name in ("REDUCE", "NEWOBJ"):
                args = pop()
                fn = pop()
                push(call_of(fn, args))
            elif name == "NEWOBJ_EX":
                pop()
                args = pop()
                cls = pop()
                push(call_of(cls, args))
            elif name == "OBJ":
                items = pop_mark()
                if not items:
                    raise _malformed("an object instruction has nothing to build")
                push(call_of(items[0], {"t": "tuple", "items": _cap(items[1:])}))
            elif name == "BUILD":
                state = pop()
                obj = top()
                if isinstance(obj, dict) and obj.get("t") == "call":
                    obj["state"] = state
                if _is_joblib_wrapper(obj):
                    stream.seek(_skip_joblib_array(data, stream.tell(), state, acc, rec, depth))
            elif name == "EMPTY_LIST":
                push({"t": "list", "items": []})
            elif name == "EMPTY_TUPLE":
                push({"t": "tuple", "items": []})
            elif name == "EMPTY_DICT":
                push({"t": "dict", "entries": []})
            elif name == "LIST":
                push({"t": "list", "items": _cap(pop_mark())})
            elif name == "TUPLE":
                push({"t": "tuple", "items": _cap(pop_mark())})
            elif name in ("TUPLE1", "TUPLE2", "TUPLE3"):
                n = int(name[-1])
                items = [pop() for _ in range(n)][::-1]
                push({"t": "tuple", "items": items})
            elif name == "DICT":
                items = pop_mark()
                if len(items) % 2:
                    raise _malformed("a dictionary has a key without a value")
                entries = [(items[i], items[i + 1]) for i in range(0, min(len(items), 2 * MAX_CONTAINER_ITEMS), 2)]
                push({"t": "dict", "entries": entries})
            elif name == "APPEND":
                v = pop()
                lst = top()
                if isinstance(lst, dict) and lst.get("t") == "list" and len(lst["items"]) < MAX_CONTAINER_ITEMS:
                    lst["items"].append(v)
            elif name == "APPENDS":
                items = pop_mark()
                lst = top()
                if isinstance(lst, dict) and lst.get("t") == "list":
                    room = MAX_CONTAINER_ITEMS - len(lst["items"])
                    lst["items"].extend(items[:max(0, room)])
            elif name == "SETITEM":
                v = pop()
                k = pop()
                d = top()
                if isinstance(d, dict) and d.get("t") == "dict" and len(d["entries"]) < MAX_CONTAINER_ITEMS:
                    d["entries"].append((k, v))
            elif name == "SETITEMS":
                items = pop_mark()
                d = top()
                if len(items) % 2:
                    raise _malformed("a dictionary has a key without a value")
                if isinstance(d, dict) and d.get("t") == "dict":
                    for i in range(0, len(items), 2):
                        if len(d["entries"]) >= MAX_CONTAINER_ITEMS:
                            break
                        d["entries"].append((items[i], items[i + 1]))
            elif name == "ADDITEMS":
                pop_mark()
                top()
            elif name == "FROZENSET":
                pop_mark()
                push(_OTHER)
            elif name in ("GET", "BINGET", "LONG_BINGET"):
                if type(arg) is bool:
                    arg = int(arg)
                if arg not in memo:
                    raise _malformed(f"a memo reference points to nothing (key {arg})")
                push(memo[arg])
            elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
                if type(arg) is bool:
                    arg = int(arg)
                if arg < 0:
                    raise _malformed("a memo slot is written incorrectly")
                memo_put(arg, top())
            elif name == "MEMOIZE":
                memo_put(len(memo), top())
            else:
                raise _malformed(f"unhandled instruction {name}")
    except _Stop as stop:
        return False, stream.tell(), stop


def _skip_joblib_array(data, pos, state, acc, rec, depth):
    """joblib writes NumPy array bytes straight after the wrapper's BUILD; skip them without reading them."""
    dt = _dtype_info(_dict_get(state, "dtype"))
    if not dt:
        raise _limited("a joblib array has a data type that could not be worked out, so the rest was not checked")
    if dt["object"]:
        if depth + 1 > MAX_NESTED_DEPTH:
            raise _limited("joblib arrays are nested too deeply to check")
        ok, end, error = _parse_stream(data, pos, acc, rec, depth + 1)
        rec["embedded"] += 1
        if not ok:
            raise error
        return end
    p = pos
    align = _dict_get(state, "numpy_array_alignment_bytes")
    if isinstance(align, dict) and align.get("t") == "int":
        if p >= len(data):
            raise _malformed("joblib array padding is cut off")
        p += 1 + data[p]
    shape = _dict_get(state, "shape")
    if (not isinstance(shape, dict) or shape.get("t") != "tuple" or dt["itemsize"] is None
            or not all(isinstance(x, dict) and x.get("t") == "int" and x["v"] >= 0 for x in shape["items"])):
        raise _limited("a joblib array has a size that could not be worked out, so the rest was not checked")
    size = dt["itemsize"]
    for d in shape["items"]:
        size *= d["v"]
    if p + size > len(data):
        raise _malformed("joblib array data is cut off")
    return p + size


def _scan_streams(data: bytes, start: int, acc: dict, expected: int = 0) -> dict:
    out = {"streams": 0, "malformed": None, "limit": None, "trailing_bytes": 0}
    pos = start
    if pos >= len(data):
        out["malformed"] = "there is no pickle data"
        return out
    while pos < len(data):
        if expected and out["streams"] >= expected:
            break
        if out["streams"] >= MAX_STREAMS:
            out["limit"] = "the file holds too many pickles to check them all"
            break
        rec = _new_record()
        ok, end, error = _parse_stream(data, pos, acc, rec, 0)
        if ok:
            _merge(acc, rec)
            out["streams"] += 1
            pos = end
            continue
        if out["streams"] == 0 or expected or error.kind == "limit":
            _merge(acc, rec)
            out["limit" if error.kind == "limit" else "malformed"] = str(error)
            break
        out["trailing_bytes"] = len(data) - pos
        break
    return out


# ------------------------------------------------------------------ containers

_NPY_MAGIC = b"\x93NUMPY"
_LEGACY_TORCH = b"\x80\x02\x8a\x0al\xfc\x9cF\xf9 j\xa8P\x19."
_PICKLE_OPCODE_BYTES = {ord(o.code) if isinstance(o.code, str) else o.code for o in pickletools.opcodes}


def _is_opcode(byte: int) -> bool:
    return byte in _PICKLE_OPCODE_BYTES


def parse_npy_header(data: bytes) -> dict:
    if not data.startswith(_NPY_MAGIC) or len(data) < 10:
        return {"error": "not a NumPy file"}
    major = data[6]
    if major == 1:
        hlen, start = int.from_bytes(data[8:10], "little"), 10
    elif major in (2, 3):
        if len(data) < 12:
            return {"error": "the NumPy header is cut off"}
        hlen, start = int.from_bytes(data[8:12], "little"), 12
    else:
        return {"error": f"unknown NumPy file version {major}"}
    if hlen > MAX_NPY_HEADER_BYTES:
        return {"error": "the NumPy header is unreasonably large"}
    if start + hlen > len(data):
        return {"error": "the NumPy header is cut off"}
    header = data[start:start + hlen].decode("latin-1")
    descr = _find_npy_descr(header)
    if descr is None:
        return {"error": "the NumPy header has no data type"}
    return {"object": bool(re.search(r"'\|?O\d*'", descr)), "data_start": start + hlen}


def _find_npy_descr(header: str):
    # Linear-time equivalent of the regex  'descr' : (quoted-string or greedy [..]) , which backtracks quadratically.
    last_bracket = header.rfind("]")
    space = " \t\n\r\f\v"
    at = header.find("'descr'")
    while at >= 0:
        p = at + 7
        while p < len(header) and header[p] in space:
            p += 1
        if p < len(header) and header[p] == ":":
            p += 1
            while p < len(header) and header[p] in space:
                p += 1
            if p < len(header) and header[p] == "'":
                close = header.find("'", p + 1)
                if close > 0:
                    return header[p:close + 1]
            elif p < len(header) and header[p] == "[" and last_bracket > p:
                return header[p:last_bracket + 1]
        at = header.find("'descr'", at + 1)
    return None


def _is_zlib(b: bytes) -> bool:
    return len(b) >= 2 and (b[0] & 0x0F) == 8 and (b[0] >> 4) <= 7 and ((b[0] << 8) | b[1]) % 31 == 0


def sniff_pickle_container(data: bytes) -> str:
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if data.startswith(_NPY_MAGIC):
        return "npy"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if data.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if data.startswith(b"BZh"):
        return "bz2"
    if data.startswith(b"\x5d\x00\x00"):
        return "lzma"
    if data.startswith((b"\x28\xb5\x2f\xfd", b"\x04\x22\x4d\x18")):
        return "other-compression"
    if data.startswith(_LEGACY_TORCH):
        return "torch-legacy"
    if len(data) >= 3 and data[0] == 0x80 and 2 <= data[1] <= 5 and _is_opcode(data[2]):
        return "pickle"
    if _is_zlib(data):
        return "zlib"
    return "unknown"


def _decompress(data: bytes, kind: str, deadline: float):
    try:
        if kind in ("gzip", "zlib"):
            d = zlib.decompressobj(31 if kind == "gzip" else 15)
            out = d.decompress(data, MAX_DECOMPRESSED_BYTES + 1)
        elif kind == "bz2":
            d = bz2.BZ2Decompressor()
            out = d.decompress(data, MAX_DECOMPRESSED_BYTES + 1)
        else:
            d = lzma.LZMADecompressor(lzma.FORMAT_XZ if kind == "xz" else lzma.FORMAT_ALONE)
            out = d.decompress(data, MAX_DECOMPRESSED_BYTES + 1)
    except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError):
        return None, "the compressed data is damaged", True
    if len(out) > MAX_DECOMPRESSED_BYTES:
        return None, "it unpacks to more data than the scan limit", False
    if time.monotonic() > deadline:
        return None, "the time limit for checking this file was reached", False
    return out, None, False


def _extensions(filename):
    base = PurePath(str(filename or "")).name.lower()
    i = base.rfind(".")
    ext = base[i:] if i > 0 else ""
    stem = base[:i] if i > 0 else base
    j = stem.rfind(".")
    return ext, (stem[j:] if j > 0 else "")


# ------------------------------------------------------------------ report

_RISK_ORDER = {"dangerous": 0, "unknown": 1, "library": 2, "safe": 3}


def _names(items, n=6):
    names = [i["full"] for i in items[:n]]
    return ", ".join(names) + (f" and {len(items) - n} more" if len(items) > n else "")


def _findings(r):
    out = []

    def add(code, severity, detail):
        out.append({"code": code, "severity": severity, "detail": detail})

    if not r["contains_pickle"]:
        add("PICKLE_FILE", "info", f"{r['kind']}: it holds plain numbers only, not Python objects, so loading it "
                                   "with NumPy's default settings does not run code.")
        return out
    add("PICKLE_FILE", "info", f"{r['kind']}. Opening it in Python (pickle, joblib, torch.load and similar) can run "
                               "code hidden inside, so only open it if you trust where it came from.")
    dangerous = [i for i in r["imports"] if i["risk"] == "dangerous"]
    unknown = [i for i in r["imports"] if i["risk"] == "unknown"]
    library = [i for i in r["imports"] if i["risk"] == "library"]
    if dangerous:
        reasons = "; ".join(list(dict.fromkeys(i["reason"] for i in dangerous))[:3])
        add("PICKLE_DANGEROUS_IMPORT", "high", f"Opening this file would load {_names(dangerous)}, which can {reasons}. "
                                               "Real model and data files do not need this. Do not open it.")
    if r["hidden_imports"]:
        what = "a Python function" if r["hidden_imports"] == 1 else f"{r['hidden_imports']} Python functions"
        add("PICKLE_DANGEROUS_IMPORT", "high", f"The file works out the name of {what} only while it is being opened, "
                                               "so it cannot be checked in advance. Real model files name what they load.")
    if unknown or r["extension_refs"]:
        what = _names(unknown) if unknown else "functions registered by number instead of by name"
        add("PICKLE_UNKNOWN_IMPORT", "medium", f"Opening this file would also load Python code SATARK does not "
                                               f"recognise: {what}. It may be the author's own code; make sure you "
                                               "trust the source.")
    if library:
        add("PICKLE_UNKNOWN_IMPORT", "low", f"It uses parts of well-known data or machine-learning libraries "
                                            f"({_names(library, 4)}). That is normal for saved models, but still "
                                            "means their code runs when it is opened.")
    if r["problems"]:
        add("PICKLE_MALFORMED", "medium", f"The pickle data is damaged or cut off: {r['problems'][0]}. Broken files "
                                          "can be used to confuse scanners, and anything before the damage would "
                                          "still run.")
    if r["extra_streams"]:
        add("PICKLE_MULTIPLE_STREAMS", "medium", f"The file holds {r['streams']} separate pickles back to back. "
                                                 "Normally there is one; extra hidden pickles are a known way to "
                                                 "sneak code past checks.")
    if r["not_inspected"]:
        add("PICKLE_NOT_INSPECTED", "medium", f"Part of this file could not be checked: {r['not_inspected'][0]}. "
                                              "Treat the unchecked part as unknown.")
    if r["trailing_bytes"]:
        add("PICKLE_TRAILING_DATA", "low", f"{r['trailing_bytes']} extra bytes follow the pickle. Python ignores "
                                           "them when opening it normally.")
    return out


def _empty_acc():
    return {"ops": 0, "deadline": time.monotonic() + MAX_SECONDS, "imports": {}, "counts": {}, "protocol": 0,
            "embedded": 0, "extensions": 0}


def _new_parts():
    return {"problems": [], "not_inspected": [], "members": [], "streams": 0, "trailing_bytes": 0,
            "extra_streams": False}


def _absorb(parts, r, label=""):
    pre = f"{label}: " if label else ""
    parts["streams"] += r["streams"]
    if r["malformed"]:
        parts["problems"].append(pre + r["malformed"])
    if r["limit"]:
        parts["not_inspected"].append(pre + r["limit"])
    parts["trailing_bytes"] += r["trailing_bytes"]
    if r["streams"] > 1:
        parts["extra_streams"] = True


def _finish(kind, acc, parts, *, contains_pickle=True, container_verified=False):
    imports = sorted(acc["imports"].values(), key=lambda i: (_RISK_ORDER[i["risk"]], i["full"]))
    imports = [{k: i[k] for k in ("module", "name", "full", "risk", "reason", "count")}
               for i in imports[:MAX_REPORTED_IMPORTS]]
    counts = {k: acc["counts"].get(k, 0) for k in ("REDUCE", "BUILD", "NEWOBJ", "NEWOBJ_EX", "OBJ", "INST", "GLOBAL",
                                                    "STACK_GLOBAL", "EXT1", "EXT2", "EXT4", "PERSID", "BINPERSID",
                                                    "NEXT_BUFFER")}
    details = {
        "kind": kind,
        "contains_pickle": contains_pickle,
        "container_verified": bool(container_verified),
        "streams": parts["streams"],
        "extra_streams": bool(parts["extra_streams"]),
        "protocol": acc["protocol"],
        "members_inspected": parts["members"],
        "imports": imports,
        "hidden_imports": acc["counts"].get("HIDDEN_IMPORT", 0),
        "extension_refs": acc["extensions"],
        "embedded_pickles": acc["embedded"],
        "opcode_counts": counts,
        "total_opcodes": acc["ops"],
        "problems": parts["problems"],
        "not_inspected": parts["not_inspected"],
        "trailing_bytes": parts["trailing_bytes"],
        "executed": False,
    }
    return {"kind": kind, "findings": _findings(details), "details": details}


def _not_pickle():
    return {"kind": None, "findings": [], "details": None}


def _inspect_zip(data, ext, acc, parts):
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = archive.infolist()
    except (zipfile.BadZipFile, OSError, ValueError, EOFError):
        return _not_pickle()
    with archive:
        is_data = lambda i: bool(re.search(r"(^|/)data\.pkl$", i.filename))  # noqa: E731
        torch_zip = any(is_data(i) for i in infos)
        pkl = sorted((i for i in infos if i.filename.lower().endswith(".pkl")), key=lambda i: not is_data(i))
        npy = [i for i in infos if i.filename.lower().endswith(".npy")] if ext == ".npz" else []
        if not pkl and not npy:
            return _not_pickle()
        ordered = pkl + npy
        if len(ordered) > MAX_MEMBERS:
            parts["not_inspected"].append(f"only the first {MAX_MEMBERS} of {len(ordered)} pickle entries were checked")
        any_pickle = False
        for info in ordered[:MAX_MEMBERS]:
            if info.flag_bits & 0x1:
                parts["not_inspected"].append(f"{info.filename} was not checked because it is password-protected")
                continue
            if info.file_size > MAX_DECOMPRESSED_BYTES:
                parts["not_inspected"].append(f"{info.filename} was not checked because it is larger than the scan limit")
                continue
            try:
                with archive.open(info) as member:
                    member_data = member.read(MAX_DECOMPRESSED_BYTES + 1)
            except NotImplementedError:
                parts["not_inspected"].append(f"{info.filename} was not checked because its compression is not supported")
                continue
            except (zipfile.BadZipFile, OSError, EOFError, zlib.error, RuntimeError, ValueError):
                parts["problems"].append(f"{info.filename} was not checked because it is damaged")
                continue
            if len(member_data) != info.file_size:
                parts["problems"].append(f"{info.filename} was not checked because its unpacked size does not match")
                continue
            parts["members"].append(info.filename)
            if info.filename.lower().endswith(".npy"):
                header = parse_npy_header(member_data)
                if "error" in header:
                    parts["problems"].append(f"{info.filename}: {header['error']}")
                    continue
                if not header["object"]:
                    continue
                any_pickle = True
                _absorb(parts, _scan_streams(member_data, header["data_start"], acc), info.filename)
                continue
            any_pickle = True
            _absorb(parts, _scan_streams(member_data, 0, acc), info.filename)
    kind = ("PyTorch model checkpoint (ZIP)" if torch_zip else
            "NumPy archive (.npz)" if npy else "ZIP archive with pickle files")
    verified = (torch_zip and ext in _TORCH_ZIP_EXTENSIONS) or (bool(npy) and ext == ".npz")
    plain = not any_pickle and not parts["problems"] and not parts["not_inspected"]
    return _finish(kind, acc, parts, contains_pickle=not plain, container_verified=verified)


def inspect_pickle_file(data: bytes, filename: str) -> dict:
    """Inspect bytes that may be a pickle or pickle-based model file without loading or executing them.

    Returns ``{"kind": str | None, "findings": [{code, severity, detail}], "details": dict | None}``.
    ``kind`` is None (and findings empty) when the bytes are not a supported pickle-based format.
    """
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes) or not data:
        return _not_pickle()
    ext, inner = _extensions(filename)
    named = ext in _NAMED_PICKLE_EXTENSIONS or inner in _NAMED_PICKLE_EXTENSIONS
    sniff = sniff_pickle_container(data)
    if len(data) > MAX_INSPECT_BYTES:
        if sniff in ("pickle", "npy", "torch-legacy") or named or ext in PICKLE_EXTENSIONS:
            parts = _new_parts()
            parts["not_inspected"].append("it is larger than the scan limit")
            return _finish("Pickle-based file", _empty_acc(), parts)
        return _not_pickle()
    acc = _empty_acc()
    parts = _new_parts()

    if sniff == "zip":
        return _inspect_zip(data, ext, acc, parts)

    if sniff == "npy":
        header = parse_npy_header(data)
        if "error" in header:
            parts["problems"].append(header["error"])
            return _finish("NumPy array (.npy)", acc, parts)
        if not header["object"]:
            return _finish("NumPy array (.npy)", acc, parts, contains_pickle=False, container_verified=ext == ".npy")
        _absorb(parts, _scan_streams(data, header["data_start"], acc))
        return _finish("NumPy array holding Python objects (.npy)", acc, parts, container_verified=ext == ".npy")

    if sniff in ("gzip", "zlib", "bz2", "xz", "lzma"):
        if not named:
            return _not_pickle()
        inner_data, reason, corrupt = _decompress(data, sniff, acc["deadline"])
        kind = f"Compressed pickle ({sniff})"
        if inner_data is None:
            (parts["problems"] if corrupt else parts["not_inspected"]).append(
                f"the {sniff}-compressed contents were not checked because {reason}")
            return _finish(kind, acc, parts)
        if not inner_data or not _is_opcode(inner_data[0]):
            return _not_pickle()
        result = _scan_streams(inner_data, 0, acc)
        _absorb(parts, result)
        return _finish(kind, acc, parts, container_verified=result["streams"] >= 1 and not result["malformed"])

    if sniff == "other-compression":
        if not named:
            return _not_pickle()
        parts["not_inspected"].append("it is compressed in a format this check cannot unpack (for example zstd or lz4)")
        return _finish("Compressed pickle", acc, parts)

    if sniff == "torch-legacy":
        _absorb(parts, _scan_streams(data, 0, acc, expected=5))
        parts["extra_streams"] = False
        parts["trailing_bytes"] = 0
        return _finish("PyTorch model checkpoint (legacy format)", acc, parts, container_verified=True)

    looks_pickle = sniff == "pickle" or (named and sniff == "unknown" and _is_opcode(data[0]))
    if not looks_pickle:
        return _not_pickle()
    _absorb(parts, _scan_streams(data, 0, acc))
    joblib_file = ext == ".joblib" or any("numpy_pickle." in key for key in acc["imports"])
    return _finish("joblib file (Python pickle)" if joblib_file else "Python pickle", acc, parts)
