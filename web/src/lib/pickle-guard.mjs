/**
 * SATARK Pickle Guard (browser engine). Static, bounded inspection of Python pickle data and the
 * machine-learning model files built on it (.pkl, .pickle, .joblib, PyTorch .pt/.pth/.ckpt/.bin,
 * NumPy .npy/.npz). Opening such a file in Python can run code hidden inside it. This module never
 * loads, unpickles or executes anything: it walks the pickle instructions like a disassembler and
 * tracks just enough of the stack and memo to see which Python functions the file would import.
 * Mirrors file_guard/pickle_scan.py. A clean result is never a safety guarantee.
 */

export const PICKLE_LIMITS = Object.freeze({
  maxInspectBytes: 64 * 1024 * 1024,
  maxDecompressedBytes: 64 * 1024 * 1024,
  maxOps: 5_000_000,
  maxStreams: 64,
  maxMembers: 16,
  maxZipEntries: 65536,
  maxMillis: 4000,
  maxStackItems: 1_000_000,
  maxMarkDepth: 100_000,
  maxMemoEntries: 1_000_000,
  maxLineBytes: 1024 * 1024,
  maxContainerItems: 256,
  maxNestedDepth: 4,
  maxReportedImports: 200,
  maxImportEntries: 20_000,
  maxNameChars: 300,
  maxNpyHeaderBytes: 64 * 1024,
});

/** Extensions commonly used for pickle-based files. `.bin`/`.npy` are only trusted with a matching signature. */
export const PICKLE_EXTENSIONS = new Set(['.pkl', '.pickle', '.joblib', '.pt', '.pth', '.ckpt', '.bin', '.npy', '.npz', '.sav']);
const NAMED_PICKLE_EXTENSIONS = new Set(['.pkl', '.pickle', '.joblib', '.pt', '.pth', '.ckpt', '.sav']);
const TORCH_ZIP_EXTENSIONS = new Set(['.pt', '.pth', '.ckpt', '.bin', '.pkl', '.tar']);

// ---------------------------------------------------------------- import classification

const COMPAT_MODULES = { __builtin__: 'builtins', copy_reg: 'copyreg', cPickle: 'pickle', exceptions: 'builtins' };

const DANGER_GROUPS = [
  ['run system commands', ['os', 'posix', 'nt', 'subprocess', 'pty', 'commands', 'popen2', 'platform', 'multiprocessing', 'asyncio', 'signal', 'pexpect', 'sh']],
  ['run hidden Python code', ['builtins.eval', 'builtins.exec', 'builtins.execfile', 'builtins.compile', 'builtins.__import__',
    'code', 'codeop', 'runpy', 'importlib', 'imp', 'zipimport', 'pkgutil', 'timeit', 'cProfile', 'profile', 'trace', 'pdb', 'bdb',
    'marshal', 'ctypes', '_ctypes', 'types.CodeType', 'types.FunctionType', 'types.LambdaType', 'types.MethodType', 'types.ModuleType',
    'dill', 'cloudpickle', 'numpy.testing', 'numpy.f2py', 'numpy.distutils', 'numpy.ctypeslib',
    'torch.utils.cpp_extension', 'torch.jit', 'torch.package', 'torch._dynamo', 'torch.compile', 'torch._inductor', 'torch.utils.bottleneck', 'torch.utils.collect_env',
    'dataclasses.make_dataclass', 'typing.ForwardRef', 'typing.get_type_hints', 'typing._eval_type', 'logging.config', 'pydoc', 'lib2to3', 'distutils', 'setuptools', 'pip',
    'ensurepip', 'venv', 'cmd', 'idlelib', 'doctest', 'unittest', 'rlcompleter', 'faulthandler', 'pstats', 'IPython', 'ipykernel', 'jupyter_client', 'nbconvert', 'cffi',
    '_posixsubprocess', '_winapi', 'msvcrt', 'winreg', '_winreg', 'pandas.eval', 'keras.layers.Lambda', 'tf_keras.layers.Lambda', 'tensorflow.keras.layers.Lambda']],
  ['reach into other code to call it', ['builtins.getattr', 'builtins.setattr', 'builtins.delattr', 'builtins.globals', 'builtins.locals',
    'builtins.vars', 'operator.attrgetter', 'operator.methodcaller', 'operator.call', '_operator.attrgetter', '_operator.methodcaller', '_operator.call',
    'builtins.map', 'builtins.filter', 'builtins.next', 'builtins.iter', 'builtins.dir', 'builtins.hasattr', 'builtins.super', 'builtins.classmethod',
    'builtins.staticmethod', 'builtins.property', 'builtins.print', 'builtins.format', 'builtins.__build_class__', 'builtins.__loader__', 'builtins.__spec__']],
  ['read, change or delete files', ['builtins.open', 'builtins.file', 'io.open', 'io.FileIO', 'io.open_code', '_io', 'shutil', 'tempfile', 'glob', 'fileinput',
    'codecs.open', 'codecs.EncodedFile', 'argparse.FileType', 'zipfile', 'tarfile', 'sqlite3', 'scipy.io', 'numpy.save', 'numpy.savez', 'numpy.savez_compressed',
    'numpy.savetxt', 'numpy.fromfile', 'numpy.memmap', 'numpy.loadtxt', 'numpy.genfromtxt', 'numpy.fromregex', 'numpy.DataSource', 'numpy.lib.format',
    'numpy.lib._datasource', 'numpy.core.records.fromfile', 'torch.save', 'joblib.dump', 'joblib.numpy_pickle.dump', 'sklearn.externals.joblib.dump']],
  ['connect to the internet or open web pages', ['socket', '_socket', 'ssl', 'urllib', 'urllib2', 'urllib3', 'http', 'httplib', 'ftplib', 'smtplib',
    'telnetlib', 'poplib', 'imaplib', 'nntplib', 'xmlrpc', 'xmlrpclib', 'requests', 'httpx', 'aiohttp', 'webbrowser', 'paramiko', 'sklearn.datasets', 'huggingface_hub.hf_hub_download', 'huggingface_hub.snapshot_download', 'huggingface_hub.login', 'huggingface_hub.HfApi',
    'keras.utils.get_file', 'tensorflow.io', 'tensorflow.python.lib.io', 'tensorflow.python.ops.gen_io_ops', 'keras.models.load_model', 'tensorflow.keras.models.load_model']],
  ['load another file that can hide code', ['pickle', '_pickle', 'shelve', 'joblib.load', 'joblib.numpy_pickle.load', 'torch.load',
    'torch.serialization.load', 'torch.hub', 'torch.storage._load_from_bytes', 'numpy.load', 'sklearn.externals.joblib.load', 'sklearn.externals.joblib.numpy_pickle.load', 'joblib.Parallel', 'joblib.parallel', 'joblib.externals', 'numpy.lib.npyio', 'numpy.lib._npyio_impl',
    'pandas.read_pickle', 'pandas.io.pickle']],
  ['control the Python program itself', ['sys', 'builtins.breakpoint', 'builtins.input', 'builtins.raw_input', 'builtins.exit', 'builtins.quit',
    'builtins.help', 'gc', 'atexit', 'site', 'sysconfig', 'resource', 'threading', '_thread', 'thread', 'concurrent']],
];
// Pattern rules for families too wide to list one by one.
const DANGER_PATTERNS = [
  [/^pathlib\.(?:\w+\.)*(?:write_text|write_bytes|open|unlink|rmdir|rename|replace|touch|mkdir|symlink_to|hardlink_to|chmod|lchmod|read_text|read_bytes|glob|rglob|iterdir|walk)$/, 'read, change or delete files'],
  [/^pandas\.(?:read_\w+|io\.(?!pickle)\S+|(?:\w+\.)*to_(?:csv|pickle|json|excel|parquet|hdf|sql|feather|stata|html|latex|markdown|xml|clipboard|orc|gbq))$/, 'read, change or delete files'],
  [/(?:^|\.)(?:from_pretrained|hf_hub_download|snapshot_download|cached_download|push_to_hub|upload_file|upload_folder|load_dataset)$/, 'connect to the internet or open web pages'],
  [/^(?:tensorflow|keras|tf_keras)\b.*(?:\.Lambda$|lambda_layer|load_model$|get_file$|gen_io_ops|py_func$|py_function$|PyFunc)/, 'run hidden Python code'],
];
const DANGEROUS = new Map();
for (const [reason, prefixes] of DANGER_GROUPS) for (const p of prefixes) DANGEROUS.set(p, reason);

const SAFE_IMPORTS = new Set([
  'collections.OrderedDict', 'collections.defaultdict', 'collections.Counter', 'collections.deque',
  'copyreg._reconstructor', 'copyreg.__newobj__', 'copyreg.__newobj_ex__', '_codecs.encode',
  'builtins.set', 'builtins.frozenset', 'builtins.slice', 'builtins.complex', 'builtins.bytearray', 'builtins.range',
  'builtins.bytes', 'builtins.str', 'builtins.int', 'builtins.float', 'builtins.bool', 'builtins.dict', 'builtins.list',
  'builtins.tuple', 'builtins.object',
  'datetime.datetime', 'datetime.date', 'datetime.time', 'datetime.timedelta', 'datetime.timezone',
  'decimal.Decimal', 'fractions.Fraction', 'uuid.UUID',
  'torch._utils._rebuild_tensor', 'torch._utils._rebuild_tensor_v2', 'torch._utils._rebuild_tensor_v3', 'torch._utils._rebuild_parameter',
  'torch._utils._rebuild_parameter_with_state', 'torch._utils._rebuild_qtensor', 'torch._utils._rebuild_sparse_tensor',
  'torch._utils._rebuild_meta_tensor_no_storage', 'torch._utils._rebuild_nested_tensor', 'torch._utils._rebuild_device_tensor_from_numpy',
  'torch._utils._rebuild_wrapper_subclass', 'torch._utils._rebuild_device_tensor_from_cpu_tensor',
  'torch._tensor._rebuild_from_type', 'torch._tensor._rebuild_from_type_v2', 'torch.Size', 'torch.device',
  'torch.serialization._get_layout', 'torch.nn.parameter.Parameter',
  'numpy.core.multiarray._reconstruct', 'numpy._core.multiarray._reconstruct', 'numpy.core.multiarray.scalar',
  'numpy._core.multiarray.scalar', 'numpy.dtype', 'numpy.ndarray', 'numpy.core.numeric._frombuffer', 'numpy._core.numeric._frombuffer',
  'numpy.ma.core._mareconstruct', 'numpy.random._pickle.__randomstate_ctor', 'numpy.random._pickle.__generator_ctor',
  'numpy.random._pickle.__bit_generator_ctor',
  'joblib.numpy_pickle.NumpyArrayWrapper', 'joblib.numpy_pickle.NDArrayWrapper', 'joblib.numpy_pickle.ZNDArrayWrapper',
  'sklearn.externals.joblib.numpy_pickle.NumpyArrayWrapper', 'sklearn.externals.joblib.numpy_pickle.NDArrayWrapper',
  'sklearn.externals.joblib.numpy_pickle.ZNDArrayWrapper',
]);
const SAFE_PATTERNS = [
  /^torch\.\w*Storage$/,
  /^torch\.(float|double|half|bfloat16|uint8|uint16|uint32|uint64|int8|int16|int32|int64|short|int|long|bool|complex32|complex64|complex128|cfloat|cdouble|chalf|qint8|quint8|qint32|quint4x2|quint2x4|float16|float32|float64|float8_\w+|bits\w+)$/,
  /^torch\.(strided|sparse_coo|sparse_csr|sparse_csc|sparse_bsr|sparse_bsc|_mkldnn|per_tensor_affine|per_channel_affine|per_tensor_symmetric|per_channel_symmetric|per_channel_affine_float_qparams|contiguous_format|channels_last|channels_last_3d|preserve_format)$/,
  /^numpy\.dtypes\.\w+DType$/,
];
const LIBRARY_PREFIXES = ['numpy', 'torch', 'sklearn', 'scipy', 'pandas', 'xgboost', 'lightgbm', 'catboost', 'transformers', 'tokenizers',
  'sentence_transformers', 'huggingface_hub', 'keras', 'tensorflow', 'tf_keras', 'jax', 'jaxlib', 'flax', 'joblib', 'statsmodels',
  'collections', 'datetime', 'functools', 'enum', 'typing', 'argparse', 'pathlib', 'omegaconf', 'pytorch_lightning', 'lightning',
  'lightning_fabric', 'timm', 'torchvision', 'torchaudio', 'torchtext', 'peft', 'accelerate', 'diffusers', 'safetensors', 'gensim',
  'nltk', 'spacy', 'fastai', 'numbers', 'decimal', 're', 'copyreg', '_codecs', 'codecs', 'dataclasses', 'uuid', 'fractions'];

const underPrefix = (full, prefix) => full === prefix || full.startsWith(`${prefix}.`);

function dangerousReason(path) {
  for (const [prefix, reason] of DANGEROUS) if (underPrefix(path, prefix)) return reason;
  for (const [pattern, reason] of DANGER_PATTERNS) if (pattern.test(path)) return reason;
  return null;
}

const EXCEPTION_NAME = /^[A-Z]\w*(?:Error|Exception|Warning|Exit|Interrupt)$/;

/**
 * Classify one imported callable: risk is 'dangerous' | 'unknown' | 'library' | 'safe'. Never imports anything.
 * Python resolves a dotted `name` by walking attributes (protocol 4 STACK_GLOBAL), so `numpy` + `os.system` is
 * `os.system`: every tail of a dotted name is judged on its own as well as the whole path.
 */
export function classifyImport(rawModule, rawName) {
  const moduleText = String(rawModule);
  const module = Object.hasOwn(COMPAT_MODULES, moduleText) ? COMPAT_MODULES[moduleText] : moduleText;
  const name = String(rawName);
  if (module.length > PICKLE_LIMITS.maxNameChars || name.length > PICKLE_LIMITS.maxNameChars) {
    // A name this long is never a real Python path. Keep only a short, bounded form so it cannot exhaust memory.
    const m = module.slice(0, 100) + (module.length > 100 ? '...' : '');
    const n = name.slice(0, 100) + (name.length > 100 ? '...' : '');
    return { module: m, name: n, full: `${m}.${n} (${module.length} + ${name.length} characters)`, risk: 'dangerous', reason: 'use names far too long to be real Python names, which only serves to hide or crash a checker' };
  }
  const full = `${module}.${name}`;
  const out = (risk, reason) => ({ module, name, full, risk, reason });
  if (!module || !name) return out('unknown', 'has an empty module or function name');
  const segments = name.split('.');
  const dunder = segments.some(seg => seg.startsWith('__'));
  if (segments.length > 1 && dunder) return out('dangerous', 'reach into hidden parts of Python');
  const direct = dangerousReason(full);
  if (direct) return out('dangerous', direct);
  if (segments.length > 1) {
    for (let i = 0; i < segments.length; i += 1) {
      const tail = dangerousReason(segments.slice(i).join('.'));
      if (tail) return out('dangerous', tail);
    }
  }
  if (SAFE_IMPORTS.has(full) || SAFE_PATTERNS.some(p => p.test(full))) return out('safe', 'is a standard building block for saved data');
  if (dunder && module !== '__main__') return out('dangerous', 'reach into hidden parts of Python');
  if (module === 'builtins' && name !== 'type' && !EXCEPTION_NAME.test(name)) return out('dangerous', 'reach into core Python functions that real model files do not need');
  if (LIBRARY_PREFIXES.some(p => underPrefix(module, p))) return out('library', 'belongs to a common data or machine-learning library');
  return out('unknown', 'is not a recognised part of common model formats');
}

// ---------------------------------------------------------------- opcode table

const OPS = new Array(256);
const op = (code, name, arg = 'none') => { OPS[typeof code === 'number' ? code : code.charCodeAt(0)] = { name, arg }; };
op('(', 'MARK'); op('.', 'STOP'); op('0', 'POP'); op('1', 'POP_MARK'); op('2', 'DUP');
op('F', 'FLOAT'); op('I', 'INT'); op('J', 'BININT'); op('K', 'BININT1'); op('L', 'LONG'); op('M', 'BININT2');
op('N', 'NONE'); op('P', 'PERSID'); op('Q', 'BINPERSID'); op('R', 'REDUCE');
op('S', 'STRING'); op('T', 'BINSTRING'); op('U', 'SHORT_BINSTRING'); op('V', 'UNICODE'); op('X', 'BINUNICODE');
op('a', 'APPEND'); op('b', 'BUILD'); op('c', 'GLOBAL'); op('d', 'DICT'); op('}', 'EMPTY_DICT'); op('e', 'APPENDS');
op('g', 'GET'); op('h', 'BINGET'); op('i', 'INST'); op('j', 'LONG_BINGET'); op('l', 'LIST'); op(']', 'EMPTY_LIST');
op('o', 'OBJ'); op('p', 'PUT'); op('q', 'BINPUT'); op('r', 'LONG_BINPUT'); op('s', 'SETITEM'); op('t', 'TUPLE');
op(')', 'EMPTY_TUPLE'); op('u', 'SETITEMS'); op('G', 'BINFLOAT');
op(0x80, 'PROTO'); op(0x81, 'NEWOBJ'); op(0x82, 'EXT1'); op(0x83, 'EXT2'); op(0x84, 'EXT4');
op(0x85, 'TUPLE1'); op(0x86, 'TUPLE2'); op(0x87, 'TUPLE3'); op(0x88, 'NEWTRUE'); op(0x89, 'NEWFALSE'); op(0x8a, 'LONG1'); op(0x8b, 'LONG4');
op('B', 'BINBYTES'); op('C', 'SHORT_BINBYTES');
op(0x8c, 'SHORT_BINUNICODE'); op(0x8d, 'BINUNICODE8'); op(0x8e, 'BINBYTES8'); op(0x8f, 'EMPTY_SET'); op(0x90, 'ADDITEMS');
op(0x91, 'FROZENSET'); op(0x92, 'NEWOBJ_EX'); op(0x93, 'STACK_GLOBAL'); op(0x94, 'MEMOIZE'); op(0x95, 'FRAME');
op(0x96, 'BYTEARRAY8'); op(0x97, 'NEXT_BUFFER'); op(0x98, 'READONLY_BUFFER');

/** True if `b` is a valid pickle opcode byte. */
export const isPickleOpcode = b => OPS[b] !== undefined;

const COUNTED = new Set(['GLOBAL', 'STACK_GLOBAL', 'INST', 'OBJ', 'REDUCE', 'BUILD', 'NEWOBJ', 'NEWOBJ_EX', 'EXT1', 'EXT2', 'EXT4', 'PERSID', 'BINPERSID', 'NEXT_BUFFER']);

class PickleStop extends Error {
  /** @param {'malformed'|'limit'} kind @param {string} message */
  constructor(kind, message) { super(message); this.kind = kind; }
}
const malformed = msg => new PickleStop('malformed', msg);
const limited = msg => new PickleStop('limit', msg);

const UTF8 = new TextDecoder('utf-8', { fatal: true });
const latin1 = b => { let s = ''; for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode(...b.subarray(i, i + 8192)); return s; };
const OTHER = Object.freeze({ t: 'other' });

function parseIntText(text, allowLongSuffix) {
  let s = text.trim();
  if (allowLongSuffix && s.endsWith('L')) s = s.slice(0, -1);
  if (!/^[+-]?\d+(_\d+)*$/.test(s)) return null;
  return Number(s.replaceAll('_', ''));
}

const SIMPLE_ESCAPES = { '\\': '\\', "'": "'", '"': '"', a: '\x07', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v', '\n': '' };

/** Python bytes-repr unescape (codecs.escape_decode) for the protocol-0 STRING opcode. */
function escapeDecode(b) {
  let out = '';
  for (let i = 0; i < b.length; i++) {
    const c = b[i];
    if (c !== 0x5c) { out += String.fromCharCode(c); continue; }
    i++;
    if (i >= b.length) throw malformed('a quoted text value ends with a lone backslash');
    const e = String.fromCharCode(b[i]);
    if (e in SIMPLE_ESCAPES) out += SIMPLE_ESCAPES[e];
    else if (e === 'x') {
      const hex = String.fromCharCode(b[i + 1] ?? 0, b[i + 2] ?? 0);
      if (!/^[0-9a-fA-F]{2}$/.test(hex)) throw malformed('a quoted text value has a broken \\x escape');
      out += String.fromCharCode(parseInt(hex, 16)); i += 2;
    } else if (/[0-7]/.test(e)) {
      let digits = e;
      while (digits.length < 3 && /[0-7]/.test(String.fromCharCode(b[i + 1] ?? 0))) { digits += String.fromCharCode(b[i + 1]); i++; }
      out += String.fromCharCode(parseInt(digits, 8) & 0xff);
    } else out += `\\${e}`;
  }
  return out;
}

/** raw-unicode-escape decoding used by the protocol-0 UNICODE opcode. */
function rawUnicodeEscape(b) {
  let out = ''; let slashes = 0;
  for (let i = 0; i < b.length; i++) {
    const c = b[i];
    if (c === 0x5c && (b[i + 1] === 0x75 || b[i + 1] === 0x55) && slashes % 2 === 0) {
      const n = b[i + 1] === 0x75 ? 4 : 8;
      const hex = String.fromCharCode(...b.subarray(i + 2, i + 2 + n));
      if (hex.length !== n || !/^[0-9a-fA-F]+$/.test(hex)) throw malformed('a text value has a truncated \\u escape');
      const cp = parseInt(hex, 16);
      if (cp > 0x10ffff) throw malformed('a text value has an escape outside Unicode');
      out += String.fromCodePoint(cp); i += 1 + n; slashes = 0; continue;
    }
    slashes = c === 0x5c ? slashes + 1 : 0;
    out += String.fromCharCode(c);
  }
  return out;
}

function newRecord() { return { imports: new Map(), counts: {}, protocol: 0, embedded: 0, extensions: 0 }; }

function recordImport(rec, module, name) {
  const c = classifyImport(module, name);
  const prev = rec.imports.get(c.full);
  if (prev) prev.count += 1;
  else {
    if (rec.imports.size >= PICKLE_LIMITS.maxImportEntries) throw limited('the pickle names too many different Python functions to list them all');
    rec.imports.set(c.full, { ...c, count: 1 });
  }
  return c;
}

function mergeRecord(acc, rec) {
  for (const [k, v] of rec.imports) {
    const prev = acc.imports.get(k);
    if (prev) prev.count += v.count; else acc.imports.set(k, { ...v });
  }
  for (const [k, v] of Object.entries(rec.counts)) acc.counts[k] = (acc.counts[k] || 0) + v;
  acc.protocol = Math.max(acc.protocol, rec.protocol);
  acc.embedded += rec.embedded;
  acc.extensions += rec.extensions;
}

const dictGet = (d, key) => (d && d.t === 'dict' ? d.entries.find(([k]) => k.t === 'str' && k.v === key)?.[1] : undefined);

function dtypeInfo(v) {
  if (!v || v.t !== 'call' || v.fn.t !== 'global' || v.fn.name !== 'dtype' || !underPrefix(v.fn.module, 'numpy')) return null;
  const first = v.args && v.args.t === 'tuple' ? v.args.items[0] : null;
  if (!first || first.t !== 'str') return null;
  const m = /^([A-Za-z?])(\d*)$/.exec(first.v);
  if (!m) return null;
  let itemsize = m[2] ? Number(m[2]) : null;
  const elsize = v.state && v.state.t === 'tuple' ? v.state.items[5] : null;
  if (elsize && elsize.t === 'int' && elsize.v > 0) itemsize = elsize.v;
  return { object: m[1] === 'O', itemsize };
}

const isJoblibWrapper = v => v && v.t === 'call' && v.fn.t === 'global' && v.fn.name === 'NumpyArrayWrapper' && /(^|\.)numpy_pickle$/.test(v.fn.module);

/**
 * Walk one pickle stream from `start` to its STOP opcode. Nothing is executed: values are only inert
 * placeholders so STACK_GLOBAL arguments and joblib inline array sizes can be read.
 * @returns {{ ok: boolean, end: number, error?: PickleStop }}
 */
function parseStream(bytes, start, acc, rec, depth) {
  const len = bytes.length;
  let pos = start;
  let stack = [];
  const metastack = [];
  const memo = new Map();
  const L = PICKLE_LIMITS;
  const need = n => { if (n < 0 || pos + n > len) throw malformed(`the data stops in the middle of an instruction (byte ${pos})`); };
  const u8 = () => { need(1); return bytes[pos++]; };
  const u16 = () => { need(2); const v = bytes[pos] | (bytes[pos + 1] << 8); pos += 2; return v; };
  const u32 = () => { need(4); const v = (bytes[pos] | (bytes[pos + 1] << 8) | (bytes[pos + 2] << 16) | (bytes[pos + 3] << 24)) >>> 0; pos += 4; return v; };
  const i32 = () => u32() | 0;
  const u64 = () => { const lo = u32(); const hi = u32(); return hi * 2 ** 32 + lo; };
  const take = n => { need(n); const b = bytes.subarray(pos, pos + n); pos += n; return b; };
  const line = () => {
    const stop = Math.min(len, pos + L.maxLineBytes);
    for (let i = pos; i < stop; i++) {
      if (bytes[i] === 0x0a) { const b = bytes.subarray(pos, i); pos = i + 1; return b; }
    }
    throw malformed(stop === len ? `a text instruction has no line ending (byte ${pos})` : 'a text instruction is too long');
  };
  const utf8 = b => { try { return UTF8.decode(b); } catch { throw malformed('a text value is not valid UTF-8'); } };
  const push = v => { if (stack.length >= L.maxStackItems) throw limited('the pickle is too large to walk completely'); stack.push(v); };
  const pop = () => { if (!stack.length) throw malformed('an instruction uses a value that is not there (stack underflow)'); return stack.pop(); };
  const top = () => { if (!stack.length) throw malformed('an instruction uses a value that is not there (stack underflow)'); return stack[stack.length - 1]; };
  const popMark = () => { if (!metastack.length) throw malformed('a closing instruction has no matching MARK'); const items = stack; stack = metastack.pop(); return items; };
  const cap = items => (items.length > L.maxContainerItems ? items.slice(0, L.maxContainerItems) : items);
  const memoPut = (k, v) => { if (!memo.has(k) && memo.size >= L.maxMemoEntries) throw limited('the pickle remembers too many values to walk completely'); memo.set(k, v); };
  const callOf = (fn, args) => ({ t: 'call', fn: fn && fn.t === 'global' ? fn : OTHER, args, state: null });
  const str = v => ({ t: 'str', v });

  try {
    for (;;) {
      if (pos >= len) throw malformed(depth ? 'an embedded pickle ends before its STOP marker' : 'the pickle ends before its STOP marker');
      acc.ops += 1;
      if (acc.ops > L.maxOps) throw limited('the pickle has too many instructions to walk completely');
      if ((acc.ops & 0x1fff) === 0 && Date.now() > acc.deadline) throw limited('the time limit for checking this file was reached');
      const at = pos;
      const info = OPS[bytes[pos++]];
      if (!info) throw malformed(`unknown instruction byte 0x${bytes[at].toString(16).padStart(2, '0')} at byte ${at}`);
      const name = info.name;
      if (COUNTED.has(name)) rec.counts[name] = (rec.counts[name] || 0) + 1;
      switch (name) {
        case 'PROTO': { const p = u8(); if (p > 5) throw malformed(`unsupported pickle protocol ${p}`); rec.protocol = Math.max(rec.protocol, p); break; }
        case 'FRAME': u64(); break; // frame length is advisory here; truncation is caught by later reads
        case 'STOP': pop(); return { ok: true, end: pos };
        case 'MARK': { if (metastack.length >= L.maxMarkDepth) throw limited('the pickle nests too deeply to walk completely'); metastack.push(stack); stack = []; break; }
        case 'POP': if (stack.length) stack.pop(); else popMark(); break;
        case 'POP_MARK': popMark(); break;
        case 'DUP': push(top()); break;
        case 'NONE': case 'NEWTRUE': case 'NEWFALSE': case 'EMPTY_SET': case 'NEXT_BUFFER': push(OTHER); break;
        case 'FLOAT': {
          const s = latin1(line()).trim();
          if (!s || (Number.isNaN(Number(s)) && !/^[+-]?(nan|inf|infinity)$/i.test(s))) throw malformed('a number is written incorrectly');
          push(OTHER); break;
        }
        case 'BINFLOAT': take(8); push(OTHER); break;
        case 'INT': {
          const s = latin1(line());
          if (s === '00' || s === '01') { push(OTHER); break; }
          const v = parseIntText(s, false); if (v === null) throw malformed('a whole number is written incorrectly');
          push({ t: 'int', v }); break;
        }
        case 'LONG': { const v = parseIntText(latin1(line()), true); if (v === null) throw malformed('a whole number is written incorrectly'); push({ t: 'int', v }); break; }
        case 'BININT': push({ t: 'int', v: i32() }); break;
        case 'BININT1': push({ t: 'int', v: u8() }); break;
        case 'BININT2': push({ t: 'int', v: u16() }); break;
        case 'LONG1': case 'LONG4': {
          const n = name === 'LONG1' ? u8() : i32();
          if (n < 0) throw malformed('a number has a negative length');
          const b = take(n);
          if (n <= 6) {
            let v = 0;
            for (let i = n - 1; i >= 0; i--) v = v * 256 + b[i];
            if (n && b[n - 1] & 0x80) v -= 2 ** (8 * n);
            push({ t: 'int', v });
          } else push(OTHER);
          break;
        }
        case 'STRING': {
          const raw = line(); const q = raw[0];
          if ((q !== 0x22 && q !== 0x27) || raw.length < 2 || raw[raw.length - 1] !== q) throw malformed('a quoted text value is missing its quotes');
          push(str(escapeDecode(raw.subarray(1, raw.length - 1)))); break;
        }
        case 'UNICODE': push(str(rawUnicodeEscape(line()))); break;
        case 'BINSTRING': { const n = i32(); if (n < 0) throw malformed('a text value has a negative length'); push(str(latin1(take(n)))); break; }
        case 'SHORT_BINSTRING': push(str(latin1(take(u8())))); break;
        case 'BINUNICODE': push(str(utf8(take(u32())))); break;
        case 'SHORT_BINUNICODE': push(str(utf8(take(u8())))); break;
        case 'BINUNICODE8': push(str(utf8(take(u64())))); break;
        case 'BINBYTES': take(u32()); push(OTHER); break;
        case 'SHORT_BINBYTES': take(u8()); push(OTHER); break;
        case 'BINBYTES8': case 'BYTEARRAY8': take(u64()); push(OTHER); break;
        case 'READONLY_BUFFER': top(); break;
        case 'PERSID': utf8(line()); push(OTHER); break;
        case 'BINPERSID': pop(); push(OTHER); break;
        case 'GLOBAL': case 'INST': {
          const module = utf8(line()); const fname = utf8(line());
          const c = recordImport(rec, module, fname);
          const g = { t: 'global', module: c.module, name: c.name };
          if (name === 'GLOBAL') push(g); else push(callOf(g, { t: 'tuple', items: cap(popMark()) }));
          break;
        }
        case 'STACK_GLOBAL': {
          const fname = pop(); const module = pop();
          if (module.t === 'str' && fname.t === 'str') {
            const c = recordImport(rec, module.v, fname.v);
            push({ t: 'global', module: c.module, name: c.name });
          } else {
            rec.counts.HIDDEN_IMPORT = (rec.counts.HIDDEN_IMPORT || 0) + 1;
            push(OTHER);
          }
          break;
        }
        case 'EXT1': case 'EXT2': case 'EXT4': {
          const code = name === 'EXT1' ? u8() : name === 'EXT2' ? u16() : i32();
          if (code <= 0) throw malformed('an extension reference has an invalid code');
          rec.extensions += 1; push(OTHER); break;
        }
        case 'REDUCE': { const args = pop(); const fn = pop(); push(callOf(fn, args)); break; }
        case 'NEWOBJ': { const args = pop(); const cls = pop(); push(callOf(cls, args)); break; }
        case 'NEWOBJ_EX': { pop(); const args = pop(); const cls = pop(); push(callOf(cls, args)); break; }
        case 'OBJ': {
          const items = popMark();
          if (!items.length) throw malformed('an object instruction has nothing to build');
          push(callOf(items[0], { t: 'tuple', items: cap(items.slice(1)) })); break;
        }
        case 'BUILD': {
          const state = pop(); const obj = top();
          if (obj.t === 'call') obj.state = state;
          if (isJoblibWrapper(obj)) pos = skipJoblibArray(bytes, pos, state, acc, rec, depth);
          break;
        }
        case 'EMPTY_LIST': push({ t: 'list', items: [] }); break;
        case 'EMPTY_TUPLE': push({ t: 'tuple', items: [] }); break;
        case 'EMPTY_DICT': push({ t: 'dict', entries: [] }); break;
        case 'LIST': push({ t: 'list', items: cap(popMark()) }); break;
        case 'TUPLE': push({ t: 'tuple', items: cap(popMark()) }); break;
        case 'TUPLE1': { const a = pop(); push({ t: 'tuple', items: [a] }); break; }
        case 'TUPLE2': { const b = pop(); const a = pop(); push({ t: 'tuple', items: [a, b] }); break; }
        case 'TUPLE3': { const c = pop(); const b = pop(); const a = pop(); push({ t: 'tuple', items: [a, b, c] }); break; }
        case 'DICT': {
          const items = popMark();
          if (items.length % 2) throw malformed('a dictionary has a key without a value');
          const entries = [];
          for (let i = 0; i < items.length && entries.length < L.maxContainerItems; i += 2) entries.push([items[i], items[i + 1]]);
          push({ t: 'dict', entries }); break;
        }
        case 'APPEND': { const v = pop(); const l = top(); if (l.t === 'list' && l.items.length < L.maxContainerItems) l.items.push(v); break; }
        case 'APPENDS': {
          const items = popMark(); const l = top();
          if (l.t === 'list') for (const v of items) { if (l.items.length >= L.maxContainerItems) break; l.items.push(v); }
          break;
        }
        case 'SETITEM': { const v = pop(); const k = pop(); const d = top(); if (d.t === 'dict' && d.entries.length < L.maxContainerItems) d.entries.push([k, v]); break; }
        case 'SETITEMS': {
          const items = popMark(); const d = top();
          if (items.length % 2) throw malformed('a dictionary has a key without a value');
          if (d.t === 'dict') for (let i = 0; i < items.length && d.entries.length < L.maxContainerItems; i += 2) d.entries.push([items[i], items[i + 1]]);
          break;
        }
        case 'ADDITEMS': popMark(); top(); break;
        case 'FROZENSET': popMark(); push(OTHER); break;
        case 'GET': case 'BINGET': case 'LONG_BINGET': {
          const k = name === 'GET' ? parseIntText(latin1(line()), false) : name === 'BINGET' ? u8() : u32();
          if (k === null) throw malformed('a memo reference is written incorrectly');
          if (!memo.has(k)) throw malformed(`a memo reference points to nothing (key ${k})`);
          push(memo.get(k)); break;
        }
        case 'PUT': case 'BINPUT': case 'LONG_BINPUT': {
          const k = name === 'PUT' ? parseIntText(latin1(line()), false) : name === 'BINPUT' ? u8() : u32();
          if (k === null || k < 0) throw malformed('a memo slot is written incorrectly');
          memoPut(k, top()); break;
        }
        case 'MEMOIZE': memoPut(memo.size, top()); break;
        default: throw malformed(`unhandled instruction ${name}`);
      }
    }
  } catch (e) {
    if (e instanceof PickleStop) return { ok: false, end: pos, error: e };
    throw e;
  }
}

/** joblib writes NumPy array bytes straight after the wrapper's BUILD; skip them rather than read them as instructions. */
function skipJoblibArray(bytes, pos, state, acc, rec, depth) {
  const dt = dtypeInfo(dictGet(state, 'dtype'));
  if (!dt) throw limited('a joblib array has a data type that could not be worked out, so the rest was not checked');
  if (dt.object) {
    if (depth + 1 > PICKLE_LIMITS.maxNestedDepth) throw limited('joblib arrays are nested too deeply to check');
    const r = parseStream(bytes, pos, acc, rec, depth + 1);
    rec.embedded += 1;
    if (!r.ok) throw r.error;
    return r.end;
  }
  let p = pos;
  const align = dictGet(state, 'numpy_array_alignment_bytes');
  if (align && align.t === 'int') {
    if (p >= bytes.length) throw malformed('joblib array padding is cut off');
    p += 1 + bytes[p];
  }
  const shape = dictGet(state, 'shape');
  if (!shape || shape.t !== 'tuple' || !shape.items.every(x => x.t === 'int' && x.v >= 0) || dt.itemsize === null) {
    throw limited('a joblib array has a size that could not be worked out, so the rest was not checked');
  }
  let size = dt.itemsize;
  for (const d of shape.items) size *= d.v;
  if (!Number.isSafeInteger(size) || p + size > bytes.length) throw malformed('joblib array data is cut off');
  return p + size;
}

/**
 * Walk every pickle stream from `start`. The first stream always counts, even if broken (a loader runs
 * instructions as it reads them). Later streams count only when they are complete pickles.
 */
function scanStreams(bytes, start, acc, expected = 0) {
  const out = { streams: 0, malformed: null, limit: null, trailing_bytes: 0 };
  let pos = start;
  if (pos >= bytes.length) { out.malformed = 'there is no pickle data'; return out; }
  while (pos < bytes.length) {
    if (expected && out.streams >= expected) break;
    if (out.streams >= PICKLE_LIMITS.maxStreams) { out.limit = 'the file holds too many pickles to check them all'; break; }
    const rec = newRecord();
    const r = parseStream(bytes, pos, acc, rec, 0);
    if (r.ok) { mergeRecord(acc, rec); out.streams += 1; pos = r.end; continue; }
    if (out.streams === 0 || expected || r.error.kind === 'limit') {
      mergeRecord(acc, rec);
      if (r.error.kind === 'limit') out.limit = r.error.message; else out.malformed = r.error.message;
      break;
    }
    out.trailing_bytes = bytes.length - pos;
    break;
  }
  return out;
}

// ---------------------------------------------------------------- containers

const u16le = (b, o) => b[o] | (b[o + 1] << 8);
const u32le = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const u64le = (b, o) => u32le(b, o + 4) * 2 ** 32 + u32le(b, o);

/** ZIP central directory with offsets and sizes (ZIP64 aware). Returns null when it is not a readable ZIP. */
export function readZipDirectory(bytes) {
  const start = Math.max(0, bytes.length - 65557);
  let eocd = -1;
  for (let i = bytes.length - 22; i >= start; i--) {
    if (bytes[i] === 0x50 && bytes[i + 1] === 0x4b && bytes[i + 2] === 0x05 && bytes[i + 3] === 0x06) { eocd = i; break; }
  }
  if (eocd < 0) return null;
  let count = u16le(bytes, eocd + 10); let cdOff = u32le(bytes, eocd + 16);
  if ((count === 0xffff || cdOff === 0xffffffff) && eocd >= 20 && u32le(bytes, eocd - 20) === 0x07064b50) {
    const z64 = u64le(bytes, eocd - 12);
    if (z64 + 56 <= bytes.length && u32le(bytes, z64) === 0x06064b50) { count = u64le(bytes, z64 + 32); cdOff = u64le(bytes, z64 + 48); }
  }
  if (cdOff >= bytes.length) return null;
  const dec = new TextDecoder('utf-8', { fatal: false });
  const entries = []; let p = cdOff;
  for (let n = 0; n < count && n < PICKLE_LIMITS.maxZipEntries && p + 46 <= bytes.length; n++) {
    if (u32le(bytes, p) !== 0x02014b50) break;
    const flags = u16le(bytes, p + 8); const method = u16le(bytes, p + 10);
    let csize = u32le(bytes, p + 20); let usize = u32le(bytes, p + 24);
    const nameLen = u16le(bytes, p + 28); const extraLen = u16le(bytes, p + 30); const commentLen = u16le(bytes, p + 32);
    let local = u32le(bytes, p + 42);
    const name = dec.decode(bytes.subarray(p + 46, p + 46 + nameLen));
    let e = p + 46 + nameLen; const eEnd = Math.min(bytes.length, e + extraLen);
    while (e + 4 <= eEnd) {
      const id = u16le(bytes, e); const sz = u16le(bytes, e + 2); let q = e + 4; const qEnd = e + 4 + sz;
      if (id === 0x0001) {
        if (usize === 0xffffffff && q + 8 <= qEnd) { usize = u64le(bytes, q); q += 8; }
        if (csize === 0xffffffff && q + 8 <= qEnd) { csize = u64le(bytes, q); q += 8; }
        if (local === 0xffffffff && q + 8 <= qEnd) local = u64le(bytes, q);
      }
      e = qEnd;
    }
    entries.push({ name, flags, method, csize, usize, local });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

async function inflate(bytes, format, limit, deadline) {
  if (typeof DecompressionStream !== 'function' || typeof Blob !== 'function') return { ok: false, reason: 'this browser cannot unpack compressed data' };
  let ds;
  try { ds = new DecompressionStream(format); } catch { return { ok: false, reason: 'this browser cannot unpack this kind of compression' }; }
  const reader = new Blob([bytes]).stream().pipeThrough(ds).getReader();
  const chunks = []; let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > limit) { await reader.cancel().catch(() => {}); return { ok: false, reason: 'it unpacks to more data than the scan limit' }; }
      if (Date.now() > deadline) { await reader.cancel().catch(() => {}); return { ok: false, reason: 'the time limit for checking this file was reached' }; }
      chunks.push(value);
    }
  } catch {
    return { ok: false, reason: 'the compressed data is damaged', corrupt: true };
  }
  const out = new Uint8Array(total); let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  return { ok: true, data: out };
}

async function readZipMember(bytes, entry, deadline) {
  if (entry.flags & 1) return { ok: false, reason: 'it is password-protected' };
  const lo = entry.local;
  if (lo + 30 > bytes.length || u32le(bytes, lo) !== 0x04034b50) return { ok: false, reason: 'its ZIP entry header is damaged', corrupt: true };
  const dataStart = lo + 30 + u16le(bytes, lo + 26) + u16le(bytes, lo + 28);
  if (dataStart + entry.csize > bytes.length) return { ok: false, reason: 'it is cut off', corrupt: true };
  if (entry.usize > PICKLE_LIMITS.maxDecompressedBytes) return { ok: false, reason: 'it is larger than the scan limit' };
  const raw = bytes.subarray(dataStart, dataStart + entry.csize);
  if (entry.method === 0) {
    if (entry.csize !== entry.usize) return { ok: false, reason: 'its stored size does not match', corrupt: true };
    return { ok: true, data: raw };
  }
  if (entry.method === 8) {
    const r = await inflate(raw, 'deflate-raw', Math.min(PICKLE_LIMITS.maxDecompressedBytes, entry.usize), deadline);
    if (r.ok && r.data.length !== entry.usize) return { ok: false, reason: 'its unpacked size does not match', corrupt: true };
    return r;
  }
  return { ok: false, reason: `it uses ZIP compression method ${entry.method}, which is not supported here` };
}

const NPY_MAGIC = [0x93, 0x4e, 0x55, 0x4d, 0x50, 0x59];
const LEGACY_TORCH = [0x80, 0x02, 0x8a, 0x0a, 0x6c, 0xfc, 0x9c, 0x46, 0xf9, 0x20, 0x6a, 0xa8, 0x50, 0x19, 0x2e];
const startsWithBytes = (b, sig, at = 0) => b.length >= at + sig.length && sig.every((x, i) => b[at + i] === x);

/** Parse a .npy header. Returns { object, dataStart } or { error }. */
export function parseNpyHeader(bytes) {
  if (!startsWithBytes(bytes, NPY_MAGIC) || bytes.length < 10) return { error: 'not a NumPy file' };
  const major = bytes[6];
  let hlen; let start;
  if (major === 1) { hlen = u16le(bytes, 8); start = 10; } else if (major === 2 || major === 3) {
    if (bytes.length < 12) return { error: 'the NumPy header is cut off' };
    hlen = u32le(bytes, 8); start = 12;
  } else return { error: `unknown NumPy file version ${major}` };
  if (hlen > PICKLE_LIMITS.maxNpyHeaderBytes) return { error: 'the NumPy header is unreasonably large' };
  if (start + hlen > bytes.length) return { error: 'the NumPy header is cut off' };
  const header = latin1(bytes.subarray(start, start + hlen));
  const descr = findNpyDescr(header);
  if (!descr) return { error: 'the NumPy header has no data type' };
  return { object: /'\|?O\d*'/.test(descr), dataStart: start + hlen };
}

/** Linear-time equivalent of /'descr'\s*:\s*('[^']*'|\[[\s\S]*\])/ (the greedy bracket form ends at the last ']'). */
function findNpyDescr(header) {
  const lastBracket = header.lastIndexOf(']');
  const isSpace = c => c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f' || c === '\v';
  for (let at = header.indexOf("'descr'"); at >= 0; at = header.indexOf("'descr'", at + 1)) {
    let p = at + 7;
    while (p < header.length && isSpace(header[p])) p += 1;
    if (header[p] !== ':') continue;
    p += 1;
    while (p < header.length && isSpace(header[p])) p += 1;
    if (header[p] === "'") {
      const close = header.indexOf("'", p + 1);
      if (close > 0) return header.slice(p, close + 1);
    } else if (header[p] === '[' && lastBracket > p) {
      return header.slice(p, lastBracket + 1);
    }
  }
  return null;
}

const isZlibHeader = b => b.length >= 2 && (b[0] & 0x0f) === 8 && (b[0] >> 4) <= 7 && ((b[0] << 8) | b[1]) % 31 === 0;

/** Signature sniffing for the formats this module handles (independent of file-guard.mjs). */
export function sniffPickleContainer(bytes) {
  if (startsWithBytes(bytes, [0x50, 0x4b, 0x03, 0x04]) || startsWithBytes(bytes, [0x50, 0x4b, 0x05, 0x06])) return 'zip';
  if (startsWithBytes(bytes, NPY_MAGIC)) return 'npy';
  if (startsWithBytes(bytes, [0x1f, 0x8b])) return 'gzip';
  if (startsWithBytes(bytes, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) || startsWithBytes(bytes, [0x42, 0x5a, 0x68])
    || startsWithBytes(bytes, [0x28, 0xb5, 0x2f, 0xfd]) || startsWithBytes(bytes, [0x04, 0x22, 0x4d, 0x18])
    || startsWithBytes(bytes, [0x5d, 0x00, 0x00])) return 'other-compression';
  if (startsWithBytes(bytes, LEGACY_TORCH)) return 'torch-legacy';
  if (bytes.length >= 3 && bytes[0] === 0x80 && bytes[1] >= 2 && bytes[1] <= 5 && isPickleOpcode(bytes[2])) return 'pickle';
  if (isZlibHeader(bytes)) return 'zlib';
  return 'unknown';
}

function extensions(filename) {
  const base = String(filename || '').split(/[\\/]/).pop().toLowerCase();
  const i = base.lastIndexOf('.');
  const ext = i > 0 ? base.slice(i) : '';
  const stem = i > 0 ? base.slice(0, i) : base;
  const j = stem.lastIndexOf('.');
  return { ext, inner: j > 0 ? stem.slice(j) : '' };
}

// ---------------------------------------------------------------- report and findings

const RISK_ORDER = { dangerous: 0, unknown: 1, library: 2, safe: 3 };

function listNames(items, n = 6) {
  const names = items.slice(0, n).map(i => i.full);
  return items.length > n ? `${names.join(', ')} and ${items.length - n} more` : names.join(', ');
}

function buildFindings(r) {
  const findings = [];
  const add = (code, severity, detail) => findings.push({ code, severity, detail });
  if (!r.contains_pickle) {
    add('PICKLE_FILE', 'info', `${r.kind}: it holds plain numbers only, not Python objects, so loading it with NumPy's default settings does not run code.`);
    return findings;
  }
  add('PICKLE_FILE', 'info', `${r.kind}. Opening it in Python (pickle, joblib, torch.load and similar) can run code hidden inside, so only open it if you trust where it came from.`);
  const dangerous = r.imports.filter(i => i.risk === 'dangerous');
  const unknown = r.imports.filter(i => i.risk === 'unknown');
  const library = r.imports.filter(i => i.risk === 'library');
  if (dangerous.length) {
    const reasons = Array.from(new Set(dangerous.map(i => i.reason))).slice(0, 3).join('; ');
    add('PICKLE_DANGEROUS_IMPORT', 'high', `Opening this file would load ${listNames(dangerous)}, which can ${reasons}. Real model and data files do not need this. Do not open it.`);
  }
  if (r.hidden_imports) {
    add('PICKLE_DANGEROUS_IMPORT', 'high', `The file works out the name of ${r.hidden_imports === 1 ? 'a Python function' : `${r.hidden_imports} Python functions`} only while it is being opened, so it cannot be checked in advance. Real model files name what they load.`);
  }
  if (unknown.length || r.extension_refs) {
    const what = unknown.length ? listNames(unknown) : 'functions registered by number instead of by name';
    add('PICKLE_UNKNOWN_IMPORT', 'medium', `Opening this file would also load Python code SATARK does not recognise: ${what}. It may be the author's own code; make sure you trust the source.`);
  }
  if (library.length) {
    add('PICKLE_UNKNOWN_IMPORT', 'low', `It uses parts of well-known data or machine-learning libraries (${listNames(library, 4)}). That is normal for saved models, but still means their code runs when it is opened.`);
  }
  if (r.problems.length) {
    add('PICKLE_MALFORMED', 'medium', `The pickle data is damaged or cut off: ${r.problems[0]}. Broken files can be used to confuse scanners, and anything before the damage would still run.`);
  }
  if (r.extra_streams) {
    add('PICKLE_MULTIPLE_STREAMS', 'medium', `The file holds ${r.streams} separate pickles back to back. Normally there is one; extra hidden pickles are a known way to sneak code past checks.`);
  }
  if (r.not_inspected.length) {
    add('PICKLE_NOT_INSPECTED', 'medium', `Part of this file could not be checked: ${r.not_inspected[0]}. Treat the unchecked part as unknown.`);
  }
  if (r.trailing_bytes) {
    add('PICKLE_TRAILING_DATA', 'low', `${r.trailing_bytes} extra bytes follow the pickle. Python ignores them when opening it normally.`);
  }
  return findings;
}

function finish(kind, acc, parts) {
  const imports = Array.from(acc.imports.values())
    .sort((a, b) => RISK_ORDER[a.risk] - RISK_ORDER[b.risk] || (a.full < b.full ? -1 : a.full > b.full ? 1 : 0))
    .slice(0, PICKLE_LIMITS.maxReportedImports)
    .map(({ module, name, full, risk, reason, count }) => ({ module, name, full, risk, reason, count }));
  const opcode_counts = {};
  for (const k of ['REDUCE', 'BUILD', 'NEWOBJ', 'NEWOBJ_EX', 'OBJ', 'INST', 'GLOBAL', 'STACK_GLOBAL', 'EXT1', 'EXT2', 'EXT4', 'PERSID', 'BINPERSID', 'NEXT_BUFFER']) opcode_counts[k] = acc.counts[k] || 0;
  const details = {
    kind,
    contains_pickle: parts.contains_pickle !== false,
    container_verified: Boolean(parts.container_verified),
    streams: parts.streams || 0,
    extra_streams: Boolean(parts.extra_streams),
    protocol: acc.protocol,
    members_inspected: parts.members || [],
    imports,
    hidden_imports: acc.counts.HIDDEN_IMPORT || 0,
    extension_refs: acc.extensions,
    embedded_pickles: acc.embedded,
    opcode_counts,
    total_opcodes: acc.ops,
    problems: parts.problems || [],
    not_inspected: parts.not_inspected || [],
    trailing_bytes: parts.trailing_bytes || 0,
    executed: false,
  };
  return { kind, findings: buildFindings(details), details };
}

function absorb(parts, r, label = '') {
  const pre = label ? `${label}: ` : '';
  parts.streams = (parts.streams || 0) + r.streams;
  if (r.malformed) parts.problems.push(pre + r.malformed);
  if (r.limit) parts.not_inspected.push(pre + r.limit);
  parts.trailing_bytes = (parts.trailing_bytes || 0) + r.trailing_bytes;
  if (r.streams > 1) parts.extra_streams = true;
}

const NOT_PICKLE = Object.freeze({ kind: null, findings: [], details: null });

/**
 * Inspect bytes that may be a Python pickle or a pickle-based model file. Never loads or executes anything.
 * `kind` is null (and `findings` empty) when the bytes are not a supported pickle-based format.
 * `details.container_verified` is true when the container structure proves the extension is a genuine model
 * format (for example a PyTorch ZIP named .pt, or a gzip-compressed pickle named .joblib).
 * @param {Uint8Array} bytes
 * @param {string} filename
 * @returns {Promise<{ kind: string|null, findings: {code: string, severity: 'high'|'medium'|'low'|'info', detail: string}[], details: object|null }>}
 */
export async function inspectPickleFile(bytes, filename) {
  if (bytes instanceof ArrayBuffer) bytes = new Uint8Array(bytes);
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) return NOT_PICKLE;
  const { ext, inner } = extensions(filename);
  const named = NAMED_PICKLE_EXTENSIONS.has(ext) || NAMED_PICKLE_EXTENSIONS.has(inner);
  const sniff = sniffPickleContainer(bytes);
  const relevant = sniff !== 'unknown' && sniff !== 'zip' && sniff !== 'gzip' && sniff !== 'zlib' && sniff !== 'other-compression';
  if (bytes.length > PICKLE_LIMITS.maxInspectBytes) {
    if (!relevant && !named && !PICKLE_EXTENSIONS.has(ext)) return NOT_PICKLE;
    return finish('Pickle-based file', emptyAcc(), { problems: [], not_inspected: ['it is larger than the scan limit'], members: [] });
  }
  const acc = emptyAcc();
  const parts = { problems: [], not_inspected: [], members: [] };

  if (sniff === 'zip') {
    const dir = readZipDirectory(bytes);
    if (!dir) return NOT_PICKLE;
    const isData = e => /(^|\/)data\.pkl$/.test(e.name);
    const torch = dir.some(isData);
    const pkl = dir.filter(e => /\.pkl$/i.test(e.name)).sort((a, b) => Number(isData(b)) - Number(isData(a)));
    const npy = ext === '.npz' ? dir.filter(e => /\.npy$/i.test(e.name)) : [];
    if (!pkl.length && !npy.length) return NOT_PICKLE;
    const ordered = [...pkl, ...npy];
    if (ordered.length > PICKLE_LIMITS.maxMembers) parts.not_inspected.push(`only the first ${PICKLE_LIMITS.maxMembers} of ${ordered.length} pickle entries were checked`);
    let any = false;
    for (const entry of ordered.slice(0, PICKLE_LIMITS.maxMembers)) {
      const m = await readZipMember(bytes, entry, acc.deadline);
      if (!m.ok) { (m.corrupt ? parts.problems : parts.not_inspected).push(`${entry.name} was not checked because ${m.reason}`); continue; }
      parts.members.push(entry.name);
      if (/\.npy$/i.test(entry.name)) {
        const h = parseNpyHeader(m.data);
        if (h.error) { parts.problems.push(`${entry.name}: ${h.error}`); continue; }
        if (!h.object) continue;
        any = true; absorb(parts, scanStreams(m.data, h.dataStart, acc), entry.name); continue;
      }
      any = true;
      absorb(parts, scanStreams(m.data, 0, acc), entry.name);
    }
    const kind = torch ? 'PyTorch model checkpoint (ZIP)' : npy.length ? 'NumPy archive (.npz)' : 'ZIP archive with pickle files';
    const verified = (torch && TORCH_ZIP_EXTENSIONS.has(ext)) || (npy.length > 0 && ext === '.npz');
    const plain = !any && !parts.problems.length && !parts.not_inspected.length;
    return finish(kind, acc, { ...parts, contains_pickle: !plain, container_verified: verified });
  }

  if (sniff === 'npy') {
    const h = parseNpyHeader(bytes);
    if (h.error) { parts.problems.push(h.error); return finish('NumPy array (.npy)', acc, parts); }
    if (!h.object) return finish('NumPy array (.npy)', acc, { ...parts, contains_pickle: false, container_verified: ext === '.npy' });
    absorb(parts, scanStreams(bytes, h.dataStart, acc));
    return finish('NumPy array holding Python objects (.npy)', acc, { ...parts, container_verified: ext === '.npy' });
  }

  if ((sniff === 'gzip' || sniff === 'zlib') && named) {
    const label = sniff;
    const r = await inflate(bytes, sniff === 'gzip' ? 'gzip' : 'deflate', PICKLE_LIMITS.maxDecompressedBytes, acc.deadline);
    if (!r.ok) {
      (r.corrupt ? parts.problems : parts.not_inspected).push(`the ${label}-compressed contents were not checked because ${r.reason}`);
      return finish(`Compressed pickle (${label})`, acc, parts);
    }
    if (!r.data.length || !isPickleOpcode(r.data[0])) return NOT_PICKLE;
    const s = scanStreams(r.data, 0, acc);
    absorb(parts, s);
    return finish(`Compressed pickle (${label})`, acc, { ...parts, container_verified: s.streams >= 1 && !s.malformed });
  }

  if (sniff === 'other-compression') {
    if (!named) return NOT_PICKLE;
    parts.not_inspected.push('it is compressed in a format this check cannot unpack (for example xz, lzma, bz2 or lz4)');
    return finish('Compressed pickle', acc, parts);
  }

  if (sniff === 'torch-legacy') {
    const r = scanStreams(bytes, 0, acc, 5);
    absorb(parts, r);
    parts.extra_streams = false; parts.trailing_bytes = 0;
    return finish('PyTorch model checkpoint (legacy format)', acc, { ...parts, container_verified: true });
  }

  const looksPickle = sniff === 'pickle' || (named && sniff === 'unknown' && isPickleOpcode(bytes[0]));
  if (!looksPickle) return NOT_PICKLE;
  absorb(parts, scanStreams(bytes, 0, acc));
  const joblib = ext === '.joblib' || Array.from(acc.imports.keys()).some(k => /numpy_pickle\./.test(k));
  return finish(joblib ? 'joblib file (Python pickle)' : 'Python pickle', acc, parts);
}

function emptyAcc() {
  return { ops: 0, deadline: Date.now() + PICKLE_LIMITS.maxMillis, imports: new Map(), counts: {}, protocol: 0, embedded: 0, extensions: 0 };
}
