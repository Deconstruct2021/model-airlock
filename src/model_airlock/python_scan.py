"""Static checks for Python source shipped with a model or custom node."""

from __future__ import annotations

import ast
import base64
import binascii
import re
from pathlib import Path

from model_airlock.constants import MAX_TEXT_BYTES
from model_airlock.findings import Finding

URL_RE = re.compile(r"(?i)\b(?:https?|ftp|wss?)://[^\s'\"<>)\]}]+")
DOWNLOAD_SUFFIXES = (
    ".safetensors",
    ".ckpt",
    ".pt",
    ".pth",
    ".bin",
    ".pkl",
    ".pickle",
    ".zip",
    ".exe",
    ".dll",
    ".so",
    ".py",
    ".sh",
    ".gguf",
)
CUSTOM_MODEL_RE = re.compile(
    r"^(modeling_.+|configuration_.+|modular_.+|tokenization_.+)\.py$",
    re.IGNORECASE,
)
B64_RE = re.compile(r"^[A-Za-z0-9+/]{80,}={0,2}$")
HASH_NAMES = {"sha1", "sha256", "sha384", "sha512", "md5", "blake2b", "blake2s", "file_digest"}
HASH_ATTRS = {"hexdigest", "digest", "sha256", "sha1", "md5", "sha512"}

NETWORK_IMPORT_ROOTS = {
    "requests",
    "httpx",
    "aiohttp",
    "socket",
    "wget",
    "websockets",
    "urllib3",
    "httplib2",
    "pycurl",
    "ftplib",
}

NETWORK_CALLS = {
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.patch",
    "requests.delete",
    "requests.head",
    "requests.request",
    "requests.Session",
    "urllib.request.urlopen",
    "urllib.request.urlretrieve",
    "urllib.request.URLopener",
    "urllib.request.FancyURLopener",
    "httpx.get",
    "httpx.post",
    "httpx.put",
    "httpx.patch",
    "httpx.delete",
    "httpx.head",
    "httpx.request",
    "httpx.stream",
    "httpx.Client",
    "httpx.AsyncClient",
    "aiohttp.ClientSession",
    "aiohttp.request",
    "socket.socket",
    "socket.create_connection",
    "socket.getaddrinfo",
    "wget.download",
    "http.client.HTTPConnection",
    "http.client.HTTPSConnection",
    "ftplib.FTP",
    "ftplib.FTP_TLS",
    "urllib3.PoolManager",
    "websockets.connect",
    "pycurl.Curl",
    "huggingface_hub.hf_hub_download",
    "huggingface_hub.snapshot_download",
}

HF_HELPERS = {
    "huggingface_hub.hf_hub_download",
    "huggingface_hub.snapshot_download",
}

HTTP_METHOD_ATTRS = {"get", "post", "put", "patch", "delete", "head", "request", "urlopen", "urlretrieve", "download"}

OS_EXACT = {
    "os.system",
    "os.popen",
    "os.startfile",
    "posix.system",
    "nt.system",
    "commands.getoutput",
    "commands.getstatusoutput",
}
OS_PREFIXES = ("os.exec", "os.spawn", "posix.exec", "posix.spawn", "nt.exec", "nt.spawn")

SUBPROCESS_FUNCS = {
    "run",
    "call",
    "Popen",
    "check_output",
    "check_call",
    "getoutput",
    "getstatusoutput",
}

PICKLE_LOADS = {
    "pickle.load",
    "pickle.loads",
    "_pickle.load",
    "_pickle.loads",
    "dill.load",
    "dill.loads",
    "cloudpickle.load",
    "cloudpickle.loads",
    "joblib.load",
}

OBFUSCATION_CALLS = {
    "base64.b64decode",
    "base64.urlsafe_b64decode",
    "base64.b32decode",
    "base64.b16decode",
    "binascii.a2b_base64",
    "codecs.decode",
    "zlib.decompress",
    "gzip.decompress",
    "bz2.decompress",
    "lzma.decompress",
}

MARSHAL_CALLS = {"marshal.loads", "marshal.load"}
EVAL_NAMES = {"eval", "exec", "compile"}
CODE_HINTS = ("import ", "exec(", "eval(", "socket", "subprocess", "system(", "http://", "https://")


def scan_python_file(path: Path, rel: str) -> list[Finding]:
    try:
        size = path.stat().st_size
    except OSError as exc:
        return [_io(rel, exc)]
    if size > MAX_TEXT_BYTES:
        return [
            Finding(
                "caution",
                "python.skipped",
                rel,
                "Python file is larger than the scan limit and was not parsed.",
                detail=f"Limit is {MAX_TEXT_BYTES} bytes.",
            )
        ]
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [_io(rel, exc)]
    return scan_python_source(source, rel)


def scan_python_source(source: str, rel: str) -> list[Finding]:
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return [
            Finding(
                "caution",
                "python.parse_error",
                rel,
                "Python file could not be parsed, so these checks did not cover it.",
                line=exc.lineno,
                detail=exc.msg or "",
            )
        ]
    return _SourceScanner(source, rel, tree).findings


class _SourceScanner:
    def __init__(self, source: str, rel: str, tree: ast.AST) -> None:
        self.source = source
        self.lines = source.splitlines()
        self.rel = rel
        self.tree = tree
        self.findings: list[Finding] = []
        self.aliases: dict[str, str] = {}
        self.network_imports: list[tuple[int, str, bool]] = []
        self.subprocess_imports: list[tuple[int, bool]] = []
        self.functions: dict[str, ast.AST] = {}
        self._walk_defs(tree)
        import_time = _import_time_functions(tree, self.functions)
        self._visit(tree, function=None, import_time_functions=import_time)
        self._emit_import_findings()
        self._emit_standalone_urls(tree)

    def _walk_defs(self, node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions[child.name] = child
            self._walk_defs(child)

    def _visit(
        self,
        node: ast.AST,
        function: ast.AST | None,
        import_time_functions: set[str],
    ) -> None:
        at_import = function is None or (
            isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef))
            and function.name in import_time_functions
        )
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            self._record_import(node, inside_function=function is not None)
        elif isinstance(node, ast.Assign):
            self._record_trust_assignment(node)
        elif isinstance(node, ast.AnnAssign):
            target = node.target
            if isinstance(target, ast.Name) and target.id == "trust_remote_code" and node.value is not None:
                self._trust_value(node.value, node.lineno)
        elif isinstance(node, ast.Call):
            self._record_call(node, function=function, at_import=at_import)
        elif isinstance(node, ast.Constant):
            self._record_long_blob(node, function=function)
        for child in ast.iter_child_nodes(node):
            next_function = function
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                next_function = child
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                next_function = node
            self._visit(child, next_function, import_time_functions)

    def _record_import(self, node: ast.Import | ast.ImportFrom, inside_function: bool) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".", 1)[0]
                target = alias.name if alias.asname else alias.name.split(".", 1)[0]
                if alias.asname:
                    target = alias.name
                self.aliases[local] = target
                self._note_module(alias.name, None, node.lineno, inside_function)
            return
        module = node.module or ""
        for alias in node.names:
            local = alias.asname or alias.name
            if alias.name == "*":
                self.findings.append(
                    Finding(
                        "caution",
                        "python.star_import",
                        self.rel,
                        f"Star import from {module or 'an unknown module'} hides which names are bound.",
                        line=node.lineno,
                    )
                )
                continue
            full = f"{module}.{alias.name}" if module else alias.name
            self.aliases[local] = full
        names = [alias.name for alias in node.names]
        self._note_module(module, names, node.lineno, inside_function)

    def _note_module(
        self,
        module: str,
        names: list[str] | None,
        line: int,
        inside_function: bool,
    ) -> None:
        root = module.split(".", 1)[0]
        if _is_network_import(module, names):
            label = module if not names else module
            if names and module in {"urllib", "http"}:
                label = ".".join([module, next(name for name in names if name in {"request", "client"})])
            self.network_imports.append((line, label, inside_function))
        if root == "subprocess" or (names and "subprocess" in names and module in {"", "os"}):
            self.subprocess_imports.append((line, inside_function))

    def _emit_import_findings(self) -> None:
        call_text = " ".join(finding.summary + finding.detail for finding in self.findings)
        has_network_call = any(finding.rule == "python.network_call" for finding in self.findings)
        seen_net: set[str] = set()
        for line, module, inside in self.network_imports:
            if module in seen_net:
                continue
            root = module.split(".", 1)[0]
            if root in call_text or module in call_text:
                continue
            seen_net.add(module)
            where = "inside a function" if inside else "at import time"
            if has_network_call:
                summary = f"Imports {module} ({where})."
                detail = "A network call in this file was matched separately."
            else:
                summary = f"Imports {module} ({where}) and no direct network call was matched."
                detail = "A later alias or wrapper may still open a connection."
            self.findings.append(
                Finding(
                    "caution",
                    "python.network_import",
                    self.rel,
                    summary,
                    line=line,
                    detail=detail,
                )
            )
        if any(finding.rule == "python.subprocess" for finding in self.findings):
            return
        if self.subprocess_imports:
            line, inside = self.subprocess_imports[0]
            where = "inside a function" if inside else "at import time"
            self.findings.append(
                Finding(
                    "caution",
                    "python.subprocess_import",
                    self.rel,
                    f"Imports subprocess ({where}) and no subprocess call was matched.",
                    line=line,
                )
            )

    def _record_trust_assignment(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id == "trust_remote_code":
                self._trust_value(node.value, node.lineno)

    def _trust_value(self, value: ast.AST, line: int) -> None:
        if isinstance(value, ast.Constant) and value.value is True:
            self.findings.append(
                Finding(
                    "high",
                    "python.trust_remote_code",
                    self.rel,
                    "trust_remote_code is set to True.",
                    line=line,
                    detail=self._snippet(line)
                    + " Loaders that honor this flag may run custom modelling code.",
                )
            )
            return
        if isinstance(value, ast.Constant) and value.value is False:
            return
        self.findings.append(
            Finding(
                "caution",
                "python.trust_remote_code",
                self.rel,
                "trust_remote_code is set, but not to a literal false.",
                line=line,
                detail=self._snippet(line),
            )
        )

    def _record_call(self, node: ast.Call, function: ast.AST | None, at_import: bool) -> None:
        for keyword in node.keywords:
            if keyword.arg == "trust_remote_code":
                self._trust_value(keyword.value, node.lineno)
        resolved = self._resolve_call(node.func)
        if resolved is None:
            self._record_method_url(node, function=function, at_import=at_import)
            return
        scope = function if function is not None else self.tree
        if self._is_network(resolved):
            self._network_finding(node, resolved, scope, at_import)
        if self._is_os_command(resolved):
            self.findings.append(
                Finding(
                    "high",
                    "python.os_command",
                    self.rel,
                    f"Calls {resolved}.",
                    line=node.lineno,
                    detail=self._command_detail(node),
                )
            )
        if self._is_subprocess(resolved):
            self.findings.append(
                Finding(
                    "high",
                    "python.subprocess",
                    self.rel,
                    f"Calls {resolved}.",
                    line=node.lineno,
                    detail=self._command_detail(node),
                )
            )
        pickle_root = resolved.split(".", 1)[0]
        if resolved in PICKLE_LOADS or (
            resolved.endswith(".loads") and pickle_root in {"pickle", "_pickle", "dill", "cloudpickle"}
        ):
            self.findings.append(
                Finding(
                    "high",
                    "python.pickle_load",
                    self.rel,
                    f"Calls {resolved}, which unpickles data.",
                    line=node.lineno,
                    detail=self._snippet(node.lineno),
                )
            )
        if resolved in {"torch.load", "torch.jit.load"}:
            self._torch_load(node, resolved)
        if resolved in EVAL_NAMES or resolved in {f"builtins.{name}" for name in EVAL_NAMES}:
            same_scope_decode = _calls_obfuscation(scope)
            detail = self._snippet(node.lineno)
            if same_scope_decode:
                detail = detail + " A decode or decompress call is in the same scope."
            self.findings.append(
                Finding(
                    "high",
                    "python.eval_exec",
                    self.rel,
                    f"Calls {resolved.split('.')[-1]}, which runs a string or code object.",
                    line=node.lineno,
                    detail=detail,
                )
            )
        if resolved in {"getattr", "builtins.getattr"} and _const_strings(node) & {"eval", "exec", "compile", "__import__"}:
            self.findings.append(
                Finding(
                    "high",
                    "python.eval_exec",
                    self.rel,
                    "getattr looks up eval, exec, compile, or __import__.",
                    line=node.lineno,
                    detail=self._snippet(node.lineno),
                )
            )
        if resolved in MARSHAL_CALLS:
            self.findings.append(
                Finding(
                    "high",
                    "python.obfuscation",
                    self.rel,
                    f"Calls {resolved}, which can restore code objects.",
                    line=node.lineno,
                    detail=self._snippet(node.lineno),
                )
            )
        elif resolved in OBFUSCATION_CALLS:
            severity = "high" if _calls_eval(scope) else "caution"
            self.findings.append(
                Finding(
                    severity,
                    "python.obfuscation",
                    self.rel,
                    f"Calls {resolved}.",
                    line=node.lineno,
                    detail=self._snippet(node.lineno)
                    + (
                        " eval or exec is in the same scope."
                        if severity == "high"
                        else " No eval or exec was found in the same scope."
                    ),
                )
            )
        self._record_method_url(node, function=function, at_import=at_import)

    def _network_finding(self, node: ast.Call, resolved: str, scope: ast.AST, at_import: bool) -> None:
        urls = _urls_in(node)
        checksum = _scope_has_checksum(scope, module_only=function_is_module(scope))
        hf = resolved in HF_HELPERS or resolved.endswith(".hf_hub_download") or resolved.endswith(
            ".snapshot_download"
        )
        if hf:
            check = (
                "The call is a Hugging Face hub download helper. Those helpers compare a content hash "
                "when used in the usual way. This scan cannot see whether that check would pass."
            )
        elif checksum:
            check = "A checksum comparison appears in the same scope."
        else:
            check = "No checksum verification was found in the same scope."
        where = "at import or first run" if at_import else "when the surrounding function runs"
        url_text = f" Literal URL: {urls[0]}" if urls else " No literal URL was attached to the call."
        self.findings.append(
            Finding(
                "high" if at_import else "caution",
                "python.network_call",
                self.rel,
                f"Network call {resolved} runs {where}.",
                line=node.lineno,
                detail=check + url_text,
            )
        )

    def _torch_load(self, node: ast.Call, resolved: str) -> None:
        flag = None
        dynamic = False
        for keyword in node.keywords:
            if keyword.arg != "weights_only":
                continue
            if isinstance(keyword.value, ast.Constant) and isinstance(keyword.value.value, bool):
                flag = keyword.value.value
            else:
                dynamic = True
        if flag is True and not dynamic:
            self.findings.append(
                Finding(
                    "caution",
                    "python.torch_load",
                    self.rel,
                    f"Calls {resolved} with weights_only=True.",
                    line=node.lineno,
                    detail=(
                        "On recent PyTorch that argument refuses many pickle paths. "
                        "This scan cannot see which PyTorch version will load the file. "
                        + self._snippet(node.lineno)
                    ),
                )
            )
            return
        if dynamic:
            detail = "weights_only is not a literal. "
        elif flag is False:
            detail = "weights_only is false. "
        else:
            detail = "weights_only is omitted, so the loader unpickles the checkpoint. "
        self.findings.append(
            Finding(
                "high",
                "python.torch_load",
                self.rel,
                f"Calls {resolved}, which can unpickle a checkpoint.",
                line=node.lineno,
                detail=detail + self._snippet(node.lineno),
            )
        )

    def _record_method_url(self, node: ast.Call, function: ast.AST | None, at_import: bool) -> None:
        func = node.func
        if not isinstance(func, ast.Attribute) or func.attr not in HTTP_METHOD_ATTRS:
            return
        resolved = self._resolve_call(func)
        if resolved in NETWORK_CALLS:
            return
        urls = _urls_in(node)
        if not urls:
            return
        receiver = _dotted(func.value) or ""
        tail = receiver.split(".")[-1].lower()
        receiver_hint = any(token in tail for token in ("session", "client", "http", "sock", "curl", "request"))
        uncommon = func.attr in {"urlopen", "urlretrieve", "download"}
        if not receiver_hint and not uncommon:
            return
        scope = function if function is not None else self.tree
        label = f"{receiver}.{func.attr}" if receiver else func.attr
        self._network_finding(node, label, scope, at_import)

    def _record_long_blob(self, node: ast.Constant, function: ast.AST | None) -> None:
        if not isinstance(node.value, str) or not B64_RE.match(node.value):
            return
        decoded = _try_b64(node.value)
        code_like = bool(decoded and any(hint in decoded for hint in CODE_HINTS))
        scope = function if function is not None else self.tree
        if code_like or _calls_eval(scope):
            severity = "high"
            note = "The decoded text looks like code or the same scope calls eval or exec."
        else:
            severity = "caution"
            note = "The decoded text was not classified as code, and it was not executed."
        self.findings.append(
            Finding(
                severity,
                "python.obfuscation",
                self.rel,
                f"Long base64 blob ({len(node.value)} characters).",
                line=getattr(node, "lineno", None),
                detail=note,
            )
        )

    def _emit_standalone_urls(self, tree: ast.AST) -> None:
        reported_lines = {finding.line for finding in self.findings}
        seen: set[str] = set()
        count = 0
        for node in ast.walk(tree):
            if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
                continue
            if getattr(node, "lineno", None) in reported_lines:
                continue
            for url in URL_RE.findall(node.value):
                if url in seen:
                    continue
                seen.add(url)
                count += 1
                if count > 30:
                    self.findings.append(
                        Finding(
                            "info",
                            "python.hardcoded_url",
                            self.rel,
                            "More hardcoded URLs were omitted from the report.",
                        )
                    )
                    return
                downloadish = url.lower().split("?", 1)[0].endswith(DOWNLOAD_SUFFIXES)
                self.findings.append(
                    Finding(
                        "caution" if downloadish else "info",
                        "python.hardcoded_url",
                        self.rel,
                        "Hardcoded URL." if not downloadish else "Hardcoded URL looks like a file download.",
                        line=getattr(node, "lineno", None),
                        detail=url,
                    )
                )

    def _resolve_call(self, func: ast.AST) -> str | None:
        dotted = _dotted(func)
        if not dotted:
            return None
        return _resolve(dotted, self.aliases)

    def _is_network(self, resolved: str) -> bool:
        if resolved in NETWORK_CALLS or resolved in HF_HELPERS:
            return True
        for item in NETWORK_CALLS:
            if resolved.startswith(item + "."):
                return True
        return False

    def _is_subprocess(self, resolved: str) -> bool:
        if resolved == "subprocess":
            return True
        if not resolved.startswith("subprocess."):
            return False
        func = resolved.split(".", 1)[1].split(".", 1)[0]
        return func in SUBPROCESS_FUNCS

    def _is_os_command(self, resolved: str) -> bool:
        if resolved in OS_EXACT:
            return True
        return any(resolved.startswith(prefix) for prefix in OS_PREFIXES)

    def _command_detail(self, node: ast.Call) -> str:
        strings = sorted(_const_strings(node))
        shell = False
        for keyword in node.keywords:
            if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) and keyword.value.value is True:
                shell = True
        parts = [self._snippet(node.lineno)]
        if shell:
            parts.append("shell=True is set.")
        joined = " ".join(strings).lower()
        if re.search(r"\b(curl|wget)\b", joined):
            parts.append("A command string names curl or wget.")
        if "pip" in joined and "install" in joined:
            parts.append("A command string runs pip install.")
        if any("checksum" in item.lower() or "sha256" in item.lower() for item in strings):
            parts.append("A checksum string appears in the command.")
        else:
            parts.append("No checksum verification was found on this call.")
        return " ".join(parts)

    def _snippet(self, line: int | None) -> str:
        if line is None or line < 1 or line > len(self.lines):
            return ""
        text = self.lines[line - 1].strip()
        if len(text) > 160:
            text = text[:157] + "..."
        return f"Code: {text}"


def _io(rel: str, exc: OSError) -> Finding:
    return Finding(
        "caution",
        "io.unreadable",
        rel,
        "Could not read this file.",
        detail=exc.strerror or "unreadable",
    )


def _dotted(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        if base:
            return f"{base}.{node.attr}"
    return None


def _resolve(dotted: str, aliases: dict[str, str]) -> str:
    parts = dotted.split(".")
    for index in range(len(parts), 0, -1):
        prefix = ".".join(parts[:index])
        if prefix in aliases:
            rest = parts[index:]
            base = aliases[prefix]
            return base if not rest else base + "." + ".".join(rest)
    return dotted


def _is_network_import(module: str, names: list[str] | None) -> bool:
    root = module.split(".", 1)[0]
    if root in NETWORK_IMPORT_ROOTS:
        return True
    if module.startswith("urllib.request") or module.startswith("http.client"):
        return True
    if module == "urllib" and names and "request" in names:
        return True
    if module == "http" and names and "client" in names:
        return True
    if module == "huggingface_hub":
        return True
    if names and any(name in {"hf_hub_download", "snapshot_download"} for name in names):
        return True
    return False


def _import_time_functions(tree: ast.AST, functions: dict[str, ast.AST]) -> set[str]:
    direct: set[str] = set()

    def walk_body(body: list[ast.stmt]) -> None:
        for stmt in body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if isinstance(stmt, ast.ClassDef):
                walk_body(stmt.body)
                continue
            for node in ast.walk(stmt):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    direct.add(node.func.id)

    walk_body(getattr(tree, "body", []))
    current = {name for name in direct if name in functions}
    changed = True
    while changed:
        changed = False
        for name in list(current):
            fn = functions.get(name)
            if fn is None:
                continue
            for node in ast.walk(fn):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    if node.func.id in functions and node.func.id not in current:
                        current.add(node.func.id)
                        changed = True
    return current


def function_is_module(node: ast.AST) -> bool:
    return isinstance(node, ast.Module)


def _scope_has_checksum(scope: ast.AST, module_only: bool) -> bool:
    nodes: list[ast.AST]
    if module_only and isinstance(scope, ast.Module):
        nodes = []
        for stmt in scope.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            nodes.append(stmt)
    else:
        nodes = [scope]
    for node in nodes:
        if _checksum_in(node):
            return True
    return False


def _checksum_in(node: ast.AST) -> bool:
    saw_hash = False
    saw_compare = False
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and (sub.id in HASH_NAMES or sub.id == "hashlib"):
            saw_hash = True
        elif isinstance(sub, ast.Attribute) and sub.attr in HASH_ATTRS:
            saw_hash = True
        elif isinstance(sub, ast.Compare):
            saw_compare = True
    return saw_hash and saw_compare


def _calls_eval(scope: ast.AST) -> bool:
    for node in ast.walk(scope):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in EVAL_NAMES:
            return True
    return False


def _calls_obfuscation(scope: ast.AST) -> bool:
    for node in ast.walk(scope):
        if not isinstance(node, ast.Call):
            continue
        dotted = _dotted(node.func)
        if not dotted:
            continue
        tail = dotted.split(".")[-1]
        if tail in {"b64decode", "urlsafe_b64decode", "decompress", "loads"} or dotted in OBFUSCATION_CALLS:
            return True
    return False


def _const_strings(node: ast.AST) -> set[str]:
    found: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            found.add(sub.value)
    return found


def _urls_in(node: ast.AST) -> list[str]:
    found: list[str] = []
    for text in _const_strings(node):
        for url in URL_RE.findall(text):
            if url not in found:
                found.append(url)
    return found


def _try_b64(text: str) -> str | None:
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if sum(char.isprintable() or char in "\n\r\t" for char in decoded) < len(decoded) * 0.9:
        return None
    return decoded


def is_custom_modeling_name(name: str) -> bool:
    return bool(CUSTOM_MODEL_RE.match(name))
