import ast
import os
import re
from pathlib import Path


IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "dist",
    "build",
    "target",
    ".next",
    ".nuxt",
    "coverage",
}

TEXT_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
    ".ini",
    ".cfg",
    ".sh",
    ".sql",
    ".html",
    ".css",
    ".md",
}

CODE_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".sh",
    ".sql",
}

MAX_FILE_BYTES = 250_000
MAX_SCAN_FILES = 400

SECRET_PATTERNS = [
    (
        "Potential hardcoded GitHub token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"),
    ),
    (
        "Potential hardcoded AWS access key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "Embedded private key block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    ),
    (
        "Hardcoded secret or credential assignment",
        re.compile(
            r"""(?i)\b(?:api_?key|secret_?key|access_?token|auth_?token|password|passwd|private_?key)\b\s*[:=]\s*["']([^"'\n]{8,})["']"""
        ),
    ),
]

PLACEHOLDER_SECRETS = {
    "changeme",
    "your_api_key",
    "your-api-key",
    "your_token_here",
    "replace_me",
    "example",
    "dummy",
    "test",
    "password",
    "secret",
    "xxxxxxxx",
}

BUILTIN_NAMES = {
    "id",
    "list",
    "dict",
    "set",
    "str",
    "int",
    "float",
    "type",
    "input",
    "open",
    "file",
    "sum",
    "len",
    "max",
    "min",
    "map",
    "filter",
}

HTTP_CALL_NAMES = {"get", "post", "put", "delete", "patch", "head", "request"}

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}


def _make_finding(
    category: str,
    severity: str,
    file_path: str,
    line: int,
    title: str,
    detail: str,
    suggested_check: str,
) -> dict:
    """Create a normalized read-only check finding dictionary."""
    return {
        "category": category,
        "severity": severity,
        "file": file_path,
        "line": line,
        "title": title,
        "detail": detail,
        "suggested_check": suggested_check,
    }


def resolve_safe_path(root_dir: str, relative_path: str) -> Path:
    """Resolve a path inside root_dir and reject directory traversal or invalid paths."""
    if not root_dir or not root_dir.strip():
        raise ValueError("Project folder path is required.")
    if "\x00" in relative_path:
        raise ValueError("Invalid null byte in relative path.")
    try:
        root = Path(root_dir).resolve()
        target = (root / relative_path).resolve()
    except OSError as err:
        raise ValueError(f"Invalid path: {err}") from err
    if target != root and root not in target.parents:
        raise ValueError(f"Path escapes project root: {relative_path}")
    return target


def _should_collect_file(
    file_path: Path,
    file_name: str,
    extensions: set[str] | None,
) -> bool:
    """Return True if file_path matches allowed extensions and is within MAX_FILE_BYTES."""
    is_env = file_name.startswith(".env")
    if extensions is not None and not is_env and file_path.suffix.lower() not in extensions:
        return False
    try:
        return file_path.stat().st_size <= MAX_FILE_BYTES
    except OSError:
        return False


def iter_project_files(
    root_dir: str,
    extensions: set[str] | None = None,
    max_files: int = MAX_SCAN_FILES,
) -> list[Path]:
    """Walk root_dir safely while skipping ignored directories and huge files."""
    root = Path(root_dir).resolve()
    if not root.is_dir():
        raise ValueError(f"Folder does not exist: {root_dir}")

    collected: list[Path] = []
    for current_root, dir_names, file_names in os.walk(root):
        dir_names[:] = sorted(
            d for d in dir_names if d not in IGNORED_DIRS and not d.startswith(".git")
        )
        for file_name in sorted(file_names):
            file_path = Path(current_root) / file_name
            if not _should_collect_file(file_path, file_name, extensions):
                continue
            collected.append(file_path)
            if len(collected) >= max_files:
                return collected
    return collected


def read_text_safely(file_path: Path) -> str | None:
    """Read a UTF-8/latin text file while skipping binary files."""
    try:
        raw = file_path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw:
        return None
    return raw.decode("utf-8", errors="replace")


def read_snippet(
    file_path: Path,
    center_line: int | None = None,
    radius: int = 20,
    max_lines: int = 80,
) -> str:
    """Read a numbered line snippet from a file."""
    text = read_text_safely(file_path)
    if text is None:
        return ""
    lines = text.splitlines()
    if not lines:
        return ""
    if center_line is None:
        start = 1
        end = min(len(lines), max_lines)
    else:
        start = max(1, center_line - radius)
        end = min(len(lines), center_line + radius)
    return "\n".join(f"{idx}: {lines[idx - 1]}" for idx in range(start, end + 1))


def _load_env_example_keys(root: Path) -> set[str]:
    """Extract defined environment variable names from .env.example if present."""
    keys: set[str] = set()
    for candidate in (".env.example", ".env.template", ".env.sample"):
        env_file = root / candidate
        if not env_file.is_file():
            continue
        text = read_text_safely(env_file) or ""
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key = stripped.split("=", 1)[0].strip()
            if key:
                keys.add(key)
    return keys


def _is_test_file(rel_path: str) -> bool:
    lower = rel_path.lower()
    name = Path(lower).name
    return "test" in name or "/tests/" in f"/{lower}" or "\\tests\\" in f"\\{lower}"


def _is_placeholder_secret(captured: str) -> bool:
    """Return True when a matched credential literal is an obvious placeholder."""
    low = captured.strip().lower()
    return (
        low in PLACEHOLDER_SECRETS
        or low.startswith(("your_", "your-", "<", "${"))
        or set(low) <= {"x", "*"}
    )


def _match_secret_finding(rel_path: str, line_no: int, line: str) -> dict | None:
    """Return a Security finding if line contains a non-placeholder credential literal."""
    for label, pattern in SECRET_PATTERNS:
        match = pattern.search(line)
        if not match:
            continue
        if match.lastindex and _is_placeholder_secret(match.group(1)):
            continue
        return _make_finding(
            category="Security",
            severity="High",
            file_path=rel_path,
            line=line_no,
            title=label,
            detail="Credential-like literal detected in source code.",
            suggested_check=(
                "Check whether this is a real secret and verify it is loaded "
                "from environment variables or a secret manager instead."
            ),
        )
    return None


def _scan_secrets_and_comments(
    rel_path: str,
    lines: list[str],
    findings: list[dict],
) -> None:
    """Check lines for hardcoded secrets and unresolved task markers in comments."""
    is_test = _is_test_file(rel_path)
    is_code_file = Path(rel_path).suffix.lower() in CODE_EXTENSIONS
    todo_re = re.compile(r"(?:#|//|/\*)\s*(?:TODO|FIXME|HACK|XXX)\b")

    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue

        if is_code_file and todo_re.search(line):
            findings.append(
                _make_finding(
                    category="Ambiguity",
                    severity="Low",
                    file_path=rel_path,
                    line=line_no,
                    title="Unresolved task comment",
                    detail=stripped[:140],
                    suggested_check=(
                        "Verify whether this unfinished task affects current behavior "
                        "or edge cases."
                    ),
                )
            )

        if is_test or stripped.startswith(("#", "//", "/*")):
            continue

        secret_finding = _match_secret_finding(rel_path, line_no, line)
        if secret_finding is not None:
            findings.append(secret_finding)


def _get_dotted_name(node: ast.AST) -> str:
    """Return dotted attribute name like 'requests.get' or 'os.environ'."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _get_dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _max_nesting_depth(node: ast.AST, depth: int = 0) -> int:
    """Measure nested control-flow depth inside a function."""
    control_nodes = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)
    best = depth
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        next_depth = depth + 1 if isinstance(child, control_nodes) else depth
        best = max(best, _max_nesting_depth(child, next_depth))
    return best


def _contains_format_or_concat(node: ast.AST) -> bool:
    """Detect f-strings, + concatenation, % formatting, or .format() in SQL strings."""
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


class _PythonAuditor(ast.NodeVisitor):
    """AST visitor performing read-only error, missing-value, ambiguity, and security checks."""

    def __init__(self, rel_path: str, env_example_keys: set[str], findings: list[dict]) -> None:
        self.rel_path = rel_path
        self.env_example_keys = env_example_keys
        self.findings = findings
        self.is_test = _is_test_file(rel_path)

    def _add(self, category: str, severity: str, node: ast.AST, title: str, detail: str, check: str) -> None:
        self.findings.append(
            _make_finding(
                category=category,
                severity=severity,
                file_path=self.rel_path,
                line=getattr(node, "lineno", 1),
                title=title,
                detail=detail,
                suggested_check=check,
            )
        )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Inspect synchronous Python function definitions."""
        self._inspect_function(node)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        """Inspect asynchronous Python function definitions."""
        self._inspect_function(node)
        self.generic_visit(node)

    def _inspect_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        # Mutable default arguments
        all_defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
        for default in all_defaults:
            if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                self._add(
                    "Error",
                    "Medium",
                    default,
                    f"Mutable default argument in `{node.name}`",
                    "Mutable default values are shared across calls in Python.",
                    "Check if callers expect a fresh object per call and consider defaulting to `None`.",
                )

        # Built-in shadowing in arguments
        for arg in list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs):
            if arg.arg in BUILTIN_NAMES:
                self._add(
                    "Ambiguity",
                    "Low",
                    arg,
                    f"Parameter `{arg.arg}` shadows Python built-in",
                    f"`{node.name}` rebinds built-in `{arg.arg}` inside its scope.",
                    "Check whether renaming this parameter avoids confusion with the built-in.",
                )

        # Missing docstring on public top-level functions
        if not node.name.startswith("_") and not self.is_test and ast.get_docstring(node) is None:
            self._add(
                "Ambiguity",
                "Low",
                node,
                f"Public function `{node.name}` lacks a docstring",
                "Expected inputs, outputs, and side effects are not documented.",
                "Check if adding a short docstring would clarify intended behavior and edge cases.",
            )

        # Excessive nesting or length
        depth = _max_nesting_depth(node)
        if depth >= 4:
            self._add(
                "Ambiguity",
                "Medium",
                node,
                f"Deeply nested control flow in `{node.name}` (depth {depth})",
                "High nesting makes branch conditions and edge cases hard to verify.",
                "Check whether all nested branches are reachable and consider early returns.",
            )

        # Mixed explicit & implicit None returns
        returns_value = False
        returns_bare = False
        for child in ast.walk(node):
            if child is node:
                continue
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if isinstance(child, ast.Return):
                if child.value is None:
                    returns_bare = True
                else:
                    returns_value = True
        if returns_value and returns_bare:
            self._add(
                "Missing Value",
                "Medium",
                node,
                f"Inconsistent return paths in `{node.name}`",
                "Some paths return a value while another returns `None` implicitly.",
                "Check all callers of this function to ensure they handle a `None` return safely.",
            )

        # Unreachable statements in direct function body
        self._check_unreachable_statements(node.body)

    def _check_unreachable_statements(self, stmts: list[ast.stmt]) -> None:
        terminators = (ast.Return, ast.Raise, ast.Break, ast.Continue)
        for idx, stmt in enumerate(stmts[:-1]):
            if isinstance(stmt, terminators):
                next_stmt = stmts[idx + 1]
                self._add(
                    "Error",
                    "Medium",
                    next_stmt,
                    "Unreachable code detected",
                    "Statement appears after a return, raise, break, or continue in the same block.",
                    "Check if this statement was meant to execute earlier or can be removed.",
                )
                break

    def visit_If(self, node: ast.If) -> None:
        """Check conditional branches for unreachable statements."""
        self._check_unreachable_statements(node.body)
        if node.orelse:
            self._check_unreachable_statements(node.orelse)
        self.generic_visit(node)

    def visit_Try(self, node: ast.Try) -> None:
        """Flag bare except clauses and silent exception swallowing."""
        for handler in node.handlers:
            if handler.type is None:
                self._add(
                    "Error",
                    "Medium",
                    handler,
                    "Bare `except:` catches system exits and interrupts",
                    "Using `except:` hides KeyboardInterrupt, SystemExit, and real bugs.",
                    "Check which specific exception types can occur here and narrow the handler.",
                )
            if len(handler.body) == 1 and isinstance(handler.body[0], ast.Pass):
                self._add(
                    "Error",
                    "Medium",
                    handler,
                    "Exception silently swallowed with `pass`",
                    "Failures in this `try` block produce no log, error, or fallback signal.",
                    "Check whether silent failure can leave missing or corrupt state downstream.",
                )
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        """Flag equality comparisons against None instead of identity checks."""
        for op, comparator in zip(node.ops, node.comparators):
            if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(comparator, ast.Constant) and comparator.value is None:
                self._add(
                    "Ambiguity",
                    "Low",
                    node,
                    "Equality check against `None` (`== None` / `!= None`)",
                    "Using `==` instead of `is` can behave unexpectedly with custom `__eq__`.",
                    "Check whether `is None` / `is not None` should be used here.",
                )
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        """Flag direct os.environ[...] lookups that raise KeyError if unset."""
        if _get_dotted_name(node.value) == "os.environ":
            key_repr = ast.unparse(node.slice) if hasattr(ast, "unparse") else "key"
            self._add(
                "Missing Value",
                "Medium",
                node,
                f"Direct `os.environ[{key_repr}]` lookup can raise KeyError",
                "If the environment variable is unset, execution crashes immediately.",
                "Check if this env var has startup validation or needs a safe `.get()` / default.",
            )
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        """Flag duplicate literal keys in dictionary literals."""
        seen_keys: set[object] = set()
        for key in node.keys:
            if isinstance(key, ast.Constant):
                if key.value in seen_keys:
                    self._add(
                        "Error",
                        "Medium",
                        key,
                        f"Duplicate dictionary key {key.value!r}",
                        "Earlier key entry is silently overwritten by a later entry.",
                        "Check which entry was intended and remove the duplicate key.",
                    )
                seen_keys.add(key.value)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        """Inspect function calls for security, missing-value, and env-var checks."""
        dotted = _get_dotted_name(node.func)

        # Dangerous dynamic execution
        if dotted in {"eval", "exec"}:
            self._add(
                "Security",
                "High",
                node,
                f"Use of `{dotted}()`",
                "Executing dynamic strings can lead to arbitrary code execution.",
                "Check if input can reach this call and verify whether a safe parser (e.g. `ast.literal_eval`) works instead.",
            )

        # Shell command execution
        if dotted == "os.system":
            self._add(
                "Security",
                "High",
                node,
                "Use of `os.system()`",
                "Commands run through a system shell and are vulnerable to command injection.",
                "Check whether `subprocess.run([...], shell=False)` should be verified here.",
            )

        if dotted.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add(
                        "Security",
                        "High",
                        node,
                        f"`{dotted}(..., shell=True)` enabled",
                        "Running subprocess with `shell=True` increases command-injection risk.",
                        "Check if any variable input reaches the command string and whether `shell=False` is possible.",
                    )

        # Unsafe deserialization / YAML
        if dotted in {"pickle.loads", "pickle.load"}:
            self._add(
                "Security",
                "High",
                node,
                f"Untrusted deserialization risk via `{dotted}()`",
                "Pickle payloads can execute arbitrary code when loaded from untrusted sources.",
                "Verify the data source is strictly trusted or check if JSON can be used instead.",
            )

        if dotted == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader" and "SafeLoader" in _get_dotted_name(kw.value)
                for kw in node.keywords
            )
            if not has_safe_loader:
                self._add(
                    "Security",
                    "High",
                    node,
                    "`yaml.load()` without `SafeLoader`",
                    "Unsafe YAML loading can construct arbitrary Python objects.",
                    "Check if `yaml.safe_load()` can be used instead.",
                )

        # Weak hashes
        if dotted in {"hashlib.md5", "hashlib.sha1"}:
            self._add(
                "Security",
                "Medium",
                node,
                f"Weak hash algorithm `{dotted}`",
                "MD5 and SHA-1 are vulnerable to collision attacks.",
                "Verify this is not used for passwords, tokens, or integrity verification.",
            )

        # requests.* missing timeout or verify=False
        if dotted.startswith("requests.") and dotted.split(".")[-1] in HTTP_CALL_NAMES:
            kw_names = {kw.arg for kw in node.keywords}
            if "timeout" not in kw_names:
                self._add(
                    "Missing Value",
                    "Medium",
                    node,
                    f"`{dotted}()` called without `timeout`",
                    "Network calls without a timeout can hang indefinitely.",
                    "Check if an explicit `timeout=` value should be added to prevent hangs.",
                )
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    self._add(
                        "Security",
                        "High",
                        node,
                        f"TLS certificate verification disabled (`verify=False`) in `{dotted}()`",
                        "Disabling SSL verification exposes connections to MITM attacks.",
                        "Check why verification was disabled and ensure certificates are validated in production.",
                    )

        # SQL formatting inside .execute()
        if isinstance(node.func, ast.Attribute) and node.func.attr == "execute" and node.args:
            if _contains_format_or_concat(node.args[0]):
                self._add(
                    "Security",
                    "High",
                    node,
                    "Dynamic string formatting in `.execute()`",
                    "Interpolating values directly into SQL queries risks SQL injection.",
                    "Check whether parameterized placeholders (`?` or `%s` with params tuple) are used.",
                )

        # os.getenv check against .env.example
        if dotted in {"os.getenv", "os.environ.get"} and node.args:
            first_arg = node.args[0]
            if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
                env_key = first_arg.value
                has_default = len(node.args) >= 2 or any(kw.arg == "default" for kw in node.keywords)
                if not has_default:
                    self._add(
                        "Missing Value",
                        "Low",
                        node,
                        f"`{dotted}('{env_key}')` has no fallback default",
                        f"Returns `None` if `{env_key}` is missing from the environment.",
                        f"Check how callers handle `{env_key}` being `None`.",
                    )
                if self.env_example_keys and env_key not in self.env_example_keys:
                    self._add(
                        "Missing Value",
                        "Low",
                        node,
                        f"Env var `{env_key}` missing from `.env.example`",
                        "Used in code but undocumented in `.env.example`.",
                        f"Check if `{env_key}` should be documented in `.env.example`.",
                    )

        self.generic_visit(node)


def _scan_python_file(
    rel_path: str,
    text: str,
    env_example_keys: set[str],
    findings: list[dict],
) -> None:
    """Parse and audit a Python file using AST."""
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError as err:
        findings.append(
            _make_finding(
                category="Error",
                severity="High",
                file_path=rel_path,
                line=err.lineno or 1,
                title="Python SyntaxError",
                detail=err.msg,
                suggested_check=(
                    f"Inspect line {err.lineno or 1} for missing colons, brackets, "
                    "indentation, or invalid syntax."
                ),
            )
        )
        return
    except (ValueError, RecursionError) as err:
        findings.append(
            _make_finding(
                category="Error",
                severity="Medium",
                file_path=rel_path,
                line=1,
                title="Python AST parse failure",
                detail=str(err),
                suggested_check="Check this file for extreme nesting or invalid source characters.",
            )
        )
        return

    auditor = _PythonAuditor(rel_path, env_example_keys, findings)
    try:
        auditor.visit(tree)
    except RecursionError as err:
        findings.append(
            _make_finding(
                category="Error",
                severity="Medium",
                file_path=rel_path,
                line=1,
                title="Python AST traversal limit exceeded",
                detail=str(err),
                suggested_check="Check this file for deeply nested expressions.",
            )
        )


def _scan_js_ts_file(
    rel_path: str,
    lines: list[str],
    env_example_keys: set[str],
    findings: list[dict],
) -> None:
    """Run lightweight pattern checks on JS/TS files."""
    is_test = _is_test_file(rel_path)
    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue

        if re.search(r"\b(?:eval|Function)\s*\(", line):
            findings.append(
                _make_finding(
                    category="Security",
                    severity="High",
                    file_path=rel_path,
                    line=line_no,
                    title="Dynamic code execution (`eval` / `Function`)",
                    detail=stripped[:140],
                    suggested_check="Check whether user input can reach this call and avoid dynamic code execution.",
                )
            )

        if "dangerouslySetInnerHTML" in line or ".innerHTML" in line:
            findings.append(
                _make_finding(
                    category="Security",
                    severity="High",
                    file_path=rel_path,
                    line=line_no,
                    title="Direct HTML injection sink (`innerHTML` / `dangerouslySetInnerHTML`)",
                    detail=stripped[:140],
                    suggested_check="Verify the HTML content is sanitized or replaced with safe text rendering.",
                )
            )

        if re.search(r"\bcatch\s*\([^)]*\)\s*\{\s*\}", line):
            findings.append(
                _make_finding(
                    category="Error",
                    severity="Medium",
                    file_path=rel_path,
                    line=line_no,
                    title="Empty `catch` block",
                    detail="Errors caught here are silently ignored.",
                    suggested_check="Check whether errors should be logged or surfaced to the caller.",
                )
            )

        env_match = re.search(r"\bprocess\.env\.([A-Z0-9_]+)\b", line)
        if env_match:
            key = env_match.group(1)
            if "||" not in line and "??" not in line:
                findings.append(
                    _make_finding(
                        category="Missing Value",
                        severity="Low",
                        file_path=rel_path,
                        line=line_no,
                        title=f"`process.env.{key}` used without inline fallback",
                        detail=stripped[:140],
                        suggested_check=f"Check if `{key}` is validated at startup or needs a default fallback.",
                    )
                )
            if env_example_keys and key not in env_example_keys:
                findings.append(
                    _make_finding(
                        category="Missing Value",
                        severity="Low",
                        file_path=rel_path,
                        line=line_no,
                        title=f"Env var `{key}` missing from `.env.example`",
                        detail="Referenced in code but absent from `.env.example`.",
                        suggested_check=f"Check if `{key}` should be listed in `.env.example`.",
                    )
                )

        if not is_test and re.search(r"(?<![=!])==(?!=)", line):
            findings.append(
                _make_finding(
                    category="Ambiguity",
                    severity="Low",
                    file_path=rel_path,
                    line=line_no,
                    title="Non-strict equality (`==`)",
                    detail=stripped[:140],
                    suggested_check="Check if `===` should be used to avoid implicit type coercion.",
                )
            )


def _check_project_hygiene(root: Path, findings: list[dict]) -> None:
    """Check repository-level configuration and secret hygiene."""
    env_file = root / ".env"
    gitignore = root / ".gitignore"
    if env_file.is_file():
        ignored = False
        if gitignore.is_file():
            gi_text = read_text_safely(gitignore) or ""
            ignored = any(line.strip() in {".env", "*.env"} for line in gi_text.splitlines())
        if not ignored:
            findings.append(
                _make_finding(
                    category="Security",
                    severity="High",
                    file_path=".env",
                    line=1,
                    title="`.env` file is not listed in `.gitignore`",
                    detail="Secrets in `.env` could accidentally be committed to Git.",
                    suggested_check="Check `.gitignore` and ensure `.env` is excluded from version control.",
                )
            )


def _resolve_scan_targets(
    root: Path,
    target_files: list[str] | None,
    findings: list[dict],
) -> list[Path]:
    """Resolve the list of files to scan and run project hygiene checks when scanning all."""
    if target_files is None:
        _check_project_hygiene(root, findings)
        return iter_project_files(str(root), extensions=TEXT_EXTENSIONS)

    files_to_scan: list[Path] = []
    for rel in target_files:
        try:
            candidate = resolve_safe_path(str(root), rel)
        except ValueError:
            continue
        if candidate.is_file():
            files_to_scan.append(candidate)
    return files_to_scan


def scan_codebase(
    root_dir: str,
    target_files: list[str] | None = None,
) -> dict:
    """
    Scan a project folder (read-only) for Error, Missing Value, Ambiguity, and Security checks.
    Never modifies any files.
    """
    root = Path(root_dir).resolve()
    env_example_keys = _load_env_example_keys(root)
    findings: list[dict] = []
    languages: dict[str, int] = {}
    files_to_scan = _resolve_scan_targets(root, target_files, findings)

    scanned_files: list[str] = []
    for file_path in files_to_scan:
        rel_path = str(file_path.relative_to(root))
        text = read_text_safely(file_path)
        if text is None:
            continue

        scanned_files.append(rel_path)
        ext = file_path.suffix.lower()
        if ext in CODE_EXTENSIONS:
            languages[ext] = languages.get(ext, 0) + 1

        lines = text.splitlines()
        _scan_secrets_and_comments(rel_path, lines, findings)

        if ext == ".py":
            _scan_python_file(rel_path, text, env_example_keys, findings)
        elif ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            _scan_js_ts_file(rel_path, lines, env_example_keys, findings)

    findings.sort(
        key=lambda item: (
            SEVERITY_ORDER.get(item["severity"], 9),
            item["category"],
            item["file"],
            item["line"],
        )
    )

    by_category = {"Error": 0, "Missing Value": 0, "Ambiguity": 0, "Security": 0}
    by_severity = {"High": 0, "Medium": 0, "Low": 0}
    for item in findings:
        by_category[item["category"]] = by_category.get(item["category"], 0) + 1
        by_severity[item["severity"]] = by_severity.get(item["severity"], 0) + 1

    return {
        "root": str(root),
        "files_scanned": len(scanned_files),
        "scanned_file_list": scanned_files,
        "languages": languages,
        "summary": {
            "total_findings": len(findings),
            "by_category": by_category,
            "by_severity": by_severity,
        },
        "findings": findings,
    }


def _resolve_direct_trace_path(root: Path, raw_path: str) -> Path | None:
    """Resolve an absolute or relative traceback path inside root, or return None."""
    candidate = Path(raw_path)
    try:
        if candidate.is_absolute():
            resolved = candidate.resolve()
            if resolved.is_file() and (resolved == root or root in resolved.parents):
                return resolved
            return None
        resolved = resolve_safe_path(str(root), raw_path)
        return resolved if resolved.is_file() else None
    except (OSError, ValueError):
        return None


def _resolve_trace_file(root: Path, raw_path: str) -> Path | None:
    """Resolve an error traceback file path inside root, falling back to basename match."""
    direct = _resolve_direct_trace_path(root, raw_path)
    if direct is not None:
        return direct

    target_name = Path(raw_path).name
    for pf in iter_project_files(str(root), extensions=CODE_EXTENSIONS):
        if pf.name == target_name:
            return pf
    return None


def _extract_trace_locations(root: Path, combined_query: str) -> list[tuple[str, int | None]]:
    """Extract unique (relative_path, line_number) pairs referenced in traceback text."""
    trace_patterns = [
        re.compile(r'File "([^"]+)", line (\d+)'),
        re.compile(r"([A-Za-z0-9_./\\-]+\.(?:py|js|jsx|ts|tsx|mjs|go|java|rb|rs)):(\d+)"),
    ]
    matched: list[tuple[str, int | None]] = []
    seen: set[str] = set()
    for pattern in trace_patterns:
        for raw_path, raw_line in pattern.findall(combined_query):
            resolved = _resolve_trace_file(root, raw_path)
            if resolved is None:
                continue
            rel = str(resolved.relative_to(root))
            if rel not in seen:
                seen.add(rel)
                matched.append((rel, int(raw_line)))
    return matched


def _find_keyword_locations(
    root: Path,
    combined_query: str,
    seen_files: set[str],
    limit: int,
) -> list[tuple[str, int | None]]:
    """Find project files matching keywords from an error query when tracebacks lack paths."""
    if limit <= 0:
        return []
    tokens = set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]{2,}\b", combined_query))
    stop_words = {
        "Error", "Exception", "Traceback", "most", "recent", "call", "last",
        "line", "File", "TypeError", "KeyError", "ValueError", "AttributeError",
        "NameError", "ImportError", "ModuleNotFoundError", "how", "can", "solve",
        "this", "why", "what", "the", "and", "for", "with",
    }
    keywords = [t for t in tokens if t not in stop_words][:10]
    if not keywords:
        return []

    scored_files: list[tuple[int, str, int | None]] = []
    for pf in iter_project_files(str(root), extensions=CODE_EXTENSIONS):
        rel = str(pf.relative_to(root))
        if rel in seen_files:
            continue
        text = read_text_safely(pf)
        if not text:
            continue
        score = sum(1 for kw in keywords if kw in text)
        if score == 0:
            continue
        first_line = next(
            (idx for idx, ln in enumerate(text.splitlines(), start=1) if any(kw in ln for kw in keywords)),
            1,
        )
        scored_files.append((score, rel, first_line))

    scored_files.sort(key=lambda item: (-item[0], item[1]))
    return [(rel, ln) for _, rel, ln in scored_files[:limit]]


def locate_error_context(
    root_dir: str,
    error_text: str,
    question: str = "",
    max_snippets: int = 4,
) -> dict:
    """
    Parse file/line references and symbols from an error or question to gather
    relevant read-only snippets from root_dir.
    """
    root = Path(root_dir).resolve()
    if not root.is_dir():
        raise ValueError(f"Folder does not exist: {root_dir}")

    combined_query = f"{error_text}\n{question}".strip()
    matched_locations = _extract_trace_locations(root, combined_query)
    seen_files = {rel for rel, _ in matched_locations}

    if len(matched_locations) < max_snippets:
        extra = _find_keyword_locations(
            root,
            combined_query,
            seen_files,
            max_snippets - len(matched_locations),
        )
        matched_locations.extend(extra)

    snippets = []
    target_rel_files = []
    for rel, line_no in matched_locations[:max_snippets]:
        target_rel_files.append(rel)
        snippets.append(
            {
                "file": rel,
                "line": line_no,
                "code": read_snippet(root / rel, center_line=line_no, radius=20),
            }
        )

    static_scan = (
        scan_codebase(str(root), target_files=target_rel_files)
        if target_rel_files
        else scan_codebase(str(root))
    )

    return {
        "snippets": snippets,
        "findings": static_scan["findings"][:15],
        "files_inspected": target_rel_files or static_scan["scanned_file_list"][:10],
    }


def _search_file_matches(
    file_path: Path,
    root: Path,
    needle: str,
    remaining: int,
) -> list[dict]:
    """Return up to `remaining` substring matches inside a single project file."""
    text = read_text_safely(file_path)
    if not text or remaining <= 0:
        return []
    rel = str(file_path.relative_to(root))
    found: list[dict] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if needle not in line.lower():
            continue
        found.append({"file": rel, "line": line_no, "text": line.strip()[:160]})
        if len(found) >= remaining:
            break
    return found


def search_codebase(root_dir: str, query: str, max_matches: int = 30) -> list[dict]:
    """Search project text files for a case-insensitive substring."""
    if not query.strip():
        return []
    root = Path(root_dir).resolve()
    needle = query.lower()
    matches: list[dict] = []
    for pf in iter_project_files(str(root), extensions=TEXT_EXTENSIONS):
        matches.extend(_search_file_matches(pf, root, needle, max_matches - len(matches)))
        if len(matches) >= max_matches:
            return matches
    return matches
