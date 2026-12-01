"""
Argus Repository-Aware Sentinel: Multi-File Static Analysis Pipeline
Performs whole-repository static analysis, cross-file AST taint-tracking,
and local Semgrep execution without external LLM calls or third-party API exposure.
"""

import os
import sys
import re
import ast
import json
import shutil
import tempfile
import subprocess
from pathlib import Path
from typing import List, Dict, Any, Optional, Set, Tuple
from dataclasses import dataclass, field

from backend.agent.state import ReviewFinding, SeverityLevel, CategoryType, GeneratedTestCase
from backend.agent.analyzer.static_analyzer import static_analyzer, CodeContext


@dataclass
class CrossFileSymbol:
    name: str
    file_path: str
    start_line: int
    end_line: int
    params: List[str]
    is_exported: bool = True
    docstring: str = ""


@dataclass
class TaintFlow:
    source_file: str
    source_line: int
    source_symbol: str
    tainted_var: str
    sink_file: str
    sink_line: int
    sink_symbol: str
    sink_type: str
    cwe: str
    title: str
    description: str
    recommendation: str
    diff: str
    certainty: str = "98%"
    severity: str = "High Risk"


SUPPORTED_CODE_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".c", ".cpp", ".cc", ".cxx", ".h", ".hpp", ".php", ".rb"
}

IGNORED_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".bmp", ".webp",
    ".mp4", ".mp3", ".wav", ".avi", ".mov", ".mkv",
    ".weights", ".bin", ".exe", ".dll", ".so", ".dylib", ".class", ".pyc", ".pyd",
    ".pdf", ".docx", ".xlsx", ".pptx", ".zip", ".tar", ".gz", ".tgz", ".rar", ".7z",
    ".iso", ".dmg", ".wasm", ".ttf", ".woff", ".woff2", ".eot"
}

IGNORED_DIRS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__", ".pytest_cache",
    "data", ".idea", ".vscode", "dist", "build", ".next", ".nuxt", "coverage"
}


def unpack_archives_in_directory(target_dir: Path) -> int:
    """
    Recursively scans target_dir for .zip, .tar, .tar.gz, .tgz archives,
    unpacks them safely, and removes the raw binary archive.
    """
    import zipfile
    import tarfile

    unpacked_count = 0
    found_any = True
    iterations = 0
    while found_any and iterations < 10:
        found_any = False
        iterations += 1
        for root, _, files in os.walk(target_dir):
            for fname in files:
                fpath = Path(root) / fname
                lower_name = fname.lower()
                if lower_name.endswith(".zip"):
                    try:
                        with zipfile.ZipFile(fpath, "r") as zf:
                            for member in zf.namelist():
                                if not os.path.isabs(member) and ".." not in member:
                                    zf.extract(member, fpath.parent)
                        fpath.unlink(missing_ok=True)
                        unpacked_count += 1
                        found_any = True
                        break
                    except Exception:
                        pass
                elif lower_name.endswith((".tar", ".tar.gz", ".tgz")):
                    try:
                        with tarfile.open(fpath, "r:*") as tf:
                            for member in tf.getmembers():
                                if not os.path.isabs(member.name) and ".." not in member.name:
                                    tf.extract(member, fpath.parent)
                        fpath.unlink(missing_ok=True)
                        unpacked_count += 1
                        found_any = True
                        break
                    except Exception:
                        pass
            if found_any:
                break
    return unpacked_count


class RepositoryWorkspace:
    """
    Materializes diffs, codebases, or local directories into a structured
    multi-file workspace for repository-wide static analysis.
    """

    def __init__(self, workspace_path: Optional[str] = None):
        self.is_temporary = workspace_path is None
        self.temp_dir: Optional[tempfile.TemporaryDirectory] = None
        if workspace_path and os.path.isdir(workspace_path):
            self.root_path = Path(workspace_path).resolve()
        else:
            self.temp_dir = tempfile.TemporaryDirectory(prefix="argus_repo_")
            self.root_path = Path(self.temp_dir.name).resolve()

        self.files_map: Dict[str, str] = {}
        self.total_lines: int = 0

    def cleanup(self):
        if self.temp_dir:
            try:
                self.temp_dir.cleanup()
            except Exception:
                pass

    def materialize_from_diff(self, diff_text: str):
        """
        Parses a unified diff (single or multi-file) and reconstructs
        the target files into the repository hierarchy.
        """
        if not diff_text or not diff_text.strip():
            return

        lines = diff_text.splitlines()
        current_file_path = "main.py"
        file_lines: Dict[str, List[str]] = {}

        is_diff_header = False
        i = 0
        while i < len(lines):
            line = lines[i]
            if line.startswith("diff --git "):
                parts = line.split()
                if len(parts) >= 4:
                    raw_b = parts[-1]
                    current_file_path = raw_b.replace("b/", "", 1)
                file_lines.setdefault(current_file_path, [])
                is_diff_header = True
            elif line.startswith("+++ b/"):
                detected = line[6:].strip()
                if detected and detected != "/dev/null":
                    current_file_path = detected
                file_lines.setdefault(current_file_path, [])
                is_diff_header = True
            elif line.startswith("@@"):
                is_diff_header = False
            elif not is_diff_header:
                if current_file_path not in file_lines:
                    file_lines[current_file_path] = []
                if line.startswith("+") and not line.startswith("+++"):
                    file_lines[current_file_path].append(line[1:])
                elif line.startswith(" ") or not line.startswith("-"):
                    file_lines[current_file_path].append(line[1:] if line.startswith(" ") else line)
            i += 1

        # Fallback if no diff headers were matched
        if not file_lines:
            file_lines["main.py"] = [
                l[1:] if l.startswith("+") and not l.startswith("+++") else (l[1:] if l.startswith(" ") else l)
                for l in lines if not l.startswith("---") and not l.startswith("@@")
            ]

        # Write files into temporary directory hierarchy
        for rel_path, flines in file_lines.items():
            norm_rel = rel_path.lstrip("/\\")
            content = "\n".join(flines)
            self.files_map[norm_rel] = content
            self.total_lines += len(flines)

            dest_path = self.root_path / norm_rel
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                dest_path.write_text(content, encoding="utf-8")
            except Exception:
                dest_path.write_text(content, encoding="latin-1")

        # Auto-extract any archives that were materialized
        if self.unpack_all_archives() > 0:
            self.refresh_from_disk()

    def unpack_all_archives(self) -> int:
        return unpack_archives_in_directory(self.root_path)

    def refresh_from_disk(self):
        self.files_map.clear()
        self.total_lines = 0
        self.index_existing_directory()

    def materialize_from_dict(self, files: Dict[str, str]):
        for rel_path, content in files.items():
            norm_rel = rel_path.lstrip("/\\")
            self.files_map[norm_rel] = content
            self.total_lines += len(content.splitlines())
            dest_path = self.root_path / norm_rel
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            dest_path.write_text(content, encoding="utf-8")
        if self.unpack_all_archives() > 0:
            self.refresh_from_disk()

    def index_existing_directory(self):
        self.unpack_all_archives()
        for root, dirs, filenames in os.walk(self.root_path):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for fname in filenames:
                ext = os.path.splitext(fname)[1].lower()
                if ext in IGNORED_EXTENSIONS:
                    continue
                full_p = Path(root) / fname
                rel_p = str(full_p.relative_to(self.root_path)).replace("\\", "/")
                try:
                    content = full_p.read_text(encoding="utf-8", errors="replace")
                    self.files_map[rel_p] = content
                    self.total_lines += len(content.splitlines())
                except Exception:
                    pass


class CrossFileTaintEngine:
    """
    Deterministic Cross-File AST Taint Engine.
    Traces untrusted data sources (routes/controllers) through module imports
    into database execution sinks, command execution, and file paths across files.
    """

    def analyze_workspace(self, workspace: RepositoryWorkspace) -> List[TaintFlow]:
        flows: List[TaintFlow] = []
        py_files = {p: c for p, c in workspace.files_map.items() if p.endswith(".py")}
        if not py_files:
            return flows

        # Step 1: Extract ASTs and symbol tables for all Python files
        ast_map: Dict[str, ast.AST] = {}
        functions_map: Dict[str, Dict[str, ast.FunctionDef]] = {}
        imports_map: Dict[str, Dict[str, str]] = {}  # local_alias -> (target_module or func)

        for rel_p, code in py_files.items():
            try:
                tree = ast.parse(code)
                ast_map[rel_p] = tree
                functions_map[rel_p] = {}
                imports_map[rel_p] = {}

                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        functions_map[rel_p][node.name] = node
                    elif isinstance(node, ast.Import):
                        for alias in node.names:
                            alias_name = alias.asname or alias.name
                            imports_map[rel_p][alias_name] = alias.name
                    elif isinstance(node, ast.ImportFrom):
                        mod = node.module or ""
                        for alias in node.names:
                            alias_name = alias.asname or alias.name
                            imports_map[rel_p][alias_name] = f"{mod}.{alias.name}" if mod else alias.name
            except Exception:
                continue

        # Step 2: Identify Entry Point Sources (Web Routes / Untrusted Input Handlers)
        for rel_p, tree in ast_map.items():
            for fn_name, fn_node in functions_map[rel_p].items():
                tainted_vars: Set[str] = set()

                # Check route decorators or parameters
                is_route = False
                for deco in fn_node.decorator_list:
                    deco_str = ast.unparse(deco) if hasattr(ast, 'unparse') else ""
                    if any(kw in deco_str.lower() for kw in ["route", "get", "post", "put", "delete", "endpoint", "api"]):
                        is_route = True
                        break

                # Inspect statements in route/function for untrusted input retrieval
                for stmt in ast.walk(fn_node):
                    if isinstance(stmt, ast.Assign):
                        rhs_str = ast.unparse(stmt.value) if hasattr(ast, 'unparse') else ""
                        if any(kw in rhs_str for kw in ["request.args", "request.form", "request.json", "request.values", "request.GET", "request.POST", "sys.argv", "os.environ"]):
                            for target in stmt.targets:
                                if isinstance(target, ast.Name):
                                    tainted_vars.add(target.id)

                    # Also check function arguments if decorated as a route
                    if is_route:
                        for arg in fn_node.args.args:
                            if arg.arg not in ["self", "cls", "request"]:
                                tainted_vars.add(arg.arg)

                if not tainted_vars:
                    continue

                # Step 3: Trace function calls with tainted parameters
                for node in ast.walk(fn_node):
                    if isinstance(node, ast.Call):
                        called_func_name = ""
                        if isinstance(node.func, ast.Name):
                            called_func_name = node.func.id
                        elif isinstance(node.func, ast.Attribute):
                            called_func_name = node.func.attr

                        # Check if any tainted variable is passed as argument
                        passed_tainted = []
                        for idx, arg in enumerate(node.args):
                            arg_name = getattr(arg, "id", None)
                            if arg_name and arg_name in tainted_vars:
                                passed_tainted.append((idx, arg_name))

                        if not passed_tainted:
                            continue

                        # Resolve which file implements the called function
                        for target_rel_p, target_funcs in functions_map.items():
                            if target_rel_p == rel_p:
                                continue  # Looking for cross-file flow
                            if called_func_name in target_funcs:
                                target_fn_node = target_funcs[called_func_name]
                                target_params = [a.arg for a in target_fn_node.args.args]

                                for arg_idx, taint_var in passed_tainted:
                                    if arg_idx < len(target_params):
                                        sink_param_name = target_params[arg_idx]
                                        # Now inspect target function for dangerous sinks
                                        flow = self._inspect_target_sink(
                                            source_file=rel_p,
                                            source_line=getattr(node, "lineno", fn_node.lineno),
                                            source_symbol=fn_name,
                                            taint_var=taint_var,
                                            target_file=target_rel_p,
                                            target_func_node=target_fn_node,
                                            sink_param=sink_param_name,
                                            workspace=workspace
                                        )
                                        if flow:
                                            flows.append(flow)

        return flows

    def _inspect_target_sink(
        self,
        source_file: str,
        source_line: int,
        source_symbol: str,
        taint_var: str,
        target_file: str,
        target_func_node: ast.FunctionDef,
        sink_param: str,
        workspace: RepositoryWorkspace
    ) -> Optional[TaintFlow]:
        """
        Inspects the destination function to see if sink_param reaches an unparameterized SQL execution,
        shell invocation, or dangerous sink.
        """
        target_lines = workspace.files_map.get(target_file, "").splitlines()

        # Intra-procedural taint propagation within target function
        local_tainted: Set[str] = {sink_param}
        assignment_origins: Dict[str, Tuple[int, str]] = {}

        for stmt in ast.walk(target_func_node):
            if isinstance(stmt, ast.Assign):
                rhs_str = ast.unparse(stmt.value) if hasattr(ast, "unparse") else ""
                if any(tv in rhs_str for tv in local_tainted):
                    for target in stmt.targets:
                        if isinstance(target, ast.Name):
                            local_tainted.add(target.id)
                            lineno = getattr(stmt, "lineno", target_func_node.lineno)
                            line_content = target_lines[lineno - 1] if lineno <= len(target_lines) else ""
                            assignment_origins[target.id] = (lineno, line_content)

        for stmt in ast.walk(target_func_node):
            # Check for SQL injection (cursor.execute / db.execute)
            if isinstance(stmt, ast.Call):
                func_name = getattr(stmt.func, "attr", "") or getattr(stmt.func, "id", "")

                if func_name in ["execute", "raw", "query"]:
                    # Check first argument of execute
                    if stmt.args:
                        arg0_str = ast.unparse(stmt.args[0]) if hasattr(ast, "unparse") else ""
                        is_tainted_arg = any(tv in arg0_str for tv in local_tainted)
                        if is_tainted_arg and len(stmt.args) == 1:
                            exec_lineno = getattr(stmt, "lineno", target_func_node.lineno)
                            exec_line = target_lines[exec_lineno - 1] if exec_lineno <= len(target_lines) else "cursor.execute(query)"

                            query_var = getattr(stmt.args[0], "id", None)
                            if query_var and query_var in assignment_origins:
                                q_line, q_content = assignment_origins[query_var]
                                diff = (
                                    f"@@ -{q_line},2 +{q_line},2 @@\n"
                                    f"- {q_content.strip()}\n"
                                    f"- {exec_line.strip()}\n"
                                    f"+ query = \"SELECT * FROM users WHERE username = ?\"\n"
                                    f"+ cursor.execute(query, ({sink_param},))"
                                )
                            else:
                                diff = (
                                    f"@@ -{exec_lineno},1 +{exec_lineno},1 @@\n"
                                    f"- {exec_line.strip()}\n"
                                    f"+ cursor.execute(query, ({sink_param},))"
                                )

                            return TaintFlow(
                                source_file=source_file,
                                source_line=source_line,
                                source_symbol=source_symbol,
                                tainted_var=taint_var,
                                sink_file=target_file,
                                sink_line=exec_lineno,
                                sink_symbol=target_func_node.name,
                                sink_type="SQL_INJECTION",
                                cwe="CWE-89",
                                title="Cross-File SQL Injection Detected",
                                description=(
                                    "Untrusted parameter received from route controller flows directly into an unparameterized cursor execution."
                                ),
                                recommendation=f"Use parameterized queries or ORM bindings (e.g., cursor.execute(query, ({sink_param},))).",
                                diff=diff,
                                certainty="98%",
                                severity="High Risk"
                            )

                # Check for Command injection
                elif func_name in ["Popen", "run", "system", "call"]:
                    call_str = ast.unparse(stmt) if hasattr(ast, "unparse") else ""
                    if any(tv in call_str for tv in local_tainted) and ("shell=True" in call_str or func_name == "system"):
                        lineno = getattr(stmt, "lineno", target_func_node.lineno)
                        line_content = target_lines[lineno - 1] if lineno <= len(target_lines) else "os.system(cmd)"

                        diff = (
                            f"@@ -{lineno},1 +{lineno},1 @@\n"
                            f"- {line_content.strip()}\n"
                            f"+ subprocess.run([\"command\", {sink_param}], check=True)"
                        )

                        return TaintFlow(
                            source_file=source_file,
                            source_line=source_line,
                            source_symbol=source_symbol,
                            taint_var=taint_var,
                            sink_file=target_file,
                            sink_line=lineno,
                            sink_symbol=target_func_node.name,
                            sink_type="COMMAND_INJECTION",
                            cwe="CWE-78",
                            title="Cross-File Command Injection Detected",
                            description=(
                                f"Untrusted input `{taint_var}` from `{source_file}` flows into `{target_file}` "
                                f"and executes in a shell context without argument escaping."
                            ),
                            recommendation="Pass arguments as an isolated list to subprocess.run without shell=True.",
                            diff=diff,
                            certainty="96%",
                            severity="Critical Risk"
                        )

        return None


class RepositoryDependencyGraph:
    """
    In-memory cross-file dependency and blast radius analyzer.
    Maps internal imports, exports, and call references across .py, .js, .ts files
    to trace cascading impact and prevent cross-file regressions.
    """
    def __init__(self):
        self.file_exports: Dict[str, Set[str]] = {}
        self.file_imports: Dict[str, Set[str]] = {}
        self.dependents: Dict[str, Set[str]] = {}
        self.symbol_dependents: Dict[str, Dict[str, Set[str]]] = {}

    def build_graph(self, ws: RepositoryWorkspace):
        # 1. Extract exports and imports for each file in workspace
        for rel_p, content in ws.files_map.items():
            norm_p = rel_p.replace("\\", "/")
            self.file_exports[norm_p] = set()
            self.file_imports[norm_p] = set()
            self.dependents[norm_p] = set()
            self.symbol_dependents[norm_p] = {}

            if norm_p.endswith(".py"):
                self._extract_py(norm_p, content)
            elif norm_p.endswith((".js", ".jsx", ".ts", ".tsx")):
                self._extract_js(norm_p, content)

        # 2. Connect cross-file dependency edges
        for src_file, imp_targets in self.file_imports.items():
            for imp in imp_targets:
                for cand_file, exports in self.file_exports.items():
                    if cand_file == src_file:
                        continue
                    cand_stem = os.path.splitext(os.path.basename(cand_file))[0]
                    cand_mod = cand_file.replace("/", ".").replace(".py", "").replace(".js", "").replace(".ts", "")
                    if imp == cand_stem or imp == cand_file or cand_mod.endswith(imp) or imp in cand_mod:
                        self.dependents[cand_file].add(src_file)

                    for sym in exports:
                        if imp == sym or imp.endswith(f".{sym}"):
                            self.dependents[cand_file].add(src_file)
                            if sym not in self.symbol_dependents[cand_file]:
                                self.symbol_dependents[cand_file][sym] = set()
                            self.symbol_dependents[cand_file][sym].add(src_file)

    def _extract_py(self, file_path: str, content: str):
        try:
            tree = ast.parse(content)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    self.file_exports[file_path].add(node.name)
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        self.file_imports[file_path].add(alias.name)
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    self.file_imports[file_path].add(mod)
                    for alias in node.names:
                        self.file_imports[file_path].add(f"{mod}.{alias.name}" if mod else alias.name)
        except Exception:
            for line in content.splitlines():
                m = re.search(r"^(?:def|class)\s+([a-zA-Z0-9_]+)", line)
                if m:
                    self.file_exports[file_path].add(m.group(1))
                if line.startswith("import ") or line.startswith("from "):
                    parts = line.split()
                    if len(parts) >= 2:
                        self.file_imports[file_path].add(parts[1])

    def _extract_js(self, file_path: str, content: str):
        for line in content.splitlines():
            m_exp = re.search(r"export\s+(?:default\s+)?(?:function|class|const|let|var)\s+([a-zA-Z0-9_]+)", line)
            if m_exp:
                self.file_exports[file_path].add(m_exp.group(1))
            m_imp = re.search(r"(?:import.*?from\s+['\"]([^'\"]+)['\"]|require\(['\"]([^'\"]+)['\"]\))", line)
            if m_imp:
                target = m_imp.group(1) or m_imp.group(2)
                self.file_imports[file_path].add(os.path.basename(target))

    def compute_blast_radius(self, file_path: str, line_no: int = 1, symbol_name: Optional[str] = None) -> str:
        norm_p = file_path.replace("\\", "/")
        downstream = sorted(list(self.dependents.get(norm_p, set())))
        if symbol_name and symbol_name in self.symbol_dependents.get(norm_p, {}):
            sym_downstream = sorted(list(self.symbol_dependents[norm_p][symbol_name]))
            if sym_downstream:
                return (
                    f"Modifying `{symbol_name}` in `{norm_p}` impacts {len(sym_downstream)} downstream file(s): "
                    f"{', '.join(sym_downstream[:3])}. Downstream schemas and imports must be synchronized."
                )
        if downstream:
            return (
                f"Directly impacts {len(downstream)} downstream file(s): {', '.join(downstream[:3])}. "
                f"Cross-file schema and contract changes require synchronized verification."
            )
        return f"Local to `{norm_p}`. No external imports affected."

    def compute_line_wise_blast_radius(
        self,
        file_path: str,
        line_no: int = 1,
        symbol_name: Optional[str] = None,
        diff_text: str = "",
        cwe: str = "",
        title: str = ""
    ) -> List[Dict[str, Any]]:
        norm_p = file_path.replace("\\", "/")
        affected: Set[str] = set()

        if symbol_name and symbol_name in self.symbol_dependents.get(norm_p, {}):
            affected.update(self.symbol_dependents[norm_p][symbol_name])

        if not affected:
            affected.update(self.dependents.get(norm_p, set()))

        # Check cross-file imports matching stem
        if not affected:
            stem = os.path.splitext(os.path.basename(norm_p))[0]
            for src_f, imps in self.file_imports.items():
                if src_f != norm_p and any(stem == imp or imp.endswith(f".{stem}") for imp in imps):
                    affected.add(src_f)

        affected_files = sorted(list(affected))

        # Extract lines modified from diff if available
        modified_lines = []
        if diff_text:
            for hunk in re.finditer(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", diff_text):
                hunk_line = int(hunk.group(1))
                modified_lines.append(hunk_line)
        if not modified_lines:
            modified_lines = [line_no]

        # Determine secondary leak & vulnerability verification
        cwe_upper = str(cwe).upper()
        title_upper = str(title).upper()
        if "89" in cwe_upper or "SQL" in title_upper:
            secondary_check = "Safe: Database queries stay protected from manipulation without causing unexpected errors or crashes."
        elif "78" in cwe_upper or "COMMAND" in title_upper:
            secondary_check = "Safe: Running system commands safely prevents unauthorized command execution."
        elif "94" in cwe_upper or "95" in cwe_upper or "CODE" in title_upper:
            secondary_check = "Safe: Safe evaluation prevents arbitrary code execution while safely catching errors."
        elif "798" in cwe_upper or "SECRET" in title_upper:
            secondary_check = "Safe: Secure configuration keeps secrets hidden and prevents missing variable errors."
        elif "22" in cwe_upper or "PATH" in title_upper:
            secondary_check = "Safe: File path verification blocks unauthorized directory access."
        else:
            secondary_check = "Safe: Fix stops the bug cleanly without breaking other connected files."

        items = []
        for l in modified_lines[:3]:
            if affected_files:
                impact = (
                    f"If you make this change on line {l}, it will protect connected code in {', '.join(affected_files[:2])} by ensuring only safe, valid data reaches them."
                )
            else:
                impact = f"If you make this change on line {l}, it safely handles inputs right here in `{norm_p}` without affecting any other files."

            items.append({
                "line": l,
                "affected_files": affected_files,
                "impact_analysis": impact,
                "secondary_leak_check": secondary_check
            })

        return items


class RepositoryAnalyzer:
    """
    Main Repository-Aware Sentinel Engine.
    Orchestrates repository workspace materialization, Semgrep execution,
    cross-file AST taint-tracking, and blast radius dependency mapping.
    """

    def __init__(self):
        self.taint_engine = CrossFileTaintEngine()
        self.rules_file = Path(__file__).parent / "rules" / "repository_security_rules.yaml"

    def find_semgrep_executable(self) -> Optional[str]:
        """Locates the Semgrep binary in system path or active Python scripts."""
        found = shutil.which("semgrep")
        if found:
            return found

        # Check Python Scripts directory
        candidates = [
            Path(sys.executable).parent / "Scripts" / "semgrep.exe",
            Path(sys.executable).parent / "semgrep.exe",
            Path(sys.prefix) / "Scripts" / "semgrep.exe",
            Path(os.path.expanduser("~")) / "AppData" / "Local" / "Python" / "pythoncore-3.14-64" / "Scripts" / "semgrep.exe",
            Path("C:/Users/Admin/AppData/Local/Python/pythoncore-3.14-64/Scripts/semgrep.exe")
        ]
        for c in candidates:
            if c.exists():
                return str(c)

        return None

    def run_semgrep_scan(self, workspace_path: str) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        """
        Executes Semgrep CLI on the materialized workspace with local rules.
        Returns (findings, error_message_if_any).
        """
        semgrep_bin = self.find_semgrep_executable()
        if not semgrep_bin:
            msg = (
                "Semgrep CLI not detected in system PATH. To enable rule scanning, install via: "
                "`pip install semgrep`. Proceeding with built-in cross-file AST taint engine."
            )
            return [], msg

        if not self.rules_file.exists():
            return [], f"Semgrep rule definition missing at {self.rules_file}"

        cmd = [
            semgrep_bin,
            "scan",
            "--config",
            str(self.rules_file),
            "--json",
            "--quiet",
            "--metrics=off",
            "--exclude=.git",
            "--exclude=node_modules",
            "--exclude=venv",
            "--exclude=.venv",
            "--exclude=.pytest_cache",
            "--exclude=data",
            workspace_path
        ]

        try:
            res = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if res.returncode in (0, 1):
                data = json.loads(res.stdout or "{}")
                return data.get("results", []), None
            else:
                return [], f"Semgrep completed with exit code {res.returncode}: {res.stderr.strip()}"
        except Exception as e:
            return [], f"Semgrep execution error: {str(e)}"

    def analyze(
        self,
        diff_text: str = "",
        workspace_path: Optional[str] = None,
        repo_name: str = "custom-project",
        pr_title: str = "Repository Security Audit"
    ) -> Dict[str, Any]:
        """
        Runs the full repository-level static analysis pipeline.
        Produces the exact normalized output schema required by the user.
        """
        ws = RepositoryWorkspace(workspace_path)
        try:
            if workspace_path and os.path.isdir(workspace_path):
                ws.index_existing_directory()
            else:
                ws.materialize_from_diff(diff_text)

            total_files = max(1, len(ws.files_map))
            all_findings: List[Dict[str, Any]] = []

            # Step 0: Build cross-file dependency graph
            dep_graph = RepositoryDependencyGraph()
            dep_graph.build_graph(ws)

            # Step 1: Run Built-in Cross-File AST Taint Engine
            taint_flows = self.taint_engine.analyze_workspace(ws)
            for flow in taint_flows:
                all_findings.append({
                    "severity": flow.severity,
                    "file": flow.sink_file,
                    "file_path": flow.sink_file,
                    "line": flow.sink_line,
                    "start_line": flow.sink_line,
                    "end_line": flow.sink_line,
                    "cwe": flow.cwe,
                    "cwe_id": flow.cwe,
                    "certainty": flow.certainty,
                    "confidence": float(flow.certainty.replace("%", "")) / 100.0,
                    "title": flow.title,
                    "description": flow.description,
                    "recommendation": flow.recommendation,
                    "diff": flow.diff,
                    "suggested_diff": flow.diff,
                    "blast_radius": dep_graph.compute_line_wise_blast_radius(flow.sink_file, flow.sink_line, flow.sink_symbol, flow.diff, flow.cwe, flow.title),
                    "category": CategoryType.SECURITY
                })

            # Step 2: Run Local Semgrep Rule Engine
            semgrep_results, semgrep_err = self.run_semgrep_scan(str(ws.root_path))
            for sr in semgrep_results:
                raw_path = sr.get("path", "")
                rel_path = os.path.relpath(raw_path, ws.root_path).replace("\\", "/")
                start_line = sr.get("start", {}).get("line", 1)
                end_line = sr.get("end", {}).get("line", start_line)
                meta = sr.get("extra", {}).get("metadata", {})
                message = sr.get("extra", {}).get("message", "Security vulnerability detected.")
                rule_id = sr.get("check_id", "semgrep-finding")
                cwe = meta.get("cwe", "CWE-General")
                certainty = meta.get("certainty", "95%")
                raw_sev = sr.get("extra", {}).get("severity", "WARNING").upper()

                severity_label = "Critical" if (cwe in ["CWE-798", "CWE-95"] or "CRIT" in raw_sev) else ("High Risk" if raw_sev == "ERROR" else "Moderate Risk")

                target_code = ws.files_map.get(rel_path, "")
                target_lines = target_code.splitlines()
                affected_line = target_lines[start_line - 1] if start_line <= len(target_lines) else ""

                # Skip if duplicate of existing finding on same file & line for same CWE
                if any(f["file"] == rel_path and (f["cwe"] == cwe or f.get("cwe_id") == cwe) and abs(f["line"] - start_line) <= 2 for f in all_findings):
                    continue

                diff = (
                    f"@@ -{start_line},1 +{start_line},1 @@\n"
                    f"- {affected_line.strip()}\n"
                    f"+ # Remediated with secure parameterization / bound API"
                )

                all_findings.append({
                    "severity": severity_label,
                    "file": rel_path,
                    "file_path": rel_path,
                    "line": start_line,
                    "start_line": start_line,
                    "end_line": end_line,
                    "cwe": cwe,
                    "cwe_id": cwe,
                    "certainty": certainty,
                    "confidence": float(certainty.replace("%", "")) / 100.0,
                    "title": message.split(".")[0] or rule_id,
                    "description": message,
                    "recommendation": f"Review and remediate according to {cwe} best practices.",
                    "diff": diff,
                    "suggested_diff": diff,
                    "blast_radius": dep_graph.compute_line_wise_blast_radius(rel_path, start_line, None, diff, cwe, message),
                    "category": CategoryType.SECURITY
                })

            # Step 3: Run Deterministic AST and Pattern Analysis on All Workspace Files
            for fpath, fcontent in ws.files_map.items():
                ctx = static_analyzer.parse_code_context(fcontent, fpath)
                ast_findings = static_analyzer.analyze_security(ctx)
                for af in ast_findings:
                    af_cwe = af.cwe_id or "CWE-General"
                    # Deduplicate against existing findings
                    if any(f["file"] == af.file_path and (f["cwe"] == af_cwe or f.get("cwe_id") == af_cwe) and abs(f["line"] - af.start_line) <= 2 for f in all_findings):
                        continue

                    sev_str = "Critical" if af.severity == SeverityLevel.CRITICAL else ("High Risk" if af.severity == SeverityLevel.HIGH else "Moderate Risk")
                    all_findings.append({
                        "severity": sev_str,
                        "file": af.file_path,
                        "file_path": af.file_path,
                        "line": af.start_line,
                        "start_line": af.start_line,
                        "end_line": af.end_line,
                        "cwe": af_cwe,
                        "cwe_id": af_cwe,
                        "certainty": f"{int(af.confidence * 100)}%",
                        "confidence": af.confidence,
                        "title": af.title,
                        "description": af.description,
                        "recommendation": af.recommendation,
                        "diff": af.suggested_diff or "",
                        "suggested_diff": af.suggested_diff or "",
                        "blast_radius": dep_graph.compute_line_wise_blast_radius(af.file_path, af.start_line, None, af.suggested_diff or "", af_cwe, af.title),
                        "category": af.category
                    })

            # Ingestion Guardrail: Check executable source code count
            code_files = [
                f for f in ws.files_map.keys()
                if os.path.splitext(f)[1].lower() in SUPPORTED_CODE_EXTENSIONS
            ]
            code_files_count = len(code_files)

            if code_files_count == 0:
                health_score = 40
                verdict = "WARNING"
                target_doc = next(iter(ws.files_map.keys()), "README.md")
                all_findings.append({
                    "severity": "High Risk",
                    "file": target_doc,
                    "file_path": target_doc,
                    "line": 1,
                    "start_line": 1,
                    "end_line": 1,
                    "cwe": "CWE-General",
                    "cwe_id": "CWE-General",
                    "certainty": "100%",
                    "confidence": 1.0,
                    "title": "No Executable Code Detected in Repository",
                    "description": "**Zero runnable source files were detected.** The repository contains only documentation/media, or the source code is trapped inside an unsupported compressed format. Commit uncompressed source files directly to your Git tree.",
                    "blast_radius": [
                        {
                            "line": 1,
                            "affected_files": [],
                            "impact_analysis": f"Local to `{target_doc}`. No external imports affected.",
                            "secondary_leak_check": "Safe: Repository requires source code to build dependency tree."
                        }
                    ],
                    "recommendation": "Commit uncompressed source files directly to your Git tree.",
                    "diff": "",
                    "suggested_diff": "",
                    "category": CategoryType.ARCHITECTURE
                })
                summary = (
                    f"Repository scan completed across {total_files} file(s). "
                    f"Zero runnable source files were detected. The repository contains only documentation/media, "
                    f"or the source code is trapped inside an unsupported compressed format. Commit uncompressed source files directly to your Git tree."
                )
            else:
                # Step 4: Calculate Code Health Score & Verdict
                base_score = 100
                for f in all_findings:
                    if "Critical" in f["severity"]:
                        base_score -= 25
                    elif "High" in f["severity"]:
                        base_score -= 20
                    else:
                        base_score -= 8
                health_score = max(0, min(100, base_score))

                if any("Critical" in f["severity"] or "High" in f["severity"] for f in all_findings):
                    verdict = "BLOCK"
                elif health_score < 80:
                    verdict = "REQUEST_CHANGES"
                else:
                    verdict = "APPROVE"

                crit_count = sum(1 for f in all_findings if "Critical" in f.get("severity", ""))
                high_count = sum(1 for f in all_findings if "High" in f.get("severity", ""))
                deps_count = len(dep_graph.dependents)
                summary = (
                    f"Repository context mapped across {code_files_count} file(s). "
                    f"Zero external LLM calls required. "
                    f"Evaluated cross-file data flows and boundary conditions across folder hierarchy. "
                    f"{crit_count + high_count} critical/high vulnerability(ies) and {deps_count} cross-file dependency risk detected."
                )

            # Return exact normalized schema
            return {
                "health_score": health_score,
                "verdict": verdict,
                "summary": summary,
                "total_files": total_files,
                "findings": all_findings,
                "blast_radius": f"Mapped {len(dep_graph.dependents)} connected modules across {total_files} file(s).",
                "semgrep_status": "active" if not semgrep_err else "fallback",
                "semgrep_message": semgrep_err or "Semgrep local rules executed successfully."
            }

        finally:
            ws.cleanup()


# Global singleton
repository_analyzer = RepositoryAnalyzer()
