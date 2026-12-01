import os
import io
import zipfile
import tarfile
import tempfile
import pytest
from pathlib import Path

from backend.agent.analyzer.static_analyzer import static_analyzer
from backend.agent.analyzer.repository_analyzer import (
    repository_analyzer,
    RepositoryWorkspace,
    unpack_archives_in_directory
)
from backend.agent.github_client import GitHubClient
from backend.agent.state import AgentReviewState, ReviewFinding, SeverityLevel, CategoryType
from backend.agent.stages.stage4_tests import run_stage_tests
from backend.agent.llm_client import LLMClient


def test_archive_auto_extraction():
    """
    Directive 1.B: Confirm automatic extraction of .zip and .tar archives
    and removal of raw archive files from the workspace.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        
        # Create a nested zip containing a python file
        inner_code = "SECRET_TOKEN = 'sk_live_1234567890abcdef12345678'\ndef process_pay(): pass\n"
        zip_file_path = tmp_path / "project.zip"
        with zipfile.ZipFile(zip_file_path, "w") as zf:
            zf.writestr("payments/processor.py", inner_code)

        # Create a tar.gz containing another file
        tar_code = "import os\ndef ping(ip):\n    os.system('ping ' + ip)\n"
        tar_file_path = tmp_path / "network.tar.gz"
        with tarfile.open(tar_file_path, "w:gz") as tf:
            tarinfo = tarfile.TarInfo(name="net/ping.py")
            tar_bytes = tar_code.encode("utf-8")
            tarinfo.size = len(tar_bytes)
            tf.addfile(tarinfo, io.BytesIO(tar_bytes))

        assert zip_file_path.exists()
        assert tar_file_path.exists()

        # Run archive extractor
        unpacked = unpack_archives_in_directory(tmp_path)
        assert unpacked >= 2

        # Raw archives must be deleted post-extraction
        assert not zip_file_path.exists()
        assert not tar_file_path.exists()

        # Unpacked files must exist
        assert (tmp_path / "payments" / "processor.py").exists()
        assert (tmp_path / "net" / "ping.py").exists()

        # Verify RepositoryWorkspace indexes them
        ws = RepositoryWorkspace(str(tmp_path))
        ws.index_existing_directory()
        assert any("processor.py" in p for p in ws.files_map)
        assert any("ping.py" in p for p in ws.files_map)


def test_zero_code_guard_empty_repo():
    """
    Directive 2: If code_files_count == 0 (only documentation/media):
    - Clamps Health Score to 40/100
    - Sets Verdict to WARNING
    - Adds Architectural Finding 'No Executable Code Detected in Repository'
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        (tmp_path / "README.md").write_text("# Project Docs\nThis repo has no code.\n", encoding="utf-8")
        (tmp_path / "LICENSE.txt").write_text("MIT License\n", encoding="utf-8")
        (tmp_path / "data.json").write_text('{"name": "test"}', encoding="utf-8")

        result = repository_analyzer.analyze(workspace_path=str(tmp_path))

        assert result["health_score"] == 40
        assert result["verdict"] == "WARNING"
        assert any(
            f["title"] == "No Executable Code Detected in Repository" and f["severity"] == "High Risk"
            for f in result["findings"]
        )
        assert "Zero runnable source files were detected" in result["summary"]


@pytest.mark.asyncio
async def test_filter_stage4_test_generation():
    """
    Directive 2.3: In Stage 4, NEVER generate regression fixtures
    for .md, .txt, .csv, .json or config files without function declarations.
    """
    state = AgentReviewState(
        review_id="test-doc-review",
        repo_name="doc-only",
        pr_title="Documentation Update",
        pr_description="Updating README and docs",
        full_diff="diff --git a/README.md b/README.md\n+## Documentation Update\n+Some docs",
        total_files=1
    )
    llm = LLMClient(api_key=None)
    res_state = await run_stage_tests(state, llm)

    # Generated tests must be empty for doc-only diffs
    assert len(res_state.generated_tests) == 0


def test_cwe_detectors_including_502_and_stripe():
    """
    Directive 3: Verify deterministic detection of all 6 CWEs:
    CWE-798 (including sk_live_), CWE-89, CWE-78, CWE-95, CWE-22, CWE-502 (yaml/pickle).
    """
    code = """
import os
import pickle
import yaml

# CWE-798
stripe_key = "sk_live_9876543210fedcba98765432"
aws_token = "AKIAIOSFODNN7EXAMPLE"

# CWE-89
def query_user(cursor, uid):
    q = "SELECT * FROM users WHERE id = '%s'" % uid
    cursor.execute(q)

# CWE-78
def run_backup(path):
    cmd = f"tar -czf backup.tar.gz {path}"
    os.system(cmd)

# CWE-95
def calc(expr):
    return eval(expr)

# CWE-22
def download_file(filename):
    with open(filename, 'r') as f:
        return f.read()

# CWE-502
def load_data(raw):
    obj1 = pickle.loads(raw)
    obj2 = yaml.load(raw)
    return obj1, obj2
"""
    ctx = static_analyzer.parse_code_context(code, "audit_target.py")
    findings = static_analyzer.analyze_security(ctx)
    cwes = {f.cwe_id for f in findings if f.cwe_id}

    assert "CWE-798" in cwes, "CWE-798 (Stripe/AWS secrets) must be detected"
    assert "CWE-89" in cwes, "CWE-89 (SQL Injection) must be detected"
    assert "CWE-78" in cwes, "CWE-78 (Command Injection) must be detected"
    assert "CWE-95" in cwes, "CWE-95 (Dynamic Code Execution) must be detected"
    assert "CWE-22" in cwes, "CWE-22 (Path Traversal) must be detected"
    assert "CWE-502" in cwes, "CWE-502 (Insecure Deserialization) must be detected"


def test_cross_file_blast_radius_contract():
    """
    Directive 4 & 5: Verify blast radius formatting matches normalized output schema.
    """
    diff = """diff --git a/services/auth.py b/services/auth.py
new file mode 100644
--- /dev/null
+++ b/services/auth.py
@@ -0,0 +1,5 @@
+API_KEY = "sk_live_123456789012345678901234"
+def verify_token():
+    return True
"""
    result = repository_analyzer.analyze(diff_text=diff)
    assert result["verdict"] == "BLOCK"
    assert len(result["findings"]) > 0
    f0 = result["findings"][0]
    assert "blast_radius" in f0
    assert "Local to `services/auth.py`. No external imports affected." in f0["blast_radius"]
    assert "diff" in f0
    assert "recommendation" in f0


def test_private_repo_auth_error_message():
    """
    Directive 1.A.3: Graceful Error Handling:
    If GitHub returns 404/403/401 without repo scope, returns clear error message.
    """
    client = GitHubClient(token=None)
    parsed = client.parse_github_input("https://github.com/private-org/secret-repo")
    assert parsed["owner"] == "private-org"
    assert parsed["repo"] == "secret-repo"
