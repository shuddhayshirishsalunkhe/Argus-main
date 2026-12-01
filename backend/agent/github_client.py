import re
import os
from typing import Dict, Any, Optional, Tuple
import httpx
from backend import config


class GitHubAccessDeniedError(Exception):
    def __init__(self, owner: str, repo: str, status_code: int = 403, detail: str = ""):
        self.owner = owner
        self.repo = repo
        self.status_code = status_code
        self.access_url = f"https://github.com/{owner}/{repo}/access"
        self.message = (
            f"Access Required: Request collaborator access from the repository owner on GitHub."
        )
        super().__init__(self.message)


class GitHubClient:
    """
    Universal GitHub Client:
    Fetches code changes from ANY GitHub repository URL:
    - Pull Requests: https://github.com/owner/repo/pull/123
    - Commits: https://github.com/owner/repo/commit/sha
    - Compare diffs: https://github.com/owner/repo/compare/base...head
    - Entire Repos: https://github.com/owner/repo (fetches latest commit or PR)
    - Fallback: Direct .diff web endpoint to bypass GitHub REST API rate limits!
    """

    def __init__(self, token: Optional[str] = None):
        self.token = token or config.GITHUB_TOKEN or os.getenv("GITHUB_TOKEN", "")

    def parse_github_input(self, url_or_id: str) -> Dict[str, Any]:
        """
        Parses any GitHub repository identifier or URL into target parameters.
        """
        raw = url_or_id.strip()
        
        # 1. Pull Request: github.com/owner/repo/pull/123
        match_pr = re.search(r'github\.com/([^/]+)/([^/]+)/pull/(\d+)', raw)
        if match_pr:
            return {
                "type": "pull",
                "owner": match_pr.group(1),
                "repo": match_pr.group(2).replace(".git", ""),
                "target_id": match_pr.group(3)
            }

        # 2. Commit: github.com/owner/repo/commit/([a-f0-9]+)
        match_commit = re.search(r'github\.com/([^/]+)/([^/]+)/commit/([a-f0-9]+)', raw)
        if match_commit:
            return {
                "type": "commit",
                "owner": match_commit.group(1),
                "repo": match_commit.group(2).replace(".git", ""),
                "target_id": match_commit.group(3)
            }

        # 3. Compare: github.com/owner/repo/compare/(.+)
        match_compare = re.search(r'github\.com/([^/]+)/([^/]+)/compare/([^\s]+)', raw)
        if match_compare:
            return {
                "type": "compare",
                "owner": match_compare.group(1),
                "repo": match_compare.group(2).replace(".git", ""),
                "target_id": match_compare.group(3)
            }

        # 4. Short PR format: owner/repo#123 or owner/repo/pull/123
        match_short_pr = re.search(r'^([^/]+)/([^/#]+)[#/](?:pull/)?(\d+)$', raw)
        if match_short_pr:
            return {
                "type": "pull",
                "owner": match_short_pr.group(1),
                "repo": match_short_pr.group(2).replace(".git", ""),
                "target_id": match_short_pr.group(3)
            }

        # 5. Whole repo URL: github.com/owner/repo or owner/repo
        match_repo = re.search(r'(?:github\.com/|^)([^/]+)/([^/\s#]+)/?$', raw)
        if match_repo:
            return {
                "type": "repo",
                "owner": match_repo.group(1),
                "repo": match_repo.group(2).replace(".git", ""),
                "target_id": None
            }

        raise ValueError(f"Could not parse GitHub target from '{url_or_id}'. Expected format: https://github.com/owner/repo or https://github.com/owner/repo/pull/123")

    async def fetch_repository_changes(self, identifier: str, token: Optional[str] = None) -> Dict[str, Any]:
        """
        Universal changes fetcher for any GitHub repository, PR, commit, or compare.
        Supports private repositories via user OAuth access token or Personal Access Token with 'repo' scope.
        """
        parsed = self.parse_github_input(identifier)
        owner = parsed["owner"]
        repo = parsed["repo"]
        full_repo = f"{owner}/{repo}"
        target_type = parsed["type"]
        target_id = parsed["target_id"]

        active_token = token or self.token
        headers = {
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "Argus-Agentic-Code-Reviewer"
        }
        if active_token:
            headers["Authorization"] = f"Bearer {active_token}"

        def handle_auth_error(resp: Optional[httpx.Response], status_code: int, detail: str = "") -> None:
            if status_code in (401, 403, 404):
                raise GitHubAccessDeniedError(owner, repo, status_code, detail)
            raise ValueError(f"GitHub request failed ({status_code}) for {full_repo}: {detail}")

        async with httpx.AsyncClient(timeout=25.0, follow_redirects=True) as client:
            
            # CASE A: Specific Pull Request
            if target_type == "pull":
                pr_number = target_id
                api_url = f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_number}"
                diff_url = f"https://github.com/{owner}/{repo}/pull/{pr_number}.diff"

                # Try API first
                resp = await client.get(api_url, headers=headers)
                if resp.status_code == 200:
                    pr_data = resp.json()
                    # fetch diff via API
                    diff_resp = await client.get(api_url, headers={**headers, "Accept": "application/vnd.github.v3.diff"})
                    diff_text = diff_resp.text if diff_resp.status_code == 200 else ""
                    if not diff_text:
                        # Fallback to direct web diff
                        raw_diff = await client.get(diff_url, headers=headers if active_token else None)
                        diff_text = raw_diff.text if raw_diff.status_code == 200 else ""

                    return {
                        "owner": owner,
                        "repo": full_repo,
                        "target_type": "pull",
                        "target_id": pr_number,
                        "title": pr_data.get("title", f"PR #{pr_number}"),
                        "description": pr_data.get("body", "") or "No description provided.",
                        "author": pr_data.get("user", {}).get("login", "contributor"),
                        "total_additions": pr_data.get("additions", 0),
                        "total_deletions": pr_data.get("deletions", 0),
                        "changed_files": pr_data.get("changed_files", 1),
                        "html_url": pr_data.get("html_url", diff_url.replace(".diff", "")),
                        "diff": diff_text
                    }
                else:
                    # If API is rate-limited or 403, fallback to direct web diff
                    raw_diff = await client.get(diff_url, headers=headers if active_token else None)
                    if raw_diff.status_code == 200 and raw_diff.text.strip():
                        return {
                            "owner": owner,
                            "repo": full_repo,
                            "target_type": "pull",
                            "target_id": pr_number,
                            "title": f"{full_repo} PR #{pr_number}",
                            "description": "Fetched directly via GitHub diff.",
                            "author": "contributor",
                            "total_additions": raw_diff.text.count("\n+"),
                            "total_deletions": raw_diff.text.count("\n-"),
                            "changed_files": raw_diff.text.count("diff --git"),
                            "html_url": f"https://github.com/{owner}/{repo}/pull/{pr_number}",
                            "diff": raw_diff.text
                        }
                    raise ValueError(format_auth_error(resp, resp.status_code, resp.text))

            # CASE B: Specific Commit
            elif target_type == "commit":
                commit_sha = target_id
                api_url = f"https://api.github.com/repos/{owner}/{repo}/commits/{commit_sha}"
                diff_url = f"https://github.com/{owner}/{repo}/commit/{commit_sha}.diff"

                resp = await client.get(api_url, headers=headers)
                if resp.status_code == 200:
                    cdata = resp.json()
                    commit_msg = cdata.get("commit", {}).get("message", f"Commit {commit_sha[:7]}")
                    first_line = commit_msg.splitlines()[0] if commit_msg else f"Commit {commit_sha[:7]}"
                    
                    diff_resp = await client.get(api_url, headers={**headers, "Accept": "application/vnd.github.v3.diff"})
                    diff_text = diff_resp.text if diff_resp.status_code == 200 else ""
                    if not diff_text:
                        raw_diff = await client.get(diff_url)
                        diff_text = raw_diff.text if raw_diff.status_code == 200 else ""

                    stats = cdata.get("stats", {})
                    return {
                        "owner": owner,
                        "repo": full_repo,
                        "target_type": "commit",
                        "target_id": commit_sha,
                        "title": first_line,
                        "description": commit_msg,
                        "author": cdata.get("author", {}).get("login", "committer") if cdata.get("author") else "committer",
                        "total_additions": stats.get("additions", 0),
                        "total_deletions": stats.get("deletions", 0),
                        "changed_files": len(cdata.get("files", [])),
                        "html_url": cdata.get("html_url", diff_url.replace(".diff", "")),
                        "diff": diff_text
                    }
                else:
                    raw_diff = await client.get(diff_url)
                    if raw_diff.status_code == 200 and raw_diff.text.strip():
                        return {
                            "owner": owner,
                            "repo": full_repo,
                            "target_type": "commit",
                            "target_id": commit_sha,
                            "title": f"Commit {commit_sha[:7]}",
                            "description": "Fetched directly via GitHub public diff.",
                            "author": "committer",
                            "total_additions": raw_diff.text.count("\n+"),
                            "total_deletions": raw_diff.text.count("\n-"),
                            "changed_files": raw_diff.text.count("diff --git"),
                            "html_url": f"https://github.com/{owner}/{repo}/commit/{commit_sha}",
                            "diff": raw_diff.text
                        }
                    handle_auth_error(resp, resp.status_code, f"Could not fetch commit {commit_sha} from {full_repo}")

            # CASE C: Whole Repository URL (Full Tree Traversal & Universal Archive Extraction)
            elif target_type == "repo":
                # 1. Fetch Repo Metadata to determine default branch and verify access
                repo_api_url = f"https://api.github.com/repos/{owner}/{repo}"
                resp_repo = await client.get(repo_api_url, headers=headers)
                if resp_repo.status_code in (401, 403, 404):
                    handle_auth_error(resp_repo, resp_repo.status_code, resp_repo.text)
                
                repo_info = resp_repo.json() if resp_repo.status_code == 200 else {}
                default_branch = repo_info.get("default_branch", "main")
                repo_desc = repo_info.get("description", "") or "Repository source code."

                diff_text = ""
                total_files_count = 0
                code_files_count = 0
                total_additions = 0

                # 2. Try streaming complete zipball archive directly
                zipball_url = f"https://api.github.com/repos/{owner}/{repo}/zipball/{default_branch}"
                try:
                    resp_zip = await client.get(zipball_url, headers=headers)
                    if resp_zip.status_code == 200 and len(resp_zip.content) > 0:
                        import zipfile
                        import tempfile
                        from pathlib import Path
                        from backend.agent.analyzer.repository_analyzer import (
                            unpack_archives_in_directory,
                            SUPPORTED_CODE_EXTENSIONS,
                            IGNORED_EXTENSIONS,
                            IGNORED_DIRS,
                        )

                        with tempfile.TemporaryDirectory(prefix="argus_gh_") as tmp_gh_dir:
                            zip_path = Path(tmp_gh_dir) / "repo.zip"
                            zip_path.write_bytes(resp_zip.content)
                            with zipfile.ZipFile(zip_path, "r") as zf:
                                zf.extractall(tmp_gh_dir)
                            zip_path.unlink(missing_ok=True)

                            # Automatic recursive unpacking of any discovered archives
                            unpack_archives_in_directory(Path(tmp_gh_dir))

                            # Walk and collect all files
                            diff_chunks = []
                            for root, dirs, files in os.walk(tmp_gh_dir):
                                dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
                                for f in files:
                                    ext = os.path.splitext(f)[1].lower()
                                    if ext in IGNORED_EXTENSIONS:
                                        continue
                                    fpath = Path(root) / f
                                    rel_path = str(fpath.relative_to(tmp_gh_dir)).replace("\\", "/")
                                    # Strip leading top-level GitHub folder like owner-repo-sha/
                                    parts = rel_path.split("/", 1)
                                    clean_rel = parts[1] if len(parts) > 1 else rel_path

                                    try:
                                        content = fpath.read_text(encoding="utf-8", errors="replace")
                                    except Exception:
                                        continue

                                    lines = content.splitlines()
                                    num_lines = max(1, len(lines))
                                    total_additions += len(lines)
                                    total_files_count += 1
                                    if ext in SUPPORTED_CODE_EXTENSIONS:
                                        code_files_count += 1

                                    diff_chunks.append(
                                        f"diff --git a/{clean_rel} b/{clean_rel}\n"
                                        f"new file mode 100644\n"
                                        f"--- /dev/null\n"
                                        f"+++ b/{clean_rel}\n"
                                        f"@@ -0,0 +1,{num_lines} @@\n"
                                        + "\n".join([f"+{l}" for l in lines])
                                    )
                            diff_text = "\n".join(diff_chunks)
                    elif resp_zip.status_code in (401, 403, 404):
                        handle_auth_error(resp_zip, resp_zip.status_code, resp_zip.text)
                except GitHubAccessDeniedError:
                    raise
                except ValueError:
                    raise
                except Exception as zip_err:
                    print(f"[GitHubClient] Zipball download fallback to Git Trees API: {zip_err}")

                # 3. Fallback: Git Data Trees API with recursive depth enabled
                if not diff_text:
                    trees_url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{default_branch}?recursive=1"
                    resp_tree = await client.get(trees_url, headers=headers)
                    if resp_tree.status_code == 200:
                        from backend.agent.analyzer.repository_analyzer import (
                            SUPPORTED_CODE_EXTENSIONS,
                            IGNORED_EXTENSIONS,
                            IGNORED_DIRS,
                        )
                        tree_data = resp_tree.json()
                        items = tree_data.get("tree", [])
                        diff_chunks = []
                        for item in items:
                            if item.get("type") == "blob":
                                path = item.get("path", "")
                                ext = os.path.splitext(path)[1].lower()
                                if ext in IGNORED_EXTENSIONS:
                                    continue
                                if any(part in IGNORED_DIRS for part in path.split("/")):
                                    continue

                                raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{default_branch}/{path}"
                                resp_raw = await client.get(raw_url, headers=headers)
                                if resp_raw.status_code == 200:
                                    lines = resp_raw.text.splitlines()
                                    num_lines = max(1, len(lines))
                                    total_additions += len(lines)
                                    total_files_count += 1
                                    if ext in SUPPORTED_CODE_EXTENSIONS:
                                        code_files_count += 1
                                    diff_chunks.append(
                                        f"diff --git a/{path} b/{path}\n"
                                        f"new file mode 100644\n"
                                        f"--- /dev/null\n"
                                        f"+++ b/{path}\n"
                                        f"@@ -0,0 +1,{num_lines} @@\n"
                                        + "\n".join([f"+{l}" for l in lines])
                                    )
                        diff_text = "\n".join(diff_chunks)
                    elif resp_tree.status_code in (401, 403, 404):
                        handle_auth_error(resp_tree, resp_tree.status_code, resp_tree.text)

                if not diff_text:
                    # 4. Fallback to latest commit if repository has no blobs or tree failed
                    commits_url = f"https://api.github.com/repos/{owner}/{repo}/commits?per_page=1"
                    resp_commits = await client.get(commits_url, headers=headers)
                    if resp_commits.status_code == 200:
                        commits = resp_commits.json()
                        if commits and isinstance(commits, list) and len(commits) > 0:
                            sha = commits[0].get("sha")
                            return await self.fetch_repository_changes(f"https://github.com/{owner}/{repo}/commit/{sha}", token=active_token)
                    elif resp_commits.status_code in (401, 403, 404):
                        handle_auth_error(resp_commits, resp_commits.status_code, resp_commits.text)

                return {
                    "owner": owner,
                    "repo": full_repo,
                    "target_type": "repo",
                    "target_id": default_branch,
                    "title": f"Repository Audit: {full_repo} ({default_branch})",
                    "description": repo_desc,
                    "author": owner,
                    "total_additions": total_additions,
                    "total_deletions": 0,
                    "changed_files": total_files_count,
                    "code_files_count": code_files_count,
                    "html_url": f"https://github.com/{owner}/{repo}",
                    "diff": diff_text
                }

        raise ValueError(f"Unsupported GitHub target for '{identifier}'.")

    async def fetch_pull_request(self, pr_identifier: str) -> Dict[str, Any]:
        """
        Backwards-compatible wrapper that handles any repository or PR input.
        """
        return await self.fetch_repository_changes(pr_identifier)
