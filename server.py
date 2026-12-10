import os
import requests

try:
    from mcp.server import MCPServer
except ImportError:  # Fallback when running without the optional mcp SDK installed
    class MCPServer:
        def __init__(self, name: str):
            self.name = name

        def tool(self):
            """Return a no-op tool decorator when mcp is not installed."""
            def decorator(fn):
                """Return the wrapped tool function unchanged."""
                return fn
            return decorator

        def run(self):
            """Raise a clear error when attempting to run stdio MCP without the mcp SDK."""
            raise RuntimeError("Install the 'mcp' package to run the MCP stdio server.")

from code_scanner import (
    read_snippet,
    resolve_safe_path,
    scan_codebase,
    search_codebase,
)
from github_oauth import build_github_headers

mcp = MCPServer("RepoLens")

BASE_URL = "https://api.github.com"
REQUEST_TIMEOUT = 15


def _auth_headers(token: str = "") -> dict[str, str]:
    """Use explicit token or GITHUB_TOKEN environment variable if set."""
    resolved = token.strip() if token else os.getenv("GITHUB_TOKEN", "").strip()
    return build_github_headers(resolved)


def _github_get(path: str, token: str = "", params: dict | None = None) -> tuple[dict | list | None, dict | None]:
    """Fetch JSON from the GitHub REST API and return (data, error_dict)."""
    try:
        response = requests.get(
            f"{BASE_URL}{path}",
            headers=_auth_headers(token),
            params=params,
            timeout=REQUEST_TIMEOUT,
        )
    except requests.exceptions.Timeout:
        return None, {"error": "GitHub API request timed out."}
    except requests.exceptions.RequestException as err:
        return None, {"error": f"GitHub API connection error: {err}"}

    if response.status_code != 200:
        return None, {"error": f"GitHub API returned {response.status_code}"}

    try:
        return response.json(), None
    except ValueError:
        return None, {"error": "GitHub API returned an invalid JSON response."}


@mcp.tool()
def get_repository(owner: str, repo: str, token: str = "") -> dict:
    """Get basic information about a GitHub repository."""
    data, err = _github_get(f"/repos/{owner}/{repo}", token=token)
    if err is not None:
        return err
    if not isinstance(data, dict):
        return {"error": "Unexpected repository response format."}

    return {
        "name": data.get("full_name"),
        "description": data.get("description"),
        "stars": data.get("stargazers_count", 0),
        "forks": data.get("forks_count", 0),
        "open_issues": data.get("open_issues_count", 0),
        "language": data.get("language"),
        "updated_at": data.get("updated_at"),
    }


@mcp.tool()
def get_issues(owner: str, repo: str, state: str = "open", token: str = "") -> list:
    """Get issues from a GitHub repository."""
    items, err = _github_get(
        f"/repos/{owner}/{repo}/issues",
        token=token,
        params={"state": state, "per_page": 30},
    )
    if err is not None:
        return [err]
    if not isinstance(items, list):
        return [{"error": "Unexpected issues response format."}]

    issues = []
    for item in items:
        # GitHub's issues endpoint also returns pull requests.
        if not isinstance(item, dict) or "pull_request" in item:
            continue
        issues.append(
            {
                "number": item.get("number"),
                "title": item.get("title"),
                "state": item.get("state"),
                "created_at": item.get("created_at"),
                "updated_at": item.get("updated_at"),
                "comments": item.get("comments", 0),
            }
        )
    return issues


@mcp.tool()
def get_pull_requests(
    owner: str,
    repo: str,
    state: str = "open",
    token: str = "",
) -> list:
    """Get pull requests from a GitHub repository."""
    items, err = _github_get(
        f"/repos/{owner}/{repo}/pulls",
        token=token,
        params={"state": state, "per_page": 30},
    )
    if err is not None:
        return [err]
    if not isinstance(items, list):
        return [{"error": "Unexpected pull requests response format."}]

    pull_requests = []
    for pr in items:
        if not isinstance(pr, dict):
            continue
        user = pr.get("user") or {}
        pull_requests.append(
            {
                "number": pr.get("number"),
                "title": pr.get("title"),
                "state": pr.get("state"),
                "created_at": pr.get("created_at"),
                "updated_at": pr.get("updated_at"),
                "user": user.get("login", "unknown"),
            }
        )
    return pull_requests


@mcp.tool()
def get_commits(owner: str, repo: str, token: str = "") -> list:
    """Get recent commits from a GitHub repository."""
    items, err = _github_get(
        f"/repos/{owner}/{repo}/commits",
        token=token,
        params={"per_page": 30},
    )
    if err is not None:
        return [err]
    if not isinstance(items, list):
        return [{"error": "Unexpected commits response format."}]

    commits = []
    for commit in items:
        if not isinstance(commit, dict):
            continue
        gh_author = commit.get("author") or {}
        git_commit = commit.get("commit") or {}
        git_author = git_commit.get("author") or {}
        message = (git_commit.get("message") or "").split("\n")[0]

        commits.append(
            {
                "sha": (commit.get("sha") or "")[:7],
                "message": message,
                "author": gh_author.get("login") or git_author.get("name", "unknown"),
                "date": git_author.get("date"),
            }
        )
    return commits


@mcp.tool()
def scan_local_directory(folder_path: str) -> dict:
    """Run read-only error, missing-value, ambiguity, and security checks on a local folder."""
    try:
        return scan_codebase(folder_path)
    except (ValueError, OSError) as err:
        return {"error": str(err)}


@mcp.tool()
def read_local_file(
    folder_path: str,
    relative_path: str,
    center_line: int = 1,
    radius: int = 30,
) -> dict:
    """Safely read numbered lines from a file inside folder_path without modifying it."""
    try:
        target = resolve_safe_path(folder_path, relative_path)
    except (ValueError, OSError) as err:
        return {"error": str(err)}
    if not target.is_file():
        return {"error": f"File not found: {relative_path}"}
    return {
        "file": relative_path,
        "snippet": read_snippet(target, center_line=center_line, radius=radius),
    }


@mcp.tool()
def search_local_code(folder_path: str, query: str) -> list:
    """Search for matching lines across a local project folder."""
    try:
        return search_codebase(folder_path, query)
    except (ValueError, OSError) as err:
        return [{"error": str(err)}]


if __name__ == "__main__":
    mcp.run()
