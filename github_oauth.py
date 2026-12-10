import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import requests


GITHUB_DEVICE_CODE_URL = "https://github.com/login/device/code"
GITHUB_ACCESS_TOKEN_URL = "https://github.com/login/oauth/access_token"
GITHUB_API_BASE = "https://api.github.com"
DEFAULT_GITHUB_OAUTH_CLIENT_ID = "Ov23liqqjzjGPW9ZMAQa"
REPO_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


_FALLBACK_SESSION_SECRET: bytes | None = None


def get_default_oauth_client_id() -> str:
    """Return the configured GitHub OAuth Client ID or the built-in default."""
    return os.getenv("GITHUB_OAUTH_CLIENT_ID", "").strip() or DEFAULT_GITHUB_OAUTH_CLIENT_ID


def _get_session_secret() -> bytes:
    """Return the HMAC secret used to sign per-browser RepoLens session cookies."""
    global _FALLBACK_SESSION_SECRET
    env_secret = os.getenv("SESSION_SECRET", "").strip()
    if env_secret:
        return env_secret.encode("utf-8")

    base_dir = os.getenv("REPOLENS_HOME", "").strip()
    secret_path = (Path(base_dir) if base_dir else (Path.home() / ".repolens")) / "session_secret"
    try:
        if secret_path.is_file():
            existing = secret_path.read_text(encoding="utf-8").strip()
            if existing:
                return existing.encode("utf-8")
        secret_path.parent.mkdir(parents=True, exist_ok=True)
        generated = secrets.token_hex(32)
        secret_path.write_text(generated, encoding="utf-8")
        try:
            os.chmod(secret_path, 0o600)
        except OSError as err:
            sys.stderr.write(f"[RepoLens] Warning: could not restrict permissions on {secret_path}: {err}\n")
        return generated.encode("utf-8")
    except OSError:
        if _FALLBACK_SESSION_SECRET is None:
            _FALLBACK_SESSION_SECRET = secrets.token_bytes(32)
        return _FALLBACK_SESSION_SECRET


def encode_session_cookie(session_data: dict) -> str:
    """Serialize and HMAC-sign a RepoLens GitHub session for an HttpOnly cookie."""
    raw = json.dumps(session_data, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(_get_session_secret(), payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{sig}"


def decode_session_cookie(cookie_value: str | None) -> dict | None:
    """Verify and decode a signed RepoLens session cookie, returning None if invalid."""
    if not cookie_value or "." not in cookie_value:
        return None
    payload_b64, sig = cookie_value.strip().rsplit(".", 1)
    expected_sig = hmac.new(_get_session_secret(), payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None
    try:
        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict) or not str(data.get("access_token", "")).strip():
        return None
    return data


def resolve_github_token(explicit_token: str | None = None, session_data: dict | None = None) -> str:
    """Resolve a GitHub token from an explicit value, browser session cookie, or env var."""
    if explicit_token and explicit_token.strip():
        return explicit_token.strip()
    if session_data and str(session_data.get("access_token", "")).strip():
        return str(session_data["access_token"]).strip()
    return os.getenv("GITHUB_TOKEN", "").strip()


def build_github_headers(token: str | None = None) -> dict[str, str]:
    """Build standard GitHub API headers with optional OAuth/PAT bearer token."""
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "RepoLens",
    }
    if token and token.strip():
        headers["Authorization"] = f"Bearer {token.strip()}"
    return headers


def validate_repo_parts(owner: str, repo: str) -> tuple[str, str]:
    """Validate GitHub owner and repository names."""
    owner_clean = owner.strip()
    repo_clean = repo.strip()
    if not owner_clean or not repo_clean:
        raise ValueError("Both GitHub owner and repository name are required.")
    if not REPO_NAME_RE.match(owner_clean) or not REPO_NAME_RE.match(repo_clean):
        raise ValueError("Invalid GitHub repository owner or name.")
    return owner_clean, repo_clean


def _github_request_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    data: dict | None = None,
    params: dict | None = None,
    error_context: str = "GitHub request",
) -> tuple[int, dict | list | None, str]:
    """Perform a GitHub HTTP request and safely parse JSON or return an error message."""
    try:
        if method.upper() == "GET":
            response = requests.get(url, headers=headers, params=params, timeout=15)
        elif method.upper() == "POST":
            response = requests.post(url, headers=headers, data=data, timeout=15)
        else:
            response = requests.request(method, url, headers=headers, data=data, params=params, timeout=15)
    except requests.exceptions.Timeout as err:
        raise RuntimeError(f"{error_context} timed out while contacting GitHub.") from err
    except requests.exceptions.RequestException as err:
        raise RuntimeError(f"{error_context} failed due to a network error: {err}") from err

    raw_text = str(getattr(response, "text", "") or "").strip()
    try:
        parsed = response.json()
    except ValueError:
        parsed = None
    return response.status_code, parsed, raw_text


def request_device_code(client_id: str, scope: str = "repo read:user read:org") -> dict:
    """Start GitHub OAuth Device Flow and return verification URL and user code."""
    client_id = client_id.strip()
    if not client_id:
        raise ValueError("GitHub OAuth Client ID is required.")

    status, data, raw_text = _github_request_json(
        "POST",
        GITHUB_DEVICE_CODE_URL,
        headers={"Accept": "application/json"},
        data={"client_id": client_id, "scope": scope},
        error_context="GitHub Device Flow request",
    )
    if status != 200:
        detail = ""
        if isinstance(data, dict):
            detail = data.get("error_description") or data.get("message") or data.get("error") or ""
        detail = detail or raw_text
        msg = f"GitHub Device Flow request failed ({status})"
        raise RuntimeError(f"{msg}: {detail}" if detail else msg)

    if not isinstance(data, dict):
        raise RuntimeError("GitHub Device Flow returned an invalid response.")
    if "error" in data:
        raise RuntimeError(data.get("error_description") or data["error"])
    return data


def poll_device_token(client_id: str, device_code: str) -> dict:
    """
    Poll GitHub once for an OAuth access token.
    Returns {'status': 'authorized', 'access_token': ...} or {'status': 'pending'|'slow_down'|'error', ...}.
    """
    if not client_id.strip() or not device_code.strip():
        return {"status": "error", "message": "Client ID and device code are required."}

    try:
        status, data, _ = _github_request_json(
            "POST",
            GITHUB_ACCESS_TOKEN_URL,
            headers={"Accept": "application/json"},
            data={
                "client_id": client_id.strip(),
                "device_code": device_code.strip(),
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            },
            error_context="GitHub OAuth token poll",
        )
    except RuntimeError as err:
        return {"status": "error", "message": str(err)}

    if status != 200:
        return {"status": "error", "message": f"GitHub returned HTTP {status}."}
    if not isinstance(data, dict):
        return {"status": "error", "message": "GitHub returned an invalid JSON response."}
    if "access_token" in data:
        return {
            "status": "authorized",
            "access_token": data["access_token"],
            "token_type": data.get("token_type", "bearer"),
            "scope": data.get("scope", ""),
        }

    err = data.get("error", "unknown_error")
    if err in {"authorization_pending", "slow_down"}:
        return {"status": err, "message": data.get("error_description", "Waiting for GitHub authorization.")}
    return {"status": "error", "message": data.get("error_description") or err}


def get_authenticated_user(token: str) -> dict:
    """Fetch the authenticated GitHub user profile."""
    status, data, _ = _github_request_json(
        "GET",
        f"{GITHUB_API_BASE}/user",
        headers=build_github_headers(token),
        error_context="GitHub authentication check",
    )
    if status != 200 or not isinstance(data, dict):
        raise RuntimeError(f"GitHub authentication check failed (HTTP {status}).")
    return {
        "login": data.get("login"),
        "name": data.get("name"),
        "avatar_url": data.get("avatar_url"),
    }


def list_user_repos(token: str, per_page: int = 100, max_pages: int = 5) -> list[dict]:
    """List public, private, and organization/internal repositories accessible to the user."""
    repos: list[dict] = []
    seen: set[str] = set()
    page_size = max(1, min(per_page, 100))

    for page in range(1, max_pages + 1):
        status, batch, _ = _github_request_json(
            "GET",
            f"{GITHUB_API_BASE}/user/repos",
            headers=build_github_headers(token),
            params={
                "visibility": "all",
                "affiliation": "owner,collaborator,organization_member",
                "sort": "updated",
                "per_page": page_size,
                "page": page,
            },
            error_context="Repository sync",
        )
        if status != 200:
            raise RuntimeError(f"Failed to list repositories (HTTP {status}).")
        if not isinstance(batch, list) or not batch:
            break
        _append_repo_batch(batch, repos, seen)
        if len(batch) < page_size:
            break
    return repos


def _append_repo_batch(batch: list, repos: list[dict], seen: set[str]) -> None:
    """Append deduplicated repository summaries from one GitHub API page."""
    for item in batch:
        if not isinstance(item, dict):
            continue
        full_name = item.get("full_name")
        if not full_name or full_name in seen:
            continue
        seen.add(full_name)
        visibility = item.get("visibility") or ("private" if item.get("private") else "public")
        repos.append(
            {
                "full_name": full_name,
                "private": bool(item.get("private", False)),
                "visibility": visibility,
                "language": item.get("language") or "Unknown",
                "updated_at": item.get("updated_at"),
            }
        )


def authenticate_and_sync_account(
    token: str,
    auth_method: str = "github_oauth",
) -> dict:
    """Verify a GitHub token, fetch user + all accessible repos, and build a session payload."""
    clean_token = token.strip()
    if not clean_token:
        raise ValueError("GitHub access token is required.")
    user = get_authenticated_user(clean_token)
    repos = list_user_repos(clean_token)
    return {
        "signed_in": True,
        "user": user,
        "repos": repos,
        "session_payload": {
            "access_token": clean_token,
            "user": user,
            "auth_method": auth_method,
        },
    }


@contextmanager
def cloned_github_repo(owner: str, repo: str, token: str | None = None) -> Iterator[str]:
    """
    Shallow-clone a GitHub repository (read-only audit target) into a temporary directory
    and delete it automatically when done.
    """
    owner_clean, repo_clean = validate_repo_parts(owner, repo)
    repo_url = f"https://github.com/{owner_clean}/{repo_clean}.git"

    with tempfile.TemporaryDirectory(prefix="repolens_") as tmp_dir:
        cmd = ["git", "clone", "--depth", "1", "--quiet"]
        secret_b64 = ""
        if token and token.strip():
            raw_creds = f"x-access-token:{token.strip()}".encode("utf-8")
            secret_b64 = base64.b64encode(raw_creds).decode("ascii")
            cmd.extend(
                [
                    "-c",
                    f"http.https://github.com/.extraheader=AUTHORIZATION: basic {secret_b64}",
                ]
            )
        cmd.extend([repo_url, tmp_dir])

        env = os.environ.copy()
        env["GIT_TERMINAL_PROMPT"] = "0"

        try:
            proc = subprocess.run(
                cmd,
                env=env,
                capture_output=True,
                text=True,
                timeout=90,
                check=False,
            )
        except FileNotFoundError as err:
            raise RuntimeError("`git` is not installed or not on PATH.") from err
        except subprocess.TimeoutExpired as err:
            raise RuntimeError(f"Cloning {owner_clean}/{repo_clean} timed out after 90s.") from err
        except OSError as err:
            raise RuntimeError(f"Could not start git to clone {owner_clean}/{repo_clean}: {err}") from err
        if proc.returncode != 0:
            err_msg = (proc.stderr or proc.stdout or "git clone failed").strip()
            if token and token.strip():
                err_msg = err_msg.replace(token.strip(), "[REDACTED]")
            if secret_b64:
                err_msg = err_msg.replace(secret_b64, "[REDACTED]")
            raise RuntimeError(f"Could not clone {owner_clean}/{repo_clean}: {err_msg}")

        yield tmp_dir
