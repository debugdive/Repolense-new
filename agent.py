import asyncio
import json
import os
import sys
from pathlib import Path
import requests

try:
    from mcp import Client, StdioServerParameters
    HAS_MCP_CLIENT = True
except ImportError:
    Client = None
    StdioServerParameters = None
    HAS_MCP_CLIENT = False

from analyzer import analyze_repository
from code_scanner import locate_error_context, scan_codebase
from github_oauth import cloned_github_repo
from llm import (
    MODEL as DEFAULT_MODEL,
    OLLAMA_GENERATE_URL,
    generate_insight,
    suggest_error_checks,
    summarize_audit_checks,
)


AVAILABLE_TOOLS = {
    "repository": (
        "Basic repository information such as "
        "stars, forks, language and last update."
    ),
    "issues": (
        "GitHub issues for analyzing issue backlog "
        "and stale issues."
    ),
    "pull_requests": (
        "Pull requests for analyzing PR activity "
        "and contributor activity."
    ),
    "commits": (
        "Recent commits for analyzing development "
        "activity and contributors."
    ),
}


def extract_tool_result(result):
    """Extract structured or text data returned by an MCP tool."""
    structured = getattr(result, "structured_content", None)
    if structured is not None:
        if isinstance(structured, dict) and "result" in structured:
            return structured["result"]
        return structured

    content = getattr(result, "content", None)
    if not content:
        return None

    text_items = [item.text for item in content if hasattr(item, "text")]
    if not text_items:
        return None

    parsed_items = []
    for text in text_items:
        try:
            parsed_items.append(json.loads(text))
        except json.JSONDecodeError:
            parsed_items.append(text)

    if len(parsed_items) == 1:
        return parsed_items[0]
    return parsed_items


def fallback_tool_selection(question: str) -> list[str]:
    """Select MCP tools using deterministic keyword rules when Ollama is unavailable."""
    question_lower = question.lower()
    selected = set()

    if any(w in question_lower for w in ["repository", "repo", "stars", "forks", "language", "updated", "overview"]):
        selected.add("repository")
    if any(w in question_lower for w in ["issue", "issues", "backlog", "stale", "bug", "bugs"]):
        selected.add("issues")
    if any(w in question_lower for w in ["pull request", "pull requests", "pr", "prs", "merge"]):
        selected.add("pull_requests")
    if any(w in question_lower for w in ["commit", "commits", "development", "activity", "recent"]):
        selected.add("commits")
    if any(w in question_lower for w in ["investigate", "concern", "concerns", "health", "maintained", "maintenance", "problem", "problems", "risk", "risks"]):
        selected.update(AVAILABLE_TOOLS.keys())

    if not selected:
        selected.update(AVAILABLE_TOOLS.keys())

    return [tool for tool in AVAILABLE_TOOLS if tool in selected]


def select_tools(question: str, model: str | None = None) -> list[str]:
    """Ask local Ollama which MCP tools are necessary for the user's question."""
    tool_descriptions = json.dumps(AVAILABLE_TOOLS, indent=2)
    prompt = f"""
You are the planning component of RepoLens.

User question:
{question}

Available MCP tools:
{tool_descriptions}

Choose only the tools necessary to answer the question.

Return ONLY the exact tool names,
separated by commas.

Possible names:
repository
issues
pull_requests
commits

Do not explain your answer.
"""

    try:
        response = requests.post(
            OLLAMA_GENERATE_URL,
            json={
                "model": (model or DEFAULT_MODEL).strip() or DEFAULT_MODEL,
                "prompt": prompt,
                "stream": False,
                "think": False,
                "options": {
                    "temperature": 0,
                    "num_predict": 30,
                },
            },
            timeout=30,
        )
        if response.status_code != 200:
            return fallback_tool_selection(question)

        raw_answer = response.json().get("response", "").strip().lower()
        selected = [name for name in AVAILABLE_TOOLS if name in raw_answer]
        return selected or fallback_tool_selection(question)
    except Exception:
        return fallback_tool_selection(question)


def _fetch_direct_tool_data(
    owner: str,
    repo: str,
    selected_tools: list[str],
    token: str,
) -> dict[str, object]:
    """Call server tool helpers directly when the optional MCP SDK is not installed."""
    import server as local_server

    direct_map = {
        "repository": lambda: local_server.get_repository(owner, repo, token=token),
        "issues": lambda: local_server.get_issues(owner, repo, state="open", token=token),
        "pull_requests": lambda: local_server.get_pull_requests(owner, repo, state="open", token=token),
        "commits": lambda: local_server.get_commits(owner, repo, token=token),
    }
    return {
        key: fn()
        for key, fn in direct_map.items()
        if key in selected_tools
    }


async def _fetch_mcp_tool_data(
    server_params: StdioServerParameters,
    tool_calls: dict[str, tuple[str, dict]],
    selected_tools: list[str],
) -> dict[str, object]:
    """Run selected GitHub tools over the MCP stdio client with error wrapping."""
    results: dict[str, object] = {}
    selected_items = [(key, tool_calls[key]) for key in selected_tools if key in tool_calls]
    try:
        async with Client(server_params) as client:
            for key, (tool_name, args) in selected_items:
                result = await client.call_tool(tool_name, args)
                results[key] = extract_tool_result(result)
    except Exception as err:
        raise RuntimeError(f"MCP tool execution failed: {err}") from err
    return results


async def get_repository_data(
    owner: str,
    repo: str,
    selected_tools: list[str],
    token: str = "",
):
    """Connect to the MCP server and call only the selected GitHub tools."""
    if not HAS_MCP_CLIENT:
        results = _fetch_direct_tool_data(owner, repo, selected_tools, token)
        return (
            results.get("repository", {}),
            results.get("issues", []),
            results.get("pull_requests", []),
            results.get("commits", []),
        )

    server_env = None
    if token and token.strip():
        server_env = os.environ.copy()
        server_env["GITHUB_TOKEN"] = token.strip()

    server_path = str(Path(__file__).resolve().parent / "server.py")
    server_params = StdioServerParameters(
        command=sys.executable,
        args=[server_path],
        env=server_env,
    )

    tool_calls = {
        "repository": ("get_repository", {"owner": owner, "repo": repo}),
        "issues": ("get_issues", {"owner": owner, "repo": repo, "state": "open"}),
        "pull_requests": ("get_pull_requests", {"owner": owner, "repo": repo, "state": "open"}),
        "commits": ("get_commits", {"owner": owner, "repo": repo}),
    }

    results = await _fetch_mcp_tool_data(server_params, tool_calls, selected_tools)
    return (
        results.get("repository", {}),
        results.get("issues", []),
        results.get("pull_requests", []),
        results.get("commits", []),
    )


async def analyze_with_agent(
    owner: str,
    repo: str,
    question: str,
    token: str = "",
    model: str | None = None,
) -> dict:
    """Run the MCP GitHub activity investigation workflow."""
    selected_tools = select_tools(question, model=model)
    repo_data, issues, pull_requests, commits = await get_repository_data(
        owner,
        repo,
        selected_tools,
        token=token,
    )
    analysis = analyze_repository(
        repo_data,
        issues,
        pull_requests,
        commits,
        retrieved_tools=selected_tools,
    )
    answer = generate_insight(analysis, question, model=model)
    return {
        "selected_tools": selected_tools,
        "analysis": analysis,
        "answer": answer,
    }


def investigate_local_error(
    folder_path: str,
    error_text: str,
    question: str = "",
    model: str | None = None,
) -> dict:
    """
    Inspect a local project folder (read-only) for an error/traceback and suggest
    verification checks using static analysis + local Ollama.
    """
    context = locate_error_context(folder_path, error_text=error_text, question=question)
    project_name = Path(folder_path).resolve().name or folder_path
    advice = suggest_error_checks(
        project_name=project_name,
        error_text=error_text,
        question=question,
        snippets=context["snippets"],
        static_findings=context["findings"],
        model=model,
    )
    return {
        "folder": str(Path(folder_path).resolve()),
        "files_inspected": context["files_inspected"],
        "snippets": context["snippets"],
        "static_findings": context["findings"],
        "advice": advice,
    }


def audit_local_folder(
    folder_path: str,
    focus_question: str = "",
    model: str | None = None,
) -> dict:
    """Run a full read-only code & security check audit on a local folder."""
    scan_result = scan_codebase(folder_path)
    ai_summary = summarize_audit_checks(
        scan_result,
        focus_question=focus_question,
        model=model,
    )
    return {
        "target": str(Path(folder_path).resolve()),
        "source": "local",
        "scan": scan_result,
        "ai_summary": ai_summary,
    }


def audit_github_repo(
    owner: str,
    repo: str,
    token: str = "",
    focus_question: str = "",
    model: str | None = None,
) -> dict:
    """
    Shallow-clone a GitHub repository (using OAuth/PAT token if provided),
    run a read-only code & security audit, and delete the temporary clone.
    """
    with cloned_github_repo(owner, repo, token=token) as temp_dir:
        scan_result = scan_codebase(temp_dir)
        ai_summary = summarize_audit_checks(
            scan_result,
            focus_question=focus_question,
            model=model,
        )
    return {
        "target": f"{owner}/{repo}",
        "source": "github",
        "scan": scan_result,
        "ai_summary": ai_summary,
    }


def format_audit_markdown(audit_result: dict) -> str:
    """Render an audit result dictionary as a downloadable Markdown checklist."""
    scan = audit_result["scan"]
    summary = scan["summary"]
    by_cat = summary["by_category"]
    lines = [
        f"# RepoLens Read-Only Audit: {audit_result['target']}",
        "",
        f"- **Source:** {audit_result['source']}",
        f"- **Files scanned:** {scan['files_scanned']}",
        f"- **Total checks flagged:** {summary['total_findings']}",
        f"- **Breakdown:** Errors ({by_cat.get('Error', 0)}), "
        f"Missing Values ({by_cat.get('Missing Value', 0)}), "
        f"Ambiguity ({by_cat.get('Ambiguity', 0)}), "
        f"Security ({by_cat.get('Security', 0)})",
        "",
        "## AI Priority Summary",
        audit_result["ai_summary"],
        "",
        "## Detailed Check Suggestions",
    ]
    for item in scan["findings"]:
        lines.append(
            f"- [ ] **[{item['severity']} | {item['category']}] `{item['file']}:{item['line']}` — {item['title']}**\n"
            f"  - *Detail:* {item['detail']}\n"
            f"  - *Suggested check:* {item['suggested_check']}"
        )
    if not scan["findings"]:
        lines.append("- No static issues flagged.")
    return "\n".join(lines)


if __name__ == "__main__":
    result = asyncio.run(
        analyze_with_agent(
            "microsoft",
            "vscode",
            "Investigate potential engineering concerns.",
        )
    )
    print("\nSelected MCP tools:")
    for tool in result["selected_tools"]:
        print(f"- {tool}")
    print("\n" + result["answer"])
