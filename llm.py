import json
import os
import requests


OLLAMA_BASE_URL = os.getenv("OLLAMA_URL", "http://localhost:11434").rstrip("/")
OLLAMA_GENERATE_URL = f"{OLLAMA_BASE_URL}/api/generate"
OLLAMA_TAGS_URL = f"{OLLAMA_BASE_URL}/api/tags"
MODEL = os.getenv("OLLAMA_MODEL", "qwen3:1.7b")


def list_local_models(timeout: int = 1) -> list[str]:
    """Return locally installed Ollama model names, or an empty list if unavailable."""
    return check_ollama_status(timeout=timeout).get("models", [])


def check_ollama_status(timeout: int = 1) -> dict:
    """Check whether the local Ollama server is reachable and list available models."""
    try:
        resp = requests.get(OLLAMA_TAGS_URL, timeout=timeout)
        if resp.status_code != 200:
            return {"running": False, "models": []}
        models = [m.get("name") for m in resp.json().get("models", []) if m.get("name")]
        return {"running": True, "models": models}
    except Exception:
        return {"running": False, "models": []}


def _generate_with_ollama(
    prompt: str,
    model: str | None = None,
    temperature: float = 0.2,
    num_predict: int = 220,
    timeout: int = 60,
) -> tuple[bool, str]:
    """Send a single generation prompt to local Ollama and return (ok, text_or_error)."""
    chosen_model = (model or MODEL).strip() or MODEL
    try:
        response = requests.post(
            OLLAMA_GENERATE_URL,
            json={
                "model": chosen_model,
                "prompt": prompt,
                "stream": False,
                "think": False,
                "options": {
                    "temperature": temperature,
                    "num_predict": num_predict,
                },
            },
            timeout=timeout,
        )
        if response.status_code != 200:
            return False, f"Ollama error: {response.text}"

        answer = response.json().get("response", "").strip()
        if not answer:
            return False, "Ollama returned an empty response."
        return True, answer

    except requests.exceptions.ConnectionError:
        return False, "Could not connect to Ollama. Make sure Ollama is running locally."
    except requests.exceptions.Timeout:
        return False, "Local Ollama model timed out."
    except Exception as error:
        return False, f"LLM error: {error}"


def generate_insight(analysis: dict, question: str, model: str | None = None) -> str:
    """Generate a short repository investigation using local Ollama."""
    compact_analysis = {
        "repository": analysis.get("repository"),
        "retrieved_tools": analysis.get("retrieved_tools"),
        "metrics": analysis.get("metrics", {}),
        "signals": analysis.get("signals", {}),
        "investigation_signals": analysis.get("investigation_signals", []),
    }

    prompt = f"""
You are RepoLens, a software repository investigator.

Repository evidence:
{json.dumps(compact_analysis)}

Question:
{question}

Strict evidence rules:
- Potential concerns MUST be supported by the provided evidence.
- If a metric or signal says "Not retrieved", state that it was not retrieved instead of claiming zero.
- If stale_issues is 0 or stale_issue_ratio_percent is 0, NEVER say that stale issues are a concern.
- Never infer code quality problems from contributor concentration or commit timing alone.
- If the evidence does not support a concern, say:
  "No major concern detected from the retrieved sample."

Give ONLY this format:

CONCERN:
<one potential concern>

EVIDENCE:
- <fact>
- <fact>

NEXT:
<one investigation to perform>

Do not invent facts.
Keep the answer under 80 words.
"""

    ok, result = _generate_with_ollama(prompt, model=model, temperature=0.2, num_predict=220)
    if ok:
        return result

    if "empty response" in result.lower():
        return (
            "CONCERN:\n"
            "No AI-generated concern was returned.\n\n"
            "EVIDENCE:\n"
            "- Repository analysis completed.\n"
            "- Engineering signals were calculated.\n\n"
            "NEXT:\n"
            "Inspect the repository signals manually."
        )
    return result


def _fallback_error_checks(error_text: str, snippets: list[dict], static_findings: list[dict], reason: str) -> str:
    """Build deterministic read-only check advice when Ollama is unavailable."""
    lines = [f"*(Local Ollama unavailable: {reason}. Showing deterministic check suggestions.)*\n"]
    lines.append("**LIKELY CAUSE:**")
    first_error_line = next((ln.strip() for ln in error_text.splitlines() if ln.strip()), "Review the pasted error details.")
    lines.append(f"- Inspect `{first_error_line[:160]}` against the referenced files below.")
    lines.append("\n**CHECKS TO PERFORM:**")

    if static_findings:
        for idx, item in enumerate(static_findings[:5], start=1):
            lines.append(
                f"{idx}. **{item['file']}:{item['line']}** ({item['category']} / {item['severity']}) — "
                f"{item['title']}. {item['suggested_check']}"
            )
    elif snippets:
        for idx, snip in enumerate(snippets[:3], start=1):
            loc = f":{snip['line']}" if snip.get("line") else ""
            lines.append(
                f"{idx}. Check **{snip['file']}{loc}** for null/missing values, input types, and exception handling."
            )
    else:
        lines.append("1. Verify the failing file path, function arguments, and environment variables in the project folder.")

    return "\n".join(lines)


def suggest_error_checks(
    project_name: str,
    error_text: str,
    question: str,
    snippets: list[dict],
    static_findings: list[dict],
    model: str | None = None,
) -> str:
    """
    Use local Ollama in strictly read-only mode to explain an error and suggest
    verification checks (without rewriting user code).
    """
    compact_snippets = [
        {
            "file": s["file"],
            "line": s.get("line"),
            "code": s.get("code", "")[:1600],
        }
        for s in snippets[:3]
    ]
    compact_findings = [
        {
            "category": f["category"],
            "severity": f["severity"],
            "file": f["file"],
            "line": f["line"],
            "title": f["title"],
            "suggested_check": f["suggested_check"],
        }
        for f in static_findings[:8]
    ]

    prompt = f"""
You are RepoLens, a strictly read-only code check advisor.
Do NOT rewrite whole functions or tell the user you edited files.
Instead, explain the likely cause and suggest concrete checks the developer should verify.

Project: {project_name}
Error / Traceback:
{error_text[:1500]}

Developer Question:
{question or "What should I check to solve this error?"}

Relevant Code Snippets:
{json.dumps(compact_snippets)}

Static Scanner Findings:
{json.dumps(compact_findings)}

Respond in this exact concise format (under 140 words):

LIKELY CAUSE:
<1-2 sentences grounded only in the error and snippets>

CHECKS TO PERFORM:
- <file:line — specific check>
- <file:line — specific check>
- <optional security or missing-value check>
"""

    ok, result = _generate_with_ollama(prompt, model=model, temperature=0.1, num_predict=260)
    if ok:
        return result
    return _fallback_error_checks(error_text, snippets, static_findings, result)


def _fallback_audit_summary(scan_result: dict, reason: str) -> str:
    """Deterministic fallback summary for full-repo code and security audits."""
    summary = scan_result.get("summary", {})
    by_cat = summary.get("by_category", {})
    findings = scan_result.get("findings", [])

    lines = [
        f"*(Local Ollama unavailable: {reason}. Showing deterministic audit summary.)*\n",
        f"Scanned **{scan_result.get('files_scanned', 0)}** files and found "
        f"**{summary.get('total_findings', 0)}** checks "
        f"(Errors: {by_cat.get('Error', 0)}, Missing Values: {by_cat.get('Missing Value', 0)}, "
        f"Ambiguity: {by_cat.get('Ambiguity', 0)}, Security: {by_cat.get('Security', 0)}).",
    ]
    if findings:
        lines.append("\n**Top Priority Checks:**")
        for item in findings[:5]:
            lines.append(
                f"- **{item['file']}:{item['line']}** [{item['severity']} {item['category']}]: "
                f"{item['suggested_check']}"
            )
    else:
        lines.append("\nNo static error, missing-value, ambiguity, or security flags detected.")
    return "\n".join(lines)


def summarize_audit_checks(
    scan_result: dict,
    focus_question: str = "",
    model: str | None = None,
) -> str:
    """Summarize prioritized read-only audit checks using local Ollama."""
    top_findings = [
        {
            "category": f["category"],
            "severity": f["severity"],
            "file": f["file"],
            "line": f["line"],
            "title": f["title"],
            "suggested_check": f["suggested_check"],
        }
        for f in scan_result.get("findings", [])[:15]
    ]

    prompt = f"""
You are RepoLens, a read-only code and security reviewer.
Do NOT invent files or findings not listed below, and do NOT rewrite code.

Audit Summary:
{json.dumps(scan_result.get("summary", {}))}

Top Static Findings:
{json.dumps(top_findings)}

Focus Question:
{focus_question or "Which checks should the developer prioritize first?"}

Give a concise, grounded response (under 140 words) with:
PRIORITY RISKS:
- <file:line — why it matters>
RECOMMENDED NEXT CHECKS:
- <actionable check>
"""

    ok, result = _generate_with_ollama(prompt, model=model, temperature=0.1, num_predict=260)
    if ok:
        return result
    return _fallback_audit_summary(scan_result, result)


if __name__ == "__main__":
    print("RepoLens LLM module loaded successfully.")
