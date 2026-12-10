from datetime import datetime, timezone


def unwrap(data):
    """Unwrap MCP result dictionaries when necessary."""
    if isinstance(data, dict) and "result" in data:
        return data["result"]
    return data


def calculate_contributor_concentration(contributors):
    """Calculate how concentrated recent activity is among contributors."""
    if not contributors:
        return {
            "unique_contributors": 0,
            "top_contributor_share": 0,
        }

    total_activity = sum(contributors.values())
    if total_activity == 0:
        return {
            "unique_contributors": len(contributors),
            "top_contributor_share": 0,
        }

    top_activity = max(contributors.values())
    top_share = round((top_activity / total_activity) * 100, 2)

    return {
        "unique_contributors": len(contributors),
        "top_contributor_share": top_share,
    }


def _classify_level(count: int, high_threshold: int, moderate_threshold: int, retrieved: bool) -> str:
    """Map an item count to a calibrated level while respecting unretrieved tools."""
    if not retrieved:
        return "Not retrieved"
    if count >= high_threshold:
        return "High"
    if count >= moderate_threshold:
        return "Moderate"
    if count > 0:
        return "Low"
    return "None detected"


def _extract_stale_issues(issues: list[dict]) -> list[dict]:
    """Identify open issues not updated in over 30 days."""
    stale_issues = []
    now = datetime.now(timezone.utc)
    for issue in issues:
        updated_at = issue.get("updated_at")
        if not updated_at:
            continue
        try:
            updated = datetime.fromisoformat(updated_at.replace("Z", "+00:00"))
        except Exception:
            continue
        age_days = (now - updated).days
        if age_days > 30:
            stale_issues.append(
                {
                    "number": issue.get("number"),
                    "title": issue.get("title"),
                    "age_days": age_days,
                }
            )
    return stale_issues


def _classify_development_activity(tool_set: set[str], total_commits: int, active_days: int) -> str:
    """Classify development activity from commit counts and active days."""
    if "commits" not in tool_set:
        return "Not retrieved"
    if total_commits == 0:
        return "Low"
    if active_days >= 15:
        return "High"
    if active_days >= 7:
        return "Moderate"
    return "Concentrated"


def _classify_contributor_concentration(tool_set: set[str], top_share: float) -> str:
    """Classify contributor concentration from the top contributor's activity share."""
    if "commits" not in tool_set and "pull_requests" not in tool_set:
        return "Not retrieved"
    if top_share >= 70:
        return "High"
    if top_share >= 40:
        return "Moderate"
    if top_share > 0:
        return "Distributed"
    return "Unknown"


def _classify_stale_level(tool_set: set[str], stale_issue_ratio: float) -> str:
    """Classify stale issue risk from the percentage of stale open issues."""
    if "issues" not in tool_set:
        return "Not retrieved"
    if stale_issue_ratio >= 30:
        return "High"
    if stale_issue_ratio >= 15:
        return "Moderate"
    return "Low"


def analyze_repository(repo_data, issues, pull_requests, commits, retrieved_tools=None):
    """
    Analyze GitHub repository metadata and generate deterministic
    engineering signals for RepoLens investigation.
    """
    repo_data = unwrap(repo_data)
    issues = unwrap(issues)
    pull_requests = unwrap(pull_requests)
    commits = unwrap(commits)

    tool_set = set(retrieved_tools) if retrieved_tools is not None else {
        "repository",
        "issues",
        "pull_requests",
        "commits",
    }

    if not isinstance(issues, list):
        issues = []
    if not isinstance(pull_requests, list):
        pull_requests = []
    if not isinstance(commits, list):
        commits = []

    issues = [i for i in issues if isinstance(i, dict) and "error" not in i]
    pull_requests = [pr for pr in pull_requests if isinstance(pr, dict) and "error" not in pr]
    commits = [c for c in commits if isinstance(c, dict) and "error" not in c]

    total_issues = len(issues)
    total_prs = len(pull_requests)
    total_commits = len(commits)

    # Contributor activity
    contributor_activity = {}
    for commit in commits:
        author = commit.get("author")
        if author:
            contributor_activity[author] = contributor_activity.get(author, 0) + 1

    for pr in pull_requests:
        user = pr.get("user")
        if user:
            contributor_activity[user] = contributor_activity.get(user, 0) + 1

    contributor_analysis = calculate_contributor_concentration(contributor_activity)

    # Stale issue analysis (> 30 days since last update)
    stale_issues = _extract_stale_issues(issues)

    stale_issue_ratio = round((len(stale_issues) / total_issues) * 100, 2) if total_issues > 0 else 0

    # Commit activity by date
    commit_activity = {}
    for commit in commits:
        date_value = commit.get("date")
        if date_value:
            date = date_value[:10]
            commit_activity[date] = commit_activity.get(date, 0) + 1

    active_days = len(commit_activity)

    # Development activity signal
    development_activity = _classify_development_activity(tool_set, total_commits, active_days)

    # Calibrated for GitHub per_page=30 samples
    issue_backlog = _classify_level(total_issues, high_threshold=25, moderate_threshold=10, retrieved="issues" in tool_set)
    pr_activity = _classify_level(total_prs, high_threshold=25, moderate_threshold=10, retrieved="pull_requests" in tool_set)

    issue_pr_ratio = (
        round(total_issues / total_prs, 2)
        if ("issues" in tool_set and "pull_requests" in tool_set and total_prs > 0)
        else None
    )

    top_contributor_share = contributor_analysis["top_contributor_share"]
    contributor_concentration = _classify_contributor_concentration(tool_set, top_contributor_share)
    stale_issue_level = _classify_stale_level(tool_set, stale_issue_ratio)

    investigation_signals = []
    if "issues" in tool_set and stale_issue_ratio >= 30:
        investigation_signals.append("Large proportion of retrieved issues are stale.")
    if issue_pr_ratio is not None and issue_pr_ratio >= 3:
        investigation_signals.append("Issue backlog is substantially larger than the PR backlog.")
    if contributor_concentration == "High":
        investigation_signals.append("Recent activity is highly concentrated among a small contributor group.")
    if development_activity == "Concentrated":
        investigation_signals.append("Recent commits are concentrated on relatively few days.")
    if not investigation_signals:
        investigation_signals.append("No major investigation signal detected from the retrieved sample.")

    has_repo = isinstance(repo_data, dict) and "error" not in repo_data and bool(repo_data)
    return {
        "repository": repo_data.get("name", "Unknown") if has_repo else "Not retrieved",
        "description": repo_data.get("description") if has_repo else None,
        "stars": repo_data.get("stars", 0) if has_repo else 0,
        "forks": repo_data.get("forks", 0) if has_repo else 0,
        "language": repo_data.get("language") if has_repo else "Not retrieved",
        "retrieved_tools": sorted(tool_set),
        "metrics": {
            "open_issues_retrieved": total_issues,
            "open_pull_requests_retrieved": total_prs,
            "recent_commits_retrieved": total_commits,
            "active_contributors": contributor_analysis["unique_contributors"],
            "top_contributor_share_percent": top_contributor_share,
            "stale_issues": len(stale_issues),
            "stale_issue_ratio_percent": stale_issue_ratio,
            "active_commit_days": active_days,
            "issue_pr_ratio": issue_pr_ratio,
        },
        "signals": {
            "development_activity": development_activity,
            "issue_backlog": issue_backlog,
            "pull_request_activity": pr_activity,
            "contributor_concentration": contributor_concentration,
            "stale_issue_level": stale_issue_level,
        },
        "investigation_signals": investigation_signals,
        "stale_issue_details": stale_issues[:10],
        "commit_activity": commit_activity,
        "contributor_activity": contributor_activity,
    }


if __name__ == "__main__":
    print("RepoLens Analyzer loaded successfully.")
