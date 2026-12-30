"""DEN-166 BDD contract & guardrail tests: visibility-based free CI runner selection."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"
FEATURE_PATH = REPO_ROOT / "tests" / "features" / "ci_runner_by_repository_visibility.feature"

PUBLIC_RUNNER = "ubuntu-latest"
PRIVATE_RUNNER = ["self-hosted", "linux", "copur-free"]


def _eval_gha_atom(atom: str, ctx: dict[str, Any]) -> Any:
    token = atom.strip()
    if token == "github.event.repository.private":
        return ctx.get("repository_private")
    if token == "true":
        return True
    if token == "false":
        return False
    if token == "null":
        return None
    if token.startswith("vars."):
        return (ctx.get("vars") or {}).get(token[len("vars.") :])
    if len(token) >= 2 and token.startswith("'") and token.endswith("'"):
        return token[1:-1].replace("''", "'")
    if token.startswith("fromJSON(") and token.endswith(")"):
        inner = token[len("fromJSON(") : -1].strip()
        if len(inner) >= 2 and inner.startswith("'") and inner.endswith("'"):
            return json.loads(inner[1:-1].replace("''", "'"))
    raise AssertionError(f"Unsupported GitHub Actions expression atom: {token!r}")


def _is_gha_truthy(value: Any) -> bool:
    return value not in (None, False, 0, "")


def evaluate_runs_on(raw_value: Any, ctx: dict[str, Any]) -> Any:
    """Evaluate a GitHub Actions runs-on YAML value under the given visibility context."""
    if not isinstance(raw_value, str):
        return raw_value
    stripped = raw_value.strip()
    if not (stripped.startswith("${{") and stripped.endswith("}}")):
        return raw_value
    expr = stripped[3:-2].strip()
    last_val: Any = None
    for or_branch in expr.split("||"):
        branch_val: Any = True
        for and_term in or_branch.split("&&"):
            branch_val = _eval_gha_atom(and_term, ctx)
            if not _is_gha_truthy(branch_val):
                break
        last_val = branch_val
        if _is_gha_truthy(branch_val):
            return branch_val
    return last_val


def is_paid_or_disallowed_runner(resolved: Any, visibility: str) -> bool:
    labels = (
        [str(item).lower() for item in resolved]
        if isinstance(resolved, list)
        else [str(resolved or "").lower()]
    )
    if not labels or any(not label for label in labels):
        return True
    for label in labels:
        if (
            label.startswith("macos")
            or label.startswith("windows")
            or re.match(r"^ubuntu-[0-9.]+-arm", label)
            or "-cores" in label
            or any(tier in label for tier in ("large", "xlarge", "2xlarge", "gpu"))
        ):
            return True
    if visibility == "public":
        return labels != [PUBLIC_RUNNER]
    return PUBLIC_RUNNER in labels or "copur-free" not in labels


def _load_ci_workflow() -> tuple[str, dict[str, Any]]:
    raw = CI_WORKFLOW_PATH.read_text(encoding="utf-8")
    parsed = yaml.safe_load(raw)
    assert isinstance(parsed, dict), "ci.yml must parse to a YAML mapping"
    return raw, parsed


def test_gherkin_feature_exists_and_specifies_all_three_scenarios() -> None:
    assert FEATURE_PATH.is_file(), f"Missing Gherkin feature: {FEATURE_PATH}"
    feature_text = FEATURE_PATH.read_text(encoding="utf-8")
    for marker in (
        "@DEN-166",
        "Scenario: Public repository routes the CI job to free ubuntu-latest",
        "Scenario: Private repository restores the free self-hosted runner without changing variables",
        "Scenario: Existing quality gates are preserved and no hard-coded self-hosted runner remains",
    ):
        assert marker in feature_text


def test_public_repository_routes_ci_job_to_free_ubuntu_latest() -> None:
    _, parsed = _load_ci_workflow()
    jobs = parsed.get("jobs") or {}
    assert list(jobs.keys()) == ["verify"]
    runs_on = jobs["verify"]["runs-on"]

    resolved_public = evaluate_runs_on(runs_on, {"repository_private": False})
    assert resolved_public == PUBLIC_RUNNER
    assert not is_paid_or_disallowed_runner(resolved_public, "public")

    # Fail-safe isolation: missing repository metadata must not expose self-hosted runners
    resolved_missing = evaluate_runs_on(runs_on, {})
    assert resolved_missing == PUBLIC_RUNNER


def test_private_repository_restores_free_self_hosted_runner_without_vars() -> None:
    raw, parsed = _load_ci_workflow()
    jobs = parsed.get("jobs") or {}
    assert list(jobs.keys()) == ["verify"]
    runs_on = jobs["verify"]["runs-on"]

    resolved_private = evaluate_runs_on(runs_on, {"repository_private": True})
    assert resolved_private == PRIVATE_RUNNER
    assert not is_paid_or_disallowed_runner(resolved_private, "private")
    assert "vars.CI_RUNNER" not in raw


def test_no_hardcoded_self_hosted_runner_remains_and_gates_are_intact() -> None:
    raw, parsed = _load_ci_workflow()
    jobs = parsed.get("jobs") or {}
    assert len(jobs) == 1

    for job_id, job in jobs.items():
        runs_on = job.get("runs-on")
        assert isinstance(runs_on, str), f"ci.yml job {job_id!r} uses static list runs-on: {runs_on!r}"
        stripped = runs_on.strip()
        assert stripped.startswith("${{") and stripped.endswith("}}"), (
            f"ci.yml job {job_id!r} uses hard-coded runs-on literal: {runs_on!r}"
        )
        assert "github.event.repository.private" in stripped

    for required_snippet in (
        "name: Lint, Contracts, Pytest (>85%) & Gitleaks",
        "contents: read",
        "actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
        "uv lock --check",
        "uv run --frozen ruff check src tests",
        "uv run --frozen pytest -v",
        "gitleaks detect --source . --redact",
    ):
        assert required_snippet in raw
