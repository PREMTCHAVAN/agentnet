"""Independent checker for AgentNet task outputs.

Always verifies submitted work against the original raw CSV stored on the
root 'clean' task in SQLite — never trusting an agent's intermediate claims.
"""

import re
from typing import Any

from app import workers


def _extract_amounts(text: str) -> list[float]:
    """Pull numeric dollar-like values (e.g. $1,450.49 or 1450.49) from report text."""
    matches = re.findall(r"\$?\d{1,3}(?:,\d{3})*(?:\.\d{1,2})|\$?\d+\.\d{1,2}", text)
    values: list[float] = []
    for raw in matches:
        try:
            values.append(round(float(raw.replace("$", "").replace(",", "")), 2))
        except ValueError:
            continue
    return values


def _rows_core(rows: list[dict[str, Any]]) -> list[tuple[str, str, str, float]]:
    core: list[tuple[str, str, str, float]] = []
    for row in rows:
        core.append(
            (
                str(row.get("date", "")),
                str(row.get("vendor", "")),
                str(row.get("category", "")),
                round(float(row.get("amount", -1)), 2),
            )
        )
    return core


def verify_stage_output(
    stage: str,
    original_csv: str,
    output: dict[str, Any] | None,
) -> tuple[bool, str]:
    """Return (passed, reason) after independently recomputing from original_csv."""
    if not isinstance(output, dict):
        return False, "Output must be a JSON object."

    try:
        expected_clean = workers.clean_expenses(original_csv)
    except ValueError as exc:
        return False, f"Original CSV could not be parsed for verification: {exc}"

    if stage == "clean":
        submitted_rows = output.get("cleaned_rows")
        submitted_summary = output.get("summary")
        if not isinstance(submitted_rows, list) or not isinstance(submitted_summary, dict):
            return False, "Missing cleaned_rows list or summary dict."

        try:
            actual_core = _rows_core(submitted_rows)
        except (TypeError, ValueError):
            return False, "One or more cleaned rows have an invalid amount."

        expected_core = _rows_core(expected_clean["cleaned_rows"])
        if actual_core != expected_core:
            return (
                False,
                f"Cleaned rows mismatch original CSV rules (got {len(actual_core)} rows, expected {len(expected_core)}).",
            )
        if submitted_summary != expected_clean["summary"]:
            return (
                False,
                f"Summary mismatch (got {submitted_summary}, expected {expected_clean['summary']}).",
            )
        if output.get("dropped_rows") != expected_clean["dropped_rows"]:
            return False, "Dropped rows or reasons do not match original CSV rules."
        if output.get("rules_applied") != expected_clean["rules_applied"]:
            return False, "rules_applied does not match the required cleaning rules."
        return True, "Independently verified cleaned rows, dropped rows, rules, and summary against original CSV."

    expected_analysis = workers.analyze_expenses(expected_clean["cleaned_rows"])

    if stage == "analyze":
        scalar_fields = ("row_count", "total_spend", "average_expense")
        for field in scalar_fields:
            if field not in output:
                return False, f"Missing analysis field '{field}'."
            try:
                if abs(float(output[field]) - float(expected_analysis[field])) > 0.01:
                    return (
                        False,
                        f"Analysis '{field}' mismatch (got {output[field]}, expected {expected_analysis[field]}).",
                    )
            except (TypeError, ValueError):
                return False, f"Analysis '{field}' is not numeric."

        if output.get("top_category") != expected_analysis["top_category"]:
            return (
                False,
                f"Top category mismatch (got {output.get('top_category')}, expected {expected_analysis['top_category']}).",
            )
        if output.get("spend_by_category") != expected_analysis["spend_by_category"]:
            return False, "Category spend breakdown does not match original CSV."
        if output.get("spend_by_date") != expected_analysis["spend_by_date"]:
            return False, "Date spend breakdown does not match original CSV."
        return True, "Independently verified analysis totals and breakdowns against original CSV."

    if stage == "report":
        report_text = output.get("report_text")
        if not isinstance(report_text, str) or len(report_text.strip()) < 20:
            return False, "Report text is missing or too short."

        expected_total = expected_analysis["total_spend"]
        found_amounts = _extract_amounts(report_text)
        if not any(abs(val - expected_total) <= 0.01 for val in found_amounts):
            return (
                False,
                f"Report text does not include the verified total spend (${expected_total:.2f}).",
            )

        top_cat_name = expected_analysis["top_category"]["name"].lower()
        if top_cat_name not in report_text.lower():
            return (
                False,
                f"Report text does not mention the verified top category '{top_cat_name}'.",
            )

        if "analysis" in output and isinstance(output["analysis"], dict):
            sub_ok, sub_reason = verify_stage_output("analyze", original_csv, output["analysis"])
            if not sub_ok:
                return False, f"Report attached invalid analysis: {sub_reason}"

        return True, "Independently verified report facts against original CSV."

    return False, f"Unsupported stage for verification: {stage}"
