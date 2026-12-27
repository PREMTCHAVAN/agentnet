"""Deterministic workers for the 3-agent expense pipeline.

Pipeline stages:
1. clean   (Cleaner)  — applies clear, auditable cleaning rules to raw CSV text.
2. analyze (Analyst)  — calculates exact totals, averages, and category/date breakdowns.
3. report  (Reporter) — writes a short plain-English report (optional LLM via env key,
                        with a reliable template fallback that needs no key).

Cleaning Rules:
1. Trim whitespace around all fields.
2. Date must parse as YYYY-MM-DD (or YYYY/MM/DD, normalized to YYYY-MM-DD); else drop row.
3. Amount strips '$' and ',' and must be a finite number > 0 (rounded to 2 decimals); else drop row.
4. Category is lowercased ('uncategorized' if blank); vendor is title-cased ('Unknown' if blank).
5. Remove duplicates with the same (date, vendor, category, amount); keep first occurrence.
"""

import csv
import io
import json
import math
import os
import urllib.error
import urllib.request
from datetime import datetime
from typing import Any

STAGE_REQUIREMENTS: dict[str, tuple[str, str]] = {
    "clean": ("clean_csv", "read_raw_data"),
    "analyze": ("compute_stats", "read_clean_data"),
    "report": ("write_summary", "read_analysis"),
}

CLEANING_RULES = [
    "Trim whitespace around all fields.",
    "Accept dates as YYYY-MM-DD or YYYY/MM/DD (normalized to YYYY-MM-DD); drop missing or invalid dates.",
    "Strip '$' and ',' from amounts; drop missing, non-numeric, or <= 0 amounts.",
    "Lowercase category (default 'uncategorized'); title-case vendor (default 'Unknown').",
    "Drop duplicate rows matching (date, vendor, category, amount), keeping the first occurrence.",
]

REQUIRED_CSV_COLUMNS = {"date", "vendor", "category", "amount"}


def _parse_date(raw: str) -> str | None:
    text = raw.strip().replace("/", "-")
    if not text:
        return None
    try:
        parsed = datetime.strptime(text, "%Y-%m-%d")
        return parsed.strftime("%Y-%m-%d")
    except ValueError:
        return None


def _parse_amount(raw: str) -> float | None:
    text = raw.strip().replace("$", "").replace(",", "")
    if not text:
        return None
    try:
        value = float(text)
    except ValueError:
        return None
    if not math.isfinite(value) or value <= 0:
        return None
    return round(value, 2)


def clean_expenses(csv_text: str) -> dict[str, Any]:
    """Clean raw expense CSV text and record every dropped row with a reason."""
    if not csv_text or not csv_text.strip():
        raise ValueError("csv_text cannot be empty")

    reader = csv.DictReader(io.StringIO(csv_text.strip()))
    if not reader.fieldnames:
        raise ValueError("CSV is missing a header row")

    normalized_headers = {name.strip().lower() for name in reader.fieldnames if name}
    missing = REQUIRED_CSV_COLUMNS - normalized_headers
    if missing:
        raise ValueError(f"CSV is missing required columns: {', '.join(sorted(missing))}")

    cleaned_rows: list[dict[str, Any]] = []
    dropped_rows: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str, float]] = set()
    input_count = 0

    for row_number, raw_row in enumerate(reader, start=2):
        input_count += 1
        row = {
            (key.strip().lower() if key else ""): (value or "").strip()
            for key, value in raw_row.items()
        }

        date_val = _parse_date(row.get("date", ""))
        if date_val is None:
            dropped_rows.append({"row_number": row_number, "raw": row, "reason": "invalid_or_missing_date"})
            continue

        amount_val = _parse_amount(row.get("amount", ""))
        if amount_val is None:
            dropped_rows.append({"row_number": row_number, "raw": row, "reason": "invalid_or_nonpositive_amount"})
            continue

        vendor_val = row.get("vendor", "").title() or "Unknown"
        category_val = row.get("category", "").lower() or "uncategorized"
        notes_val = row.get("notes", "")

        dedupe_key = (date_val, vendor_val, category_val, amount_val)
        if dedupe_key in seen_keys:
            dropped_rows.append({"row_number": row_number, "raw": row, "reason": "duplicate_row"})
            continue
        seen_keys.add(dedupe_key)

        cleaned_rows.append(
            {
                "date": date_val,
                "vendor": vendor_val,
                "category": category_val,
                "amount": amount_val,
                "notes": notes_val,
            }
        )

    return {
        "cleaned_rows": cleaned_rows,
        "dropped_rows": dropped_rows,
        "summary": {
            "input_rows": input_count,
            "kept_rows": len(cleaned_rows),
            "dropped_rows": len(dropped_rows),
        },
        "rules_applied": CLEANING_RULES,
    }


def analyze_expenses(cleaned_rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute exact summary statistics from cleaned expense rows."""
    if not cleaned_rows:
        raise ValueError("cleaned_rows cannot be empty")

    amounts = [round(float(row["amount"]), 2) for row in cleaned_rows]
    total = round(sum(amounts), 2)
    average = round(total / len(amounts), 2)

    by_category: dict[str, float] = {}
    by_date: dict[str, float] = {}
    for row in cleaned_rows:
        cat = row["category"]
        dt = row["date"]
        amt = float(row["amount"])
        by_category[cat] = round(by_category.get(cat, 0.0) + amt, 2)
        by_date[dt] = round(by_date.get(dt, 0.0) + amt, 2)

    sorted_categories = dict(sorted(by_category.items(), key=lambda item: (-item[1], item[0])))
    sorted_dates = dict(sorted(by_date.items(), key=lambda item: item[0]))

    min_row = min(cleaned_rows, key=lambda r: float(r["amount"]))
    max_row = max(cleaned_rows, key=lambda r: float(r["amount"]))
    top_category, top_category_total = next(iter(sorted_categories.items()))

    return {
        "row_count": len(cleaned_rows),
        "total_spend": total,
        "average_expense": average,
        "min_expense": {"vendor": min_row["vendor"], "date": min_row["date"], "amount": min_row["amount"]},
        "max_expense": {"vendor": max_row["vendor"], "date": max_row["date"], "amount": max_row["amount"]},
        "top_category": {"name": top_category, "total": top_category_total},
        "spend_by_category": sorted_categories,
        "spend_by_date": sorted_dates,
    }


def build_verified_report(analysis: dict[str, Any], cleaning_summary: dict[str, Any] | None) -> str:
    """Fixed deterministic template built strictly from verified analysis."""
    categories = ", ".join(
        f"{name} (${total:.2f})" for name, total in analysis["spend_by_category"].items()
    )
    top_cat = analysis["top_category"]
    max_exp = analysis["max_expense"]
    clean_line = ""
    if cleaning_summary:
        clean_line = (
            f"Cleaner kept {cleaning_summary['kept_rows']} of {cleaning_summary['input_rows']} rows "
            f"and dropped {cleaning_summary['dropped_rows']} bad/duplicate rows. "
        )
    return (
        f"Expense Summary: {clean_line}"
        f"Total spend across {analysis['row_count']} valid expenses is ${analysis['total_spend']:.2f} "
        f"(average ${analysis['average_expense']:.2f}). "
        f"The largest category is {top_cat['name']} (${top_cat['total']:.2f}), "
        f"and the single biggest expense was {max_exp['vendor']} on {max_exp['date']} (${max_exp['amount']:.2f}). "
        f"Breakdown by category: {categories}."
    )


def _call_gemini(api_key: str, analysis: dict[str, Any], cleaning_summary: dict[str, Any] | None) -> str:
    """Call Gemini to phrase optional unverified commentary from precomputed numbers."""
    model = os.environ.get("AGENTNET_LLM_MODEL", "gemini-2.0-flash")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    prompt = (
        "Write a concise 3-5 sentence plain-English expense commentary using ONLY the numbers below. "
        "Do not invent any figures or recommendations outside these facts.\n\n"
        f"Cleaning summary: {json.dumps(cleaning_summary)}\n"
        f"Analysis: {json.dumps(analysis)}"
    )
    payload = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    text = body["candidates"][0]["content"]["parts"][0]["text"].strip()
    if not text:
        raise ValueError("LLM returned empty text")
    return text


def generate_report(
    analysis: dict[str, Any],
    cleaning_summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Always deliver the exact fixed-template report; keep AI commentary separate and unverified."""
    verified_report = build_verified_report(analysis, cleaning_summary)
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return {
            "report_text": verified_report,
            "commentary": None,
            "commentary_status": "none",
            "generator": "template",
            "fallback_reason": "GEMINI_API_KEY not set",
            "analysis": analysis,
        }

    try:
        ai_text = _call_gemini(api_key, analysis, cleaning_summary)
        return {
            "report_text": verified_report,
            "commentary": ai_text,
            "commentary_status": "unverified",
            "generator": "template+llm_commentary",
            "fallback_reason": None,
            "analysis": analysis,
        }
    except (urllib.error.URLError, KeyError, IndexError, ValueError, TimeoutError) as exc:
        return {
            "report_text": verified_report,
            "commentary": None,
            "commentary_status": "none",
            "generator": "template",
            "fallback_reason": f"LLM call failed: {type(exc).__name__}",
            "analysis": analysis,
        }


def run_stage(stage: str, payload: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Execute a supported pipeline stage and return (output_data, note)."""
    if stage == "clean":
        output = clean_expenses(payload.get("csv_text", ""))
        s = output["summary"]
        return output, f"Kept {s['kept_rows']}/{s['input_rows']} rows (dropped {s['dropped_rows']})."
    if stage == "analyze":
        output = analyze_expenses(payload.get("cleaned_rows", []))
        return output, f"Analyzed {output['row_count']} rows; total spend ${output['total_spend']:.2f}."
    if stage == "report":
        output = generate_report(payload.get("analysis", {}), payload.get("cleaning_summary"))
        return output, f"Report generated via {output['generator']}."
    raise ValueError(f"Unsupported stage: {stage}")
