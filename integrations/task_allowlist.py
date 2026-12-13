"""
Authorized scheduled-task allowlist (playbook PB-T1053.005, Step 6) as Stage 1 facts.

The verdict prompt holds only the playbook's TP/FP criteria section, so the
Step 6 table itself never reaches the LLM (ADR-017). Stage 1 therefore checks
each schtasks alert against the table and reports every condition separately
(task name on the allowlist, action matches, schedule matches), the same way
the T1046 scanner allowlist is reported. It never decides the verdict. The B2
rule baseline reads the same structured result, so both see the same evidence.
"""
import logging
import re
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

STEP6_MARKER = "Step 6 - Check the authorized task allowlist"


def _clean_cell(text: str) -> str:
    return text.strip().strip("`").strip()


def _header_key(text: str) -> str:
    """'Action (`/tr`)' -> 'action'; 'Source IP' -> 'source ip'."""
    return re.sub(r"\s*\(.*\)\s*$", "", _clean_cell(text).replace("`", "")).strip().lower()


def read_table_after(markdown: str, marker: str) -> List[Dict[str, str]]:
    """Rows of the first Markdown table after ``marker`` (empty if the marker or table is absent)."""
    start = markdown.find(marker)
    if start == -1:
        return []
    rows: List[List[str]] = []
    for line in markdown[start + len(marker):].splitlines():
        stripped = line.strip()
        if stripped.startswith("|"):
            rows.append(stripped.strip("|").split("|"))
        elif rows:
            break  # the table has ended
        elif stripped.startswith("#"):
            return []  # next section reached before any table
    if len(rows) < 2:
        return []
    header = [_header_key(c) for c in rows[0]]
    body = [r for r in rows[1:] if not all(set(c.strip()) <= set("-: ") for c in r)]
    return [{header[i]: _clean_cell(c) for i, c in enumerate(r) if i < len(header)} for r in body]


def _tokenize(command_line: str) -> List[str]:
    tokens = []
    for quoted, bare in re.findall(r'"((?:\\"|[^"])*)"|(\S+)', command_line or ""):
        tokens.append(quoted.replace('\\"', '"') if quoted or not bare else bare)
    return tokens


def parse_schtasks(alert: Any) -> Dict[str, Optional[str]]:
    """/tn, /tr and /sc of a schtasks command, from process.args when present."""
    pc = getattr(alert, "process_context", None)
    proc = pc.process if pc else None
    tokens = list(proc.args) if proc and proc.args else _tokenize(proc.command_line if proc else "")
    out: Dict[str, Optional[str]] = {"tn": None, "tr": None, "sc": None}
    for i, tok in enumerate(tokens[:-1]):
        key = tok.lower().lstrip("/-")
        if tok[:1] in "/-" and key in out and out[key] is None:
            out[key] = tokens[i + 1].strip()
    return out


def task_short_name(task_name: Optional[str]) -> str:
    """'\\Folder\\Name' -> 'Name'."""
    return re.split(r"[\\/]", task_name or "")[-1]


def normalize_action(text: Optional[str]) -> str:
    """Action compared without quotes, with collapsed whitespace, case-insensitively."""
    return re.sub(r"\s+", " ", (text or "").replace('"', "")).strip().lower()


class TaskAllowlist:
    def __init__(self, rows: List[Dict[str, str]]):
        self.rows = [r for r in rows if r.get("task name")]

    @classmethod
    def from_playbook(cls, path: str) -> Optional["TaskAllowlist"]:
        try:
            with open(path, encoding="utf-8") as f:
                rows = read_table_after(f.read(), STEP6_MARKER)
        except OSError:
            logger.warning(f"Task allowlist playbook not found: {path}")
            return None
        if not rows:
            logger.warning(f"No task allowlist table found in {path}")
            return None
        return cls(rows)

    def evaluate(self, task_name: Optional[str], action: Optional[str], schedule: Optional[str]) -> Dict[str, Any]:
        """
        Per-condition result against the allowlist row with the same task name:
        True / False, or None when there is no such row to compare with.
        """
        if not task_name or not action or not schedule:
            return {"task_parsed": False}
        name = task_short_name(task_name)
        named = [r for r in self.rows if r["task name"].lower() == name.lower()]
        result: Dict[str, Any] = {"task_parsed": True, "task_name": name, "name_allowlisted": bool(named),
                                  "action_matches": None, "schedule_matches": None, "all_conditions_met": False}
        if not named:
            return result

        def check(row):
            return (normalize_action(row.get("action")) == normalize_action(action),
                    (row.get("schedule") or "").lower() == schedule.lower())

        best = max(named, key=lambda r: (all(check(r)), sum(check(r))))
        action_ok, schedule_ok = check(best)
        result.update({
            "allowlisted_schedule": best.get("schedule"),
            "action_matches": action_ok,
            "schedule_matches": schedule_ok,
            "all_conditions_met": action_ok and schedule_ok,
        })
        return result


def format_task_allowlist_evidence(result: Dict[str, Any]) -> str:
    """One factual evidence line for Stage 2; reports each condition, no verdict."""
    prefix = "Authorized-task check (PB-T1053.005 Step 6 allowlist):"
    if not result.get("task_parsed"):
        return f"{prefix} not possible, the task name, action or schedule could not be read from the command line."
    if not result.get("name_allowlisted"):
        return f"{prefix} the task name '{result['task_name']}' is NOT on the authorized task allowlist."

    def yn(v: Optional[bool]) -> str:
        return "unknown" if v is None else ("yes" if v else "no")

    return (
        f"{prefix} the task name '{result['task_name']}' is on the allowlist. "
        f"Action matches the allowlisted action: {yn(result['action_matches'])}. "
        f"Schedule matches the allowlisted schedule ({result.get('allowlisted_schedule')}): "
        f"{yn(result['schedule_matches'])}. "
        f"All Step 6 conditions met: {yn(result['all_conditions_met'])}."
    )
