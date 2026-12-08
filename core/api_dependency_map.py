"""
SNMK API Dependency Map Generator
=================================
Derives the frontend -> backend dependency graph from the actual source:

* backend routes are read from the live FastAPI application object;
* frontend calls are extracted from the JavaScript bundles;
* each call is matched against the route templates, so a call to an
  endpoint that does not exist is reported as BROKEN instead of being
  hidden behind a generic 404 at runtime.

Run:  python -m core.api_dependency_map [--json] [--out PATH]
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = PROJECT_ROOT / "web" / "static"

_CALL_PATTERN = re.compile(r"(?:apiFetch|swaFetch)\(\s*[`'\"]([^`'\"]+)[`'\"]")
_TEMPLATE_EXPR = re.compile(r"\$\{[^}]*\}")


def normalize_call(path: str) -> str:
    """Turns '/api/scans/${id}/ports?x=1' into '/api/scans/{}/ports'.

    A template expression glued to a literal (``/api/evidence${query}``) is a
    query-string suffix, not a path segment, so it is dropped.
    """
    clean = str(path or "").split("#")[0].split("?")[0]
    glued = re.search(r"[^/]\$\{", clean)
    if glued:
        clean = clean[: glued.start() + 1]
    clean = _TEMPLATE_EXPR.sub("{}", clean)
    if not clean.startswith("/"):
        clean = "/" + clean
    return clean.rstrip("/") or "/"


def _segments(path: str) -> list[str]:
    return [seg for seg in path.split("/") if seg]


def path_matches(route_template: str, concrete_path: str) -> bool:
    """True when a concrete/frontend path fits a FastAPI route template."""
    route_segs = _segments(route_template.split("?")[0])
    call_segs = _segments(concrete_path)
    if len(route_segs) != len(call_segs):
        return False
    for route_seg, call_seg in zip(route_segs, call_segs):
        if route_seg.startswith("{") and route_seg.endswith("}"):
            if not call_seg:
                return False
            continue
        if call_seg in ("{}", ""):
            continue  # frontend template expression
        if route_seg != call_seg:
            return False
    return True


def extract_frontend_calls(static_dir: Path = STATIC_DIR) -> list[dict[str, str]]:
    """Every apiFetch/swaFetch URL literal found in the shipped JavaScript."""
    calls: list[dict[str, str]] = []
    for js_file in sorted(static_dir.glob("*.js")):
        source = js_file.read_text(encoding="utf-8", errors="replace")
        for match in _CALL_PATTERN.finditer(source):
            raw = match.group(1)
            if not raw.startswith("/"):
                continue
            line = source.count("\n", 0, match.start()) + 1
            calls.append({
                "file": js_file.name,
                "line": line,
                "raw": raw,
                "path": normalize_call(raw),
            })
    return calls


def extract_backend_routes(app: Any) -> list[dict[str, Any]]:
    """Every registered HTTP route, including routes from included routers."""
    from fastapi.openapi.utils import _get_api_route_for_openapi
    from fastapi.routing import iter_route_contexts

    routes: list[dict[str, Any]] = []
    for context in iter_route_contexts(app.routes):
        route = _get_api_route_for_openapi(context)
        if route is None:
            continue
        endpoint = route.endpoint
        for method in sorted(route.methods or []):
            if method in ("HEAD", "OPTIONS"):
                continue
            routes.append({
                "method": method,
                "path": route.path,
                "handler": f"{getattr(endpoint, '__module__', '?')}.{getattr(endpoint, '__name__', '?')}",
            })
    return routes


def build_dependency_map(
    calls: list[dict[str, str]],
    routes: list[dict[str, Any]],
) -> dict[str, Any]:
    """Matches frontend calls to backend routes and classifies the result."""
    get_routes = [r for r in routes if r["method"] == "GET"]

    matched: list[dict[str, Any]] = []
    broken: list[dict[str, Any]] = []
    for call in calls:
        candidates = [r for r in get_routes if path_matches(r["path"], call["path"])]
        if not candidates:
            candidates = [r for r in routes if path_matches(r["path"], call["path"])]
        if candidates:
            matched.append({**call, "routes": [f'{r["method"]} {r["path"]}' for r in candidates]})
        else:
            broken.append(call)

    called_route_keys = {
        route_key
        for entry in matched
        for route_key in entry["routes"]
    }
    all_route_keys = {f'{r["method"]} {r["path"]}' for r in routes}
    uncalled = sorted(all_route_keys - called_route_keys)

    return {
        "summary": {
            "backend_routes": len(routes),
            "frontend_calls": len(calls),
            "matched_calls": len(matched),
            "broken_calls": len(broken),
            "routes_without_frontend_caller": len(uncalled),
        },
        "broken_calls": broken,
        "matched_calls": matched,
        "routes_without_frontend_caller": uncalled,
    }


def analyze() -> dict[str, Any]:
    from web.server import app

    return build_dependency_map(extract_frontend_calls(), extract_backend_routes(app))


def render_markdown(result: dict[str, Any]) -> str:
    s = result["summary"]
    lines = [
        "# SNMK API Dependency Map",
        "",
        "_Generated from the live FastAPI route table and the shipped JavaScript bundles._",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Backend routes | {s['backend_routes']} |",
        f"| Frontend API calls | {s['frontend_calls']} |",
        f"| Matched calls | {s['matched_calls']} |",
        f"| **Broken calls** | **{s['broken_calls']}** |",
        f"| Routes without a frontend caller | {s['routes_without_frontend_caller']} |",
        "",
        "## Broken frontend calls",
        "",
    ]
    if result["broken_calls"]:
        lines += ["| File | Line | Call |", "|---|---|---|"]
        lines += [f"| {c['file']} | {c['line']} | `{c['raw']}` |" for c in result["broken_calls"]]
    else:
        lines.append("None - every frontend call resolves to a registered route.")
    lines += ["", "## Matched calls (frontend to backend)", "", "| File:Line | Call | Route(s) |", "|---|---|---|"]
    for entry in result["matched_calls"][:200]:
        lines.append(
            f"| {entry['file']}:{entry['line']} | `{entry['raw']}` | {', '.join(f'`{r}`' for r in entry['routes'])} |"
        )
    lines += ["", "## Routes without a frontend caller", ""]
    lines += [f"- `{key}`" for key in result["routes_without_frontend_caller"][:150]]
    if len(result["routes_without_frontend_caller"]) > 150:
        lines.append(f"- ... and {len(result['routes_without_frontend_caller']) - 150} more (API/CLI/agent consumers)")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate the SNMK API dependency map.")
    parser.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    parser.add_argument("--out", type=Path, default=None, help="write the report to this file")
    args = parser.parse_args()

    result = analyze()
    output = json.dumps(result, indent=2) if args.json else render_markdown(result)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(output, encoding="utf-8")
        print(f"wrote {args.out} ({result['summary']['broken_calls']} broken calls)")
    else:
        print(output)
    return 0 if result["summary"]["broken_calls"] == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
