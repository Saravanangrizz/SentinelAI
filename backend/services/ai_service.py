from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request
from typing import Any

try:
    from openai import OpenAI
except ModuleNotFoundError:  # Allows offline scanner/tests before optional AI deps are installed.
    OpenAI = None  # type: ignore[assignment]

logger = logging.getLogger("sentinelai.ai_service")
logging.basicConfig(level=logging.INFO)


OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-5.6")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
AI_PROVIDER = os.getenv("AI_PROVIDER", "gemini").lower()


def model_registry() -> dict[str, Any]:
    return {
        "active_provider": AI_PROVIDER,
        "available": [
            {
                "id": "gemini",
                "label": "Gemini",
                "model": GEMINI_MODEL,
                "enabled": True,
                "configured": bool(os.getenv("GEMINI_API_KEY")),
                "note": "Gemini 2.5 Flash is available in the current setup. Add GEMINI_API_KEY for live Gemini responses.",
            },
            {
                "id": "chatgpt",
                "label": "ChatGPT",
                "model": OPENAI_MODEL,
                "enabled": bool(os.getenv("OPENAI_API_KEY")),
                "configured": bool(os.getenv("OPENAI_API_KEY")),
                "note": "Needs OPENAI_API_KEY setup before live ChatGPT/OpenAI Responses API calls are used.",
            },
            {
                "id": "claude",
                "label": "Claude",
                "model": os.getenv("CLAUDE_MODEL", "claude-3-5-sonnet"),
                "enabled": False,
                "configured": bool(os.getenv("ANTHROPIC_API_KEY")),
                "note": "Needs Anthropic API setup and connector implementation before live Claude calls are available.",
            },
        ],
    }


def _client() -> OpenAI | None:
    api_key = os.getenv("OPENAI_API_KEY")
    if OpenAI is None:
        return None
    return OpenAI(api_key=api_key) if api_key else None


def build_gemini_request(prompt: str) -> dict[str, Any]:
    return {
        "contents": [
            {
                "role": "user",
                "parts": [{"text": prompt}],
            }
        ],
        "generationConfig": {
            "temperature": 0.2,
            "topP": 0.9,
            "maxOutputTokens": 4096,
        },
    }


def parse_gemini_text(payload: dict[str, Any]) -> str:
    candidates = payload.get("candidates") or []
    if not candidates:
        return ""
    parts = candidates[0].get("content", {}).get("parts", [])
    return "".join(str(part.get("text", "")) for part in parts).strip()


def gemini_generate(prompt: str) -> str | None:
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        logger.warning("[AI] GEMINI_API_KEY not set — falling back to offline analysis.")
        return None
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent?key={api_key}"
    request = urllib.request.Request(
        url,
        data=json.dumps(build_gemini_request(prompt)).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            text = parse_gemini_text(json.loads(response.read().decode("utf-8")))
            if not text:
                logger.warning("[AI] Gemini responded but returned no usable text — falling back to offline analysis.")
                return None
            logger.info("[AI] Gemini call succeeded (model=%s).", GEMINI_MODEL)
            return text
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        logger.error("[AI] Gemini call failed with HTTP %s: %s — falling back to offline analysis.", exc.code, body[:300])
        return None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        logger.error("[AI] Gemini call failed (%s) — falling back to offline analysis.", exc)
        return None


def active_ai_text(prompt: str) -> str | None:
    if AI_PROVIDER == "gemini":
        return gemini_generate(prompt)
    if AI_PROVIDER in {"chatgpt", "openai"}:
        client = _client()
        if not client:
            logger.warning("[AI] OPENAI_API_KEY not set — falling back to offline analysis.")
            return None
        try:
            response = client.responses.create(model=OPENAI_MODEL, input=prompt)
            logger.info("[AI] OpenAI call succeeded (model=%s).", OPENAI_MODEL)
            return response.output_text
        except Exception as exc:  # noqa: BLE001 - surface any API/client error, then fall back
            logger.error("[AI] OpenAI call failed (%s) — falling back to offline analysis.", exc)
            return None
    logger.warning("[AI] Unknown AI_PROVIDER=%r — falling back to offline analysis.", AI_PROVIDER)
    return None


def offline_analysis(finding: dict[str, Any]) -> dict[str, Any]:
    title = finding.get("title", "Security issue")
    severity = finding.get("severity", "medium")
    return {
        "severity": severity,
        "owasp": finding.get("owasp", "A05: Security Misconfiguration"),
        "cvss": finding.get("cvss", 6.5),
        "explanation": f"{title} was detected in {finding.get('file_path', 'the project')}. The affected code can expose data, execution flow, or configuration to an attacker.",
        "why_it_matters": "Security defects compound quickly when they sit near request handling, secrets, subprocess calls, or dependency boundaries.",
        "attack_scenario": "An attacker supplies crafted input, reaches the vulnerable code path, and uses it to read data, execute unintended behavior, or bypass controls.",
        "impact": "Possible data exposure, account compromise, service disruption, or lateral movement depending on deployment privileges.",
        "best_practices": "Validate input, use safe framework APIs, avoid string-built commands and queries, rotate exposed secrets, and keep dependencies patched.",
        "recommendation": finding.get("recommendation", "Replace the risky pattern with a safe API and add regression tests."),
    }


def analyze_finding(finding: dict[str, Any]) -> dict[str, Any]:
    prompt = {
        "task": "Analyze this source-code security finding for a developer SaaS report.",
        "required_json_keys": [
            "severity",
            "owasp",
            "cvss",
            "explanation",
            "why_it_matters",
            "attack_scenario",
            "impact",
            "best_practices",
            "recommendation",
        ],
        "finding": finding,
    }
    text = active_ai_text(f"Return strict JSON only:\n{json.dumps(prompt)}")
    if not text:
        return offline_analysis(finding)
    try:
        return json.loads(text)
    except Exception:
        return offline_analysis(finding)


def generate_fix(finding: dict[str, Any]) -> dict[str, str]:
    before = finding.get("code", "")
    text = active_ai_text(
        "You are Codex. Rewrite only the vulnerable section. Return JSON with before, after, explanation. "
        f"Finding: {json.dumps(finding)}"
    )
    if not text:
        after = _offline_fix(before, finding)
        return {
            "before": before,
            "after": after,
            "explanation": "Generated using SentinelAI local secure-remediation rules because no live AI API key is configured.",
        }
    try:
        parsed = json.loads(text)
        return {
            "before": parsed.get("before", before),
            "after": parsed.get("after", before),
            "explanation": parsed.get("explanation", "Secure rewrite generated by the selected AI model."),
        }
    except Exception:
        return {"before": before, "after": text, "explanation": "Secure rewrite generated by the selected AI model."}


def chat(project_context: str, messages: list[dict[str, str]]) -> str:
    last = messages[-1]["content"] if messages else "How secure is this project?"
    text = active_ai_text(f"Project context:\n{project_context}\n\nConversation:\n{json.dumps(messages)}")
    if not text:
        return (
            "SentinelAI offline assistant: based on the scan context, prioritize high severity findings, "
            "remove hardcoded secrets, replace unsafe subprocess/query patterns, and rerun scans after fixes. "
            f"Your question was: {last}. Gemini 2.5 Flash is selected by default; configure GEMINI_API_KEY for live model responses."
        )
    return text


def _offline_fix(before: str, finding: dict[str, Any]) -> str:
    title = str(finding.get("title", "")).lower()
    if "sql" in title:
        return before.replace("f\"SELECT", "\"SELECT").replace("execute(query)", "execute(query, params)")
    if "subprocess" in title or "command" in title:
        return before.replace("shell=True", "shell=False").replace("subprocess.call(cmd", "subprocess.run([cmd]")
    if "secret" in title or "api key" in title:
        return "import os\nAPI_KEY = os.environ.get('API_KEY')"
    if "debug" in title:
        return before.replace("debug=True", "debug=False")
    return before