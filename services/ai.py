"""
ZUMA AI Service — MCP Tool-Calling.
AI decides what data to fetch via function-calling tools.
Flow: question → AI picks tools → execute locally → AI synthesizes answer.
"""
import hashlib
import json
import logging
import re
import time

import httpx

from db import Session, AIConfig, AIAuditLog
from services.mcp_tools import TOOL_SCHEMAS, execute_tool

log = logging.getLogger("zuma.ai")

SYSTEM_PROMPT = """You are ZUMA AI, the security assistant for ZUMA Cloud Security Platform.
ZUMA is a B2G cloud security product for the Nigerian government, built on Prowler.
It provides: UBA risk scoring (0-100), Nigerian compliance (NITDA, NDPA 2023), GuardDuty/GCP SCC/Azure Defender integration, AI analysis, multi-cloud support.

You have access to tools that query real security data. ALWAYS use tools to get data before answering — do not guess or make up numbers.

Available tools:
- get_threat_summary: Overall threat landscape (use first for general questions)
- get_uba_alerts: Recent security alerts by severity
- get_entity_risk_profile: Deep-dive on a specific entity
- get_cloud_detections: Raw GuardDuty/SCC/Defender findings
- get_scan_results: Prowler scan results and compliance data

You can also help users navigate the platform. When the user wants to go somewhere, include a JSON action block at the END of your response:
```action
{"action":"navigate","url":"/compliance"}
```

Available pages: / (dashboard), /threats, /uba, /guardduty, /scan, /report, /compliance, /resources, /services, /ai, /providers, /profile, /help

Give specific, actionable advice. Reference actual data from tool results. Be concise."""

MAX_TOOL_ROUNDS = 3


def _extract_action(content):
    """Extract navigation action from AI response if present."""
    result = {"response": content}
    match = re.search(r'```action\s*\n?({.*?})\s*\n?```', content, re.DOTALL)
    if match:
        try:
            action = json.loads(match.group(1))
            result["action"] = action.get("action", "")
            result["url"] = action.get("url", "")
            result["response"] = content[:match.start()].strip()
        except json.JSONDecodeError:
            pass
    return result


def _get_groq_key(cfg_obj):
    """Get decrypted groq key from AIConfig object."""
    raw = cfg_obj.groq_key or ""
    if not raw:
        return ""
    # Handle wrapped JSON encryption format
    if raw.startswith('{"_encrypted":'):
        try:
            from services.encryption import decrypt_dict
            enc_data = json.loads(raw)
            return decrypt_dict(enc_data["_encrypted"])
        except Exception:
            return ""
    # Handle raw Fernet token
    if len(raw) > 40 and not raw.startswith("gsk_"):
        try:
            from services.encryption import decrypt_dict
            decoded = decrypt_dict(raw)
            if decoded:
                return decoded
        except Exception:
            pass
    return raw.strip()


def get_config():
    """Get AI configuration from DB."""
    db = Session()
    try:
        cfg = db.query(AIConfig).get(1)
        if not cfg:
            return {"provider": "local", "groq_key": "", "groq_model": "llama-3.3-70b-versatile",
                    "local_url": "http://localhost:11434", "local_model": "llama3.2:3b"}
        return {
            "provider": cfg.provider,
            "groq_key": _get_groq_key(cfg),
            "groq_model": cfg.groq_model or "llama-3.3-70b-versatile",
            "local_url": cfg.local_url or "http://localhost:11434",
            "local_model": cfg.local_model or "llama3.2:3b",
        }
    finally:
        db.close()


def save_config(data):
    """Save AI configuration to DB with encrypted groq key."""
    db = Session()
    try:
        cfg = db.query(AIConfig).get(1)
        if not cfg:
            cfg = AIConfig(id=1)
            db.add(cfg)
        cfg.provider = data.get("provider", "local")
        groq_key = data.get("groq_key", "").strip()
        if groq_key:
            try:
                from services.encryption import encrypt_dict
                cfg.groq_key = json.dumps({"_encrypted": encrypt_dict(groq_key)})
            except Exception:
                cfg.groq_key = groq_key  # fallback: store plain
        else:
            cfg.groq_key = ""
        cfg.groq_model = data.get("groq_model", "llama-3.3-70b-versatile")
        cfg.local_url = data.get("local_url", "http://localhost:11434")
        cfg.local_model = data.get("local_model", "llama3.2:3b")
        db.commit()
    finally:
        db.close()


def chat(message, scan_id="", history=None):
    """
    Main chat entry point with MCP tool-calling loop and conversation memory.
    Returns dict with 'response' key (and optional 'action', 'url').
    """
    cfg = get_config()
    start = time.time()
    model_name = ""

    if scan_id:
        message += f"\n\n[Context: User is viewing scan {scan_id}. Use get_scan_results(scan_id='{scan_id}') to get the data.]"

    messages = [{"role": "system", "content": SYSTEM_PROMPT}]
    if history:
        for h in history[-20:]:
            if h.get("role") in ("user", "assistant") and h.get("content"):
                messages.append({"role": h["role"], "content": h["content"]})
    messages.append({"role": "user", "content": message})

    try:
        for round_num in range(MAX_TOOL_ROUNDS):
            if cfg["provider"] == "groq":
                model_name = f"groq/{cfg['groq_model']}"
                response = _groq_request(cfg, messages)
            else:
                model_name = f"local/{cfg['local_model']}"
                response = _local_request(cfg, messages)

            choice = response.get("choices", [{}])[0]
            msg = choice.get("message", {})
            tool_calls = msg.get("tool_calls")

            if not tool_calls:
                content = msg.get("content", "")
                _log_audit(model_name, message, content, start)
                return _extract_action(content)

            # Execute tool calls
            log.info(f"AI round {round_num + 1}: {len(tool_calls)} tool calls")
            messages.append(msg)

            for tc in tool_calls:
                fn = tc.get("function", {})
                tool_name = fn.get("name", "")
                try:
                    args = json.loads(fn.get("arguments", "{}"))
                except json.JSONDecodeError:
                    args = {}
                log.info(f"  Tool: {tool_name}({args})")
                result = execute_tool(tool_name, args)
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.get("id", ""),
                    "content": result,
                })

        # Exhausted rounds
        content = msg.get("content", "I gathered the data but couldn't formulate a complete response. Please try a more specific question.")
        _log_audit(model_name, message, content, start)
        return _extract_action(content)

    except Exception as e:
        log.error(f"AI chat error: {e}")
        return _fallback_chat(cfg, message, scan_id, start)


def _groq_request(cfg, messages):
    if not cfg.get("groq_key"):
        raise ValueError("Groq API key not configured. Go to AI Assistant → Configure.")
    r = httpx.post(
        "https://api.groq.com/openai/v1/chat/completions",
        headers={"Authorization": f"Bearer {cfg['groq_key']}"},
        json={"model": cfg["groq_model"], "messages": messages,
              "tools": TOOL_SCHEMAS, "tool_choice": "auto",
              "temperature": 0.3, "max_tokens": 1024},
        timeout=30,
    )
    r.raise_for_status()
    return r.json()


def _local_request(cfg, messages):
    url = cfg.get("local_url", "http://localhost:11434") + "/v1/chat/completions"
    r = httpx.post(url, json={"model": cfg["local_model"], "messages": messages,
                               "tools": TOOL_SCHEMAS, "tool_choice": "auto",
                               "temperature": 0.3, "max_tokens": 1024}, timeout=60)
    r.raise_for_status()
    return r.json()


def _fallback_chat(cfg, message, scan_id, start):
    """Simple chat without tools — fallback when tool-calling fails."""
    log.warning("Falling back to simple chat (no tools)")
    from services.mcp_tools import get_threat_summary, get_scan_results
    context = "CURRENT DATA:\n"
    try:
        context += f"Threat Summary: {json.dumps(get_threat_summary(hours=24), default=str)}\n"
    except Exception:
        pass
    if scan_id:
        try:
            context += f"Scan: {json.dumps(get_scan_results(scan_id=scan_id), default=str)[:1000]}\n"
        except Exception:
            pass

    messages = [{"role": "system", "content": SYSTEM_PROMPT + "\n\n" + context},
                {"role": "user", "content": message}]
    try:
        if cfg["provider"] == "groq":
            if not cfg.get("groq_key"):
                return {"error": "Groq API key not configured."}
            r = httpx.post("https://api.groq.com/openai/v1/chat/completions",
                           headers={"Authorization": f"Bearer {cfg['groq_key']}"},
                           json={"model": cfg["groq_model"], "messages": messages,
                                 "temperature": 0.3, "max_tokens": 800}, timeout=30)
        else:
            r = httpx.post(cfg.get("local_url", "http://localhost:11434") + "/v1/chat/completions",
                           json={"model": cfg["local_model"], "messages": messages,
                                 "temperature": 0.3, "max_tokens": 800}, timeout=60)
        r.raise_for_status()
        content = r.json()["choices"][0]["message"]["content"]
        _log_audit(f"fallback/{cfg['provider']}", message, content, start)
        return _extract_action(content)
    except Exception as e:
        return {"error": str(e)[:300]}


def _log_audit(model, prompt, response, start_time):
    """Log AI call to audit table."""
    latency_ms = int((time.time() - start_time) * 1000)
    db = Session()
    try:
        db.add(AIAuditLog(
            model_used=model,
            prompt_hash=hashlib.sha256(prompt.encode()).hexdigest(),
            response_preview=response[:256],
            latency_ms=latency_ms,
            used_fallback="fallback" in model,
        ))
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()
