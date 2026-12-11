"""Azure AI Foundry Hosted Agent adapter for the AI DevOps Risk Analyzer.

Keeps all existing FastAPI routes, rules, and services intact while exposing
a Foundry-compatible Hosted Agent server entrypoint on port 8088.
"""

from __future__ import annotations

import json
import os
from typing import Any

import uvicorn
from fastapi import FastAPI, Request

from app.services.analysis_cache_service import analysis_cache_service
from app.services.analysis_response_service import analysis_response_service
from app.services.risk_analysis_service import risk_analysis_service

agent_app = FastAPI(title="AI DevOps Risk Analyzer - Foundry Hosted Agent")


def _extract_payload(body: dict[str, Any]) -> dict[str, Any]:
    """Extract {workspace, branch, files} from either direct JSON or Foundry input/messages."""
    if "files" in body:
        return body

    raw_input = body.get("input")
    if isinstance(raw_input, str):
        return json.loads(raw_input)
    if isinstance(raw_input, list) and raw_input:
        last = raw_input[-1]
        content = last.get("content", "") if isinstance(last, dict) else str(last)
        if isinstance(content, list) and content:
            content = content[0].get("text", "")
        return json.loads(content)

    messages = body.get("messages", [])
    if messages:
        content = messages[-1].get("content", "{}")
        return json.loads(content) if isinstance(content, str) else content

    raise ValueError("Request must contain 'files' or a Foundry 'input'/'messages' JSON payload.")


@agent_app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "healthy", "mode": "foundry-hosted-agent"}


@agent_app.post("/responses")
async def invoke_agent(request: Request) -> dict[str, Any]:
    """Foundry Hosted Agent invocation endpoint."""
    body = await request.json()
    payload = _extract_payload(body)

    workspace = payload.get("workspace", "local-workspace")
    branch = payload.get("branch", "local")
    files = [f for f in payload.get("files", []) if f.get("change_type") != "deleted"]

    cache_key = analysis_cache_service.key(f"{workspace}:{branch}", files)
    cached = analysis_cache_service.get(cache_key)
    if cached:
        client_response = {**cached, "cached": True}
    else:
        result = risk_analysis_service.analyze_commit(cache_key, branch, files)
        client_response = {**analysis_response_service.to_client_response(result), "cached": False}
        analysis_cache_service.set(cache_key, client_response)

    return {
        "id": f"resp_{cache_key[:12]}",
        "object": "response",
        "output_text": json.dumps(client_response),
        "result": client_response,
    }


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8088"))
    uvicorn.run(agent_app, host="0.0.0.0", port=port)
