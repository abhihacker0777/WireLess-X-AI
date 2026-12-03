import os
import sqlite3
from typing import TypedDict

from dotenv import load_dotenv
from google import genai
from google.genai import types
from langgraph.graph import END, StateGraph
from pydantic import BaseModel, Field

from scanners import detect_bt_interface, detect_wifi_interfaces

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite")
_raw_db = os.getenv("DB_PATH", "wireless_x.db")
DB_PATH = _raw_db if os.path.isabs(_raw_db) else os.path.join(os.path.dirname(__file__), _raw_db)


class PurpleAssessment(BaseModel):
    red_team_hypothesis: str
    blue_team_verdict: str
    detection_coverage_pct: int = Field(ge=0, le=100)
    hardening_command: str


class AgentState(TypedDict):
    telemetry_summary: str
    red_plan: str
    blue_defense: str
    purple_report: dict


def _get_client() -> genai.Client:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY is not configured in backend/.env")
    return genai.Client(api_key=api_key)


def call_gemini(prompt: str) -> str:
    """Call the configured single Gemini model via google-genai."""
    client = _get_client()
    resp = client.models.generate_content(model=GEMINI_MODEL, contents=prompt)
    if not resp.text:
        raise RuntimeError(f"Empty response from Gemini model {GEMINI_MODEL}")
    return resp.text


def red_team_node(state: AgentState) -> AgentState:
    bt_iface = detect_bt_interface()
    _, mon_iface = detect_wifi_interfaces()
    prompt = (
        f"You are a wireless security tester assessing an authorized lab (Bluetooth {bt_iface} and Wi-Fi {mon_iface}). "
        "In 2-3 clear sentences of plain English (no markdown symbols like # or **), explain the main risk based on this telemetry "
        "and recommend one validation check (PMF_RESILIENCE, HANDSHAKE_AUDIT, BT_SDP_SURFACE, or BT_L2CAP_AUDIT):\n"
        f"{state['telemetry_summary']}"
    )
    state["red_plan"] = call_gemini(prompt)
    return state


def blue_team_node(state: AgentState) -> AgentState:
    prompt = (
        "You are a wireless security defender. In clear, plain English (no markdown symbols like # or **), "
        "provide practical Linux or router hardening steps and exact commands to address this telemetry and test plan:\n"
        f"Telemetry: {state['telemetry_summary']}\nAssessment: {state['red_plan']}"
    )
    state["blue_defense"] = call_gemini(prompt)
    return state


def purple_team_node(state: AgentState) -> AgentState:
    bt_iface = detect_bt_interface()
    _, mon_iface = detect_wifi_interfaces()
    with sqlite3.connect(DB_PATH) as conn:
        c = conn.cursor()
        c.execute("SELECT COUNT(*) FROM devices")
        device_count = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM alerts")
        alert_count = c.fetchone()[0]

    prompt = (
        "You are the PURPLE TEAM AI evaluator. Synthesize the Red Team plan and Blue Team defense "
        f"with current database telemetry ({device_count} tracked devices, {alert_count} logged alerts). "
        "Return a structured JSON assessment with red_team_hypothesis, blue_team_verdict, "
        "detection_coverage_pct (0-100 integer based on actual logged alerts vs. identified risks), "
        f"and hardening_command (exact CLI command for {bt_iface}/{mon_iface}).\n"
        f"Telemetry: {state['telemetry_summary']}\nRed Plan: {state['red_plan']}\nBlue Defense: {state['blue_defense']}"
    )
    client = _get_client()
    resp = client.models.generate_content(
        model=GEMINI_MODEL,
        contents=prompt,
        config=types.GenerateContentConfig(
            response_mime_type="application/json",
            response_schema=PurpleAssessment,
        ),
    )
    if not resp.text:
        raise RuntimeError(f"Empty structured response from Gemini model {GEMINI_MODEL}")
    assessment = PurpleAssessment.model_validate_json(resp.text)
    state["purple_report"] = assessment.model_dump()
    return state


# Build LangGraph State Machine: Red AI -> Blue AI -> Purple AI
workflow = StateGraph(AgentState)
workflow.add_node("red_ai", red_team_node)
workflow.add_node("blue_ai", blue_team_node)
workflow.add_node("purple_ai", purple_team_node)
workflow.set_entry_point("red_ai")
workflow.add_edge("red_ai", "blue_ai")
workflow.add_edge("blue_ai", "purple_ai")
workflow.add_edge("purple_ai", END)
purple_ai_graph = workflow.compile()
