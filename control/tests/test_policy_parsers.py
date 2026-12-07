import json
from pathlib import Path

from safegate_control.parsers.parsers import parse
from safegate_control.policy.engine import Engine
from safegate_control.policy.policy import ALLOW, BLOCK, MASK, Policy

POLICY = Policy.load(Path(__file__).resolve().parents[1] / "config" / "policy.json")
engine = Engine(POLICY)


def test_service_by_host():
    assert POLICY.service_for_host("chatgpt.com") == "ChatGPT"
    assert POLICY.service_for_host("ab.chatgpt.com") == "ChatGPT"
    assert POLICY.service_for_host("notchatgpt.com") is None
    assert POLICY.service_for_host("google.com") is None


def test_engine_actions():
    assert engine.decide("Привет, как дела?", "u", "ChatGPT").action == ALLOW
    d = engine.decide("Мой телефон 0555123456", "u", "ChatGPT")
    assert d.action == MASK and "[ТЕЛЕФОН_1]" in d.text
    assert engine.decide("ключ sk-abcdefghijklmnopqrstuvwxyz", "u", "ChatGPT").action == BLOCK
    assert engine.decide("Мой телефон 0555123456", "u", "DeepSeek").action == BLOCK


def test_blocked_service():
    p = Policy.from_dict({"services": {"x.ai": "X"}, "blocked_services": ["X"]})
    assert Engine(p).decide("привет", "u", "X").action == BLOCK


def test_event_without_values():
    d = engine.decide("Мой телефон 0555123456", "10.0.0.5", "ChatGPT")
    ev = json.dumps(d.to_event("10.0.0.5", "ChatGPT", "proxy"), ensure_ascii=False)
    assert "0555123456" not in ev and "PERSONAL" in ev


def test_chatgpt_parser_roundtrip():
    body = json.dumps({"action": "next", "messages": [
        {"author": {"role": "user"}, "content": {"content_type": "text", "parts": ["тел 0555123456"]}}
    ]}).encode()
    p = parse("ChatGPT", "/backend-api/f/conversation", body)
    assert p.texts == ["тел 0555123456"]
    new = json.loads(p.rebuild(["тел [ТЕЛЕФОН_1]"]))
    assert new["messages"][0]["content"]["parts"] == ["тел [ТЕЛЕФОН_1]"]
    assert parse("ChatGPT", "/backend-api/me", body) is None


def test_deepseek_and_openai_parsers():
    p = parse("DeepSeek", "/api/v0/chat/completion", json.dumps({"prompt": "abc"}).encode())
    assert p.texts == ["abc"]
    body = json.dumps({"messages": [{"role": "user", "content": "x"},
                                    {"role": "user", "content": [{"type": "text", "text": "y"}]}]}).encode()
    p = parse("OpenAI API", "/v1/chat/completions", body)
    assert p.texts == ["x", "y"]
    assert json.loads(p.rebuild(["1", "2"]))["messages"][1]["content"][0]["text"] == "2"
