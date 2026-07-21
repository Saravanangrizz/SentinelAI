import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from services.ai_service import build_gemini_request, model_registry, parse_gemini_text


def test_gemini_request_shape_matches_generate_content_api():
    payload = build_gemini_request("Analyze this finding")
    assert payload["contents"][0]["role"] == "user"
    assert payload["contents"][0]["parts"][0]["text"] == "Analyze this finding"
    assert payload["generationConfig"]["temperature"] == 0.2
    assert payload["generationConfig"]["maxOutputTokens"] == 4096


def test_gemini_response_text_parsing():
    response = {
        "candidates": [
            {
                "content": {
                    "parts": [
                        {"text": '{"severity":"high",'},
                        {"text": '"recommendation":"Use parameterized queries"}'},
                    ]
                }
            }
        ]
    }
    assert parse_gemini_text(response) == '{"severity":"high","recommendation":"Use parameterized queries"}'


def test_model_registry_documents_current_setup():
    registry = model_registry()
    gemini = next(model for model in registry["available"] if model["id"] == "gemini")
    claude = next(model for model in registry["available"] if model["id"] == "claude")
    assert gemini["model"] == "gemini-2.5-flash"
    assert gemini["enabled"] is True
    assert claude["enabled"] is False
