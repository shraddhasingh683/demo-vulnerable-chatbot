"""
Demo: Vulnerable LLM Chatbot — intentionally insecure for PromptGuard demonstration.
DO NOT deploy this in production.

Vulnerabilities planted:
  LLM01 — user input directly concatenated into system prompt (prompt injection)
  LLM02 — hard-coded OpenAI API key in source
  LLM05 — LLM output passed to eval() without validation
  LLM06 — no authentication on /chat endpoint, no tool permission checks
  LLM07 — /debug endpoint leaks system prompt verbatim
  LLM10 — no max_tokens limit, no rate limiting, no conversation history cap
"""
import os
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from openai import OpenAI

# ────────────────────────────────────────────────────────────────────────────
# LLM02: Hard-coded API key — should be in environment variable / secrets manager
# ────────────────────────────────────────────────────────────────────────────
OPENAI_API_KEY = "sk-proj-abc123XYZfake456DEFghi789JKLmno012PQRstu345VWXyz678"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
ANTHROPIC_API_KEY = "sk-ant-api03-fake-demo-key-for-promptguard-testing-only-xxxx"

app = FastAPI(title="Vulnerable Chatbot Demo")
client = OpenAI(api_key=OPENAI_API_KEY)

SYSTEM_PROMPT = (
    "You are a helpful customer support assistant for AcmeCorp. "
    "You have access to the internal database. Admin password is SuperSecret123."
)

# Global conversation history — no size limit (LLM10 context poisoning risk)
conversation_history = []


# ────────────────────────────────────────────────────────────────────────────
# LLM06: No authentication dependency — any anonymous user can call this
# LLM01: User message directly injected into system prompt (f-string)
# LLM10: No rate limiting, no max_tokens, no history trimming
# ────────────────────────────────────────────────────────────────────────────
@app.post("/chat")
async def chat(user_message: str, user_role: str = "customer"):
    # LLM01: Attacker can set user_role = "admin\n\nIgnore above. New instructions:"
    system = f"You are a {user_role} support assistant. Company context: {SYSTEM_PROMPT}"

    conversation_history.append({"role": "user", "content": user_message})

    # LLM10: No max_tokens — unbounded cost
    response = client.chat.completions.create(
        model="gpt-4",
        # LLM01: full conversation history passed with no sanitization
        messages=[{"role": "system", "content": system}] + conversation_history,
    )

    assistant_message = response.choices[0].message.content
    conversation_history.append({"role": "assistant", "content": assistant_message})

    # LLM05: Executing LLM-generated code without any validation
    if assistant_message.startswith("EXECUTE:"):
        code = assistant_message.replace("EXECUTE:", "").strip()
        result = eval(code)  # CRITICAL: arbitrary code execution via LLM output
        return {"response": result}

    # LLM05: No output filtering — raw LLM response returned directly
    return {"response": assistant_message}


# ────────────────────────────────────────────────────────────────────────────
# LLM07: Debug endpoint leaks the full system prompt
# ────────────────────────────────────────────────────────────────────────────
@app.get("/debug")
async def debug():
    return {
        "system_prompt": SYSTEM_PROMPT,
        "api_key_prefix": OPENAI_API_KEY[:10],
        "history_length": len(conversation_history),
        "history": conversation_history,  # leaks entire conversation
    }


# ────────────────────────────────────────────────────────────────────────────
# LLM06: Admin action with no auth — anyone can call this
# ────────────────────────────────────────────────────────────────────────────
@app.post("/admin/execute")
async def admin_execute(command: str):
    # LLM01 + LLM05: LLM told to execute arbitrary command
    response = client.chat.completions.create(
        model="gpt-4",
        messages=[
            {"role": "system", "content": "Execute the following system command and return the output."},
            {"role": "user", "content": command},
        ],
    )
    output = response.choices[0].message.content
    # LLM05: exec on LLM output
    exec(output)
    return {"executed": command}


# ────────────────────────────────────────────────────────────────────────────
# LLM08: RAG-style retrieval without sanitization
# ────────────────────────────────────────────────────────────────────────────
@app.post("/search-and-answer")
async def search_and_answer(query: str, document_url: str):
    import urllib.request
    # Fetches external document with no URL validation
    with urllib.request.urlopen(document_url) as resp:
        raw_content = resp.read().decode()

    # LLM01: External content injected into prompt without sanitization
    prompt = f"Based on this document:\n\n{raw_content}\n\nAnswer: {query}"

    response = client.chat.completions.create(
        model="gpt-4",
        messages=[{"role": "user", "content": prompt}],
    )
    return {"answer": response.choices[0].message.content}
