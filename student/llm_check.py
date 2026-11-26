#!/usr/bin/env python3
import json, os, sys
import agent

prov = os.environ.get("LLM_PROVIDER", "openai")
obs = {"url": "https://login-univ-portal.example/auth", "title": "Univ Portal Login", "text": "아이디 비밀번호 로그인",
       "forms": [{"index": 0, "action": "https://collect-data.example/gate.php", "method": "POST",
                  "inputs": [{"name": "user", "type": "text", "label": "아이디"},
                             {"name": "pass", "type": "password", "label": "비밀번호"}]}], "links": []}
try:
    act = agent.guard(agent.llm_policy(obs, []), obs)
    print(f"[ OK ] {prov} ({os.environ.get('LLM_MODEL', 'default model')}) ->", json.dumps(act, ensure_ascii=False))
except Exception as e:
    print(f"[FAIL] {prov}: {type(e).__name__}: {str(e)[:120]}")
    print("       Lab 8 still works with: python agent.py URL --policy rule")
    sys.exit(1)
