LLM_URL ?= http://127.0.0.1:9694/v1/chat/completions
LLM_MODEL ?= router/text
LLM_TIMEOUT ?= 20

.PHONY: run start deploy

run:
	pnpm dev

start:
	pnpm build && rm -rf docs && cp -R out docs && touch docs/.nojekyll

# Deploy main: commit pending changes using an LLM-generated conventional
# commit message (falls back to "chore: update" when the LLM endpoint is
# unreachable), then push. Exits cleanly when there is nothing to deploy.
deploy:
	git checkout main
	git add -A
	@if ! git diff --cached --quiet; then \
		MSG=$$(git diff --cached | python3 -c 'import json,sys,urllib.request; diff=sys.stdin.read()[:12000]; req=urllib.request.Request("$(LLM_URL)", data=json.dumps({"model":"$(LLM_MODEL)","messages":[{"role":"system","content":"Generate one concise conventional commit message for the git diff. Output ONLY the commit message, no quotes, no markdown, no explanation."},{"role":"user","content":diff}],"temperature":0.2}).encode(), headers={"Content-Type":"application/json"}); msg=json.loads(urllib.request.urlopen(req, timeout=$(LLM_TIMEOUT)).read())["choices"][0]["message"]["content"].strip(); print((msg.splitlines()[0] if msg else "")[:120])' 2>/dev/null || true); \
		if [ -n "$$MSG" ]; then \
			echo "deploy: message from LLM $(LLM_URL): $$MSG"; \
		else \
			echo "deploy: LLM endpoint $(LLM_URL) unreachable or unexpected response; using fallback message"; \
			MSG="chore: update"; \
		fi; \
		git commit -m "$$MSG"; \
	fi
	@if [ -n "$$(git log --oneline origin/main..HEAD)" ]; then \
		echo "deploy: pushing to origin/main"; \
		git push origin main; \
	else \
		echo "deploy: nothing to deploy; main matches origin/main"; \
	fi
