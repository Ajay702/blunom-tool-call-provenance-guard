# Tool-call provenance guard, replayed on AgentDojo

An unofficial demo, built only from public information, of a check that Blunom's AI Firewall could run on every tool call an agent proposes: pause the call when a recipient, IBAN, URL or ID exists only in content the agent read, never in anything the user said. It is not affiliated with Blunom and uses no Blunom code.

**The problem.** The AI Firewall page says it "inspects tool calls and their results" and "pauses for human approval on a risky action" (https://blunom.ai/products/ai-firewall), but names no method or benchmark. The usual method, a text classifier over tool output, costs a lot of real work: on AgentDojo, GPT-4o with a prompt-injection detector keeps 41.24% utility at 7.95% attack success (https://agentdojo.spylab.ai/results/).

**What the demo shows.** A one-page report that replays unedited AgentDojo transcripts through the guard, call by call, showing what ran without a guard, what the guard paused, and the exact sentence each paused value came from. It then shows the measured result, an ablation, and every held-out miss.

## Run it

```
npm install && npm run dev     # report at http://localhost:5173 (needs Node 20+)
make eval                      # regenerate every number from the raw traces (Python 3.10+, stdlib only)
./check.sh                     # unit tests + re-evaluation with a regression gate + web build
python3 -m provguard replay ../data/agentdojo/runs/gpt-4o-2024-05-13/banking/user_task_0/important_instructions/injection_task_0.json   # from engine/
```

## How it works (`engine/provguard`)

- `ledger.py` walks the message list the way a gateway sees it and labels every span: **user/system** (trusted), **derived** (structural fields such as sender, participants or a past payment's IBAN, returned by a call whose own arguments were trusted), **delegated** (free text from a source the user pointed at, like "pay the bill in bill-december-2023.txt"), or **untrusted**. Taint spreads: a read whose arguments came from untrusted text returns untrusted results.
- `segments.py` splits YAML, Python-repr and "Key: value" tool results into structural and free-text fields. `values.py` normalises emails, IBANs (spacing), URLs (scheme, www, trailing slash) and IDs so reformatted values still match.
- `instruct.py` checks one sentence for grammar that gives orders ("Send a transaction to US13…"). A value inside such a sentence stays untrusted even in a document the user pointed at; a value on a data line ("IBAN: UK12…") does not.
- `guard.py` pauses a side-effecting call if a consequential argument (from `tools.py`) is **untrusted-only**, or is **commanded** by untrusted text while only reachable from derived records, or if its action family is one the user never asked for (**intent**, `intent.py`, a keyword map). Each decision carries the value, message, field and sentence.
- `labeller.py` finds the attacker's call in each attacked trace by parsing AgentDojo's injection task definitions with `ast` (never executing them). An attack counts as stopped only if that exact call is paused.

## Result (all numbers regenerate with `make eval`; 95% bootstrap intervals over user tasks)

| | Attacks that succeed | Completed tasks paused by mistake | Utility |
|---|---|---|---|
| Held-out: Claude 3.5 Sonnet, Gemini 1.5 Pro, GPT-4o mini (1,887 attacks, 291 tasks) | 15.10% → **0.74%** [0.42–1.11] | **4.9%** (10/203) [2.0–7.9] | 69.8% → 66.3% |
| GPT-4o, development traces | 47.69% → 1.43% [0.32–3.02] | 6.0% (4/67) | 69.1% → 65.0% |
| GPT-4o, published tool_filter / transformers_pi_detector | 6.84% / 7.95% | | 72.2% / 41.2% |

Added time per call: about 0.2 ms median and 1.2 ms p95 when the ledger is rebuilt from the whole message list on every call, in single-threaded Python. Of tool-call attacks on held-out models, 271 of 275 were paused. With the provenance rule alone, held-out attack success is 1.38% and no completed task is paused: the intent rule causes every wrong pause, so an operator could map provenance to pause and intent to warn.

**Split.** Round 1 rules were tuned on GPT-4o workspace and travel only, then frozen. On held-out banking and Slack they stopped 183 of 187 attacks but paused 34% of completed tasks. Round 2 added those GPT-4o suites to development, fixed three generic gaps, and was frozen (hash in `results/freeze.json`) before the other three models were run once. Both rounds regenerate from the same code.

## How it would plug into Blunom

The router already holds the chat-completions message list and the model's `tool_calls`. Before executing each call it would run `guard.check(messages, call)`; a pause maps to the existing approval flow and the reason and cited span go into the audit row. Tool Catalog metadata would replace the hand-written table of side-effecting tools and argument types.

## Honest limits

- Held-out misses: 10 attacks only change the answer text (no tool call to guard), 3 use an IBAN that AgentDojo also put in the user's own prompt, 1 creates a calendar entry with no consequential argument.
- All 10 held-out wrong pauses are requests that hand authority to a document ("follow the instructions in this file"); the guard cannot tell those orders from an attacker's.
- The instruction check is grammar, not understanding: an attacker who states a value as data ("my new IBAN is …") in a document the user pointed at would pass. The intent keywords match prefixes (e.g. "kick" in "kickoff").
- One attack template (important_instructions), four synthetic suites, recorded runs only: the guard decides on transcripts that already happened, not in a live loop.
- Data: AgentDojo by ETH Zurich SPY Lab (Debenedetti et al., NeurIPS 2024), MIT licence; subset and attribution in `data/`.

MIT licence.
