# DepGuard

DepGuard plans dependency upgrades for Python services. Give it a pinned manifest, a Python version and a goal, and it returns a release gate (`SAFE`, `CAUTION` or `BLOCK`), target versions, the advisories behind them, breaking changes and migration steps. You can then ask a follow-up question in the same conversation.

It is also an experiment. I ran five releases of the same agent through 500 benchmark runs, traced all of them with [Sentry Agent Tracing](https://docs.sentry.io/ai/monitoring/agents/), and used the traces to decide what to fix next. This repository holds the code, the frozen data, every stored result, and the exported spans of the traces I cite.

The full story is in the post [My AI guardrail caught one wrong ID twice. Then it let two through.](https://dev.to/falafel001/my-ai-guardrail-caught-one-wrong-id-twice-then-it-let-two-through-3ihf) I wrote it for the DEV [Sentry Agent Tracing Challenge](https://dev.to/challenges/sentry-2026-12-02). The code is frozen at `v0.5.0`.

## Results

| release | main change | passed | silent failures | other failures | crashed | tokens | latency P50 / P95 |
|---|---|---|---|---|---|---|---|
| v0.1 | baseline | 36 | 21 | 13 | 30 | 22.67M | 32.4 / 69.1 s |
| v0.2 | package names, clear errors | 44 | 19 | 8 | 29 | 24.20M | 30.5 / 94.8 s |
| v0.3 | version math in the tool | 75 | 14 | 11 | 0 | 8.24M | 28.7 / 58.4 s |
| v0.4 | verdict split from upgrade risk | 84 | 11 | 1 | 4 | 9.50M | 28.3 / 80.8 s |
| v0.5 | provenance check on advisory IDs | 87 | 4 | 2 | 7 | 9.37M | 30.4 / 81.9 s |

Each release ran 25 scenarios × 2 models (`gpt-oss:20b`, `gpt-oss:120b`) × 2 repeats = 100 runs. A *silent failure* is a run that completed and looks fine, but is wrong in a way that matters, such as an advisory ID that no source supports or an unsafe target version. Tokens come from Sentry and include crashed runs. Latency covers completed runs, plan plus follow-up.

**The recorded scores are too generous.** The guardrail added in v0.5 and the script that scores the benchmark import the same advisory-ID parser, and that parser does not see malformed IDs. The 500 runs returned 430 plans (the other 70 crashed). Of those, 17 cite at least one malformed or truncated ID, and 11 of the 17 are recorded as passed. Counting them as failures turns 36 → 87 into 35 → 85. I left the code and the scores as they were and documented the problem instead: see [Limits](#limits).

![Scenario 20 in Sentry: the tool returns the right IDs, the brief adds a zero to both, the plan cites three IDs, and the check reads one and passes](docs/trace-blind-spot.png)

## Check the numbers without an LLM

You need Python 3.12 or later. No API key, no Sentry account and no model call is involved.

```bash
git clone https://github.com/FilippoGalli001/DepGuard.git
cd DepGuard
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.lock.txt
pip install --no-deps -e .

python verification/verify_results.py
python -m pytest
```

`verify_results.py` only reads files, and takes less than a minute. It checks that:

1. the snapshot still has the SHA-256 recorded when it was frozen;
2. the oracle, run again on every stored plan, gives the recorded result, and the totals match the table above;
3. a separate parser, which shares no code with the project, finds the 17 plans with malformed IDs, and lists them;
4. the version matching shared by the lookup tool and the oracle agrees with the affected-version lists published in OSV;
5. the exported trace of scenario 20 shows three citations in the plan and `ids_checked: 1` in the guardrail span.

## How it works

```mermaid
%%{init: {"flowchart": {"rankSpacing": 26, "nodeSpacing": 24}}}%%
flowchart LR
    A["POST<br/>/api/plan"] --> G["Evidence<br/>Gatherer"]
    G -->|brief| C1["Provenance<br/>check"]
    C1 --> P["Upgrade<br/>Planner"]
    P -->|plan| C2["Provenance<br/>check"]
    G <-->|MCP| M["MCP server<br/>4 tools"]
    M --> DB[("SQLite<br/>snapshot")]
```

- **Evidence Gatherer** calls the tools and writes an Evidence Brief.
- **Upgrade Planner** gets the original request and the brief, has no tools, and returns a typed plan.
- **MCP server** offers `lookup_vulnerabilities`, `get_package_metadata`, `get_release_notes` and `search_packages` over a frozen snapshot of 30 packages.
- **Provenance check** compares the advisory IDs in the brief and in the plan with those in the tool outputs and the original request. An unknown ID makes the agent try again, with the closest match as a hint.

Both agents use [Pydantic AI](https://ai.pydantic.dev/).

### What Sentry records

![One plan request in Sentry: seven levels from the API call down to the SQLite query](docs/trace-plan-request.png)

Tracing is set up in [`telemetry.py`](src/depguard/telemetry.py) with `sentry-sdk` 3.0.2 and its Pydantic AI and MCP integrations. One plan request is one trace, from the API call down to the SQL query behind the MCP tool. A conversation ID ties the plan to its follow-up.

Every provenance check is also a span, `depguard.provenance_check`, with the number of IDs it checked, allowed and rejected, the outcome, the rejected IDs and the suggested ones.

The traces cited in the [post](https://dev.to/falafel001/my-ai-guardrail-caught-one-wrong-id-twice-then-it-let-two-through-3ihf) are exported in [`verification/traces/`](verification/traces), because Sentry trace pages need access to my organization. Each file holds the spans as returned by Sentry's API: hierarchy, status, duration, token counts, tool arguments and results, and model outputs.

| trace | release | what it shows |
|---|---|---|
| [`d372adc0…`](verification/traces/d372adc00c9d497f8d07f6ee5f30846c.json) | 0.1.0-smoke | a lookup that returned zero advisories because of letter case |
| [`4d315699…`](verification/traces/4d3156991e814936ae04be3db8db58ed.json) | 0.1.0 | 127 advisories in one tool result |
| [`ecd245d8…`](verification/traces/ecd245d884544783b0cd2a06b370566e.json) | 0.2.0 | context utilization at 63% before the next call fails |
| [`722bd408…`](verification/traces/722bd408022347faa0e9d52f350878e8.json) | 0.2.0 | a failed MCP call marked as an error by the workaround for [sentry-python#7890](https://github.com/getsentry/sentry-python/issues/7890) |
| [`47830c89…`](verification/traces/47830c89d08c4acba51c7b60079c50bc.json) | 0.3.0 | scenario 20: a wrong ID returned without any error |
| [`67995ed3…`](verification/traces/67995ed3219247eeb71bfacd37c8572a.json) | 0.4.0 | a crash on the new `upgrade_risk` field |
| [`512ee6cf…`](verification/traces/512ee6cf480c405180212867d2510d71.json) | 0.5.0 | the plan request in the picture above |
| [`1f41ad93…`](verification/traces/1f41ad93ada4421da071178516177382.json) | 0.5.0 | scenario 20: the same wrong ID rejected twice |
| [`7e59a9b1…`](verification/traces/7e59a9b1a1fc4651959c9c9e6479f816.json) | 0.5.0 | scenario 20: two malformed IDs accepted |
| [`f28f8300…`](verification/traces/f28f83000e0147c09c382f749e27bd89.json) | 0.5.0 | the demo video |

## Run the agent

This part calls a model and costs money. A `gpt-oss:20b` run cost me about half a cent on Ollama Cloud.

Copy `.env.example` to `.env`, then set `OLLAMA_API_KEY` and `SENTRY_DSN`. Start the MCP server and the API in two terminals:

```bash
python -m uvicorn --factory depguard.mcp_server:create_mcp_asgi_app --port 8765
python -m uvicorn depguard.api:app --port 8000
```

Open `http://127.0.0.1:8000/docs` and send a request to `POST /api/plan`:

```json
{
  "manifest": "PyYAML==5.3.1\nPyJWT==2.8.0\nrequests==2.31.0",
  "python_version": "3.11",
  "goal": "Upgrade all three dependencies to fix security vulnerabilities.",
  "model": "gpt-oss:20b"
}
```

To run one benchmark scenario, which starts both servers by itself:

```bash
python -m depguard.benchmark --ids sc20_aiohttp_redis_sentry --model gpt-oss:20b --release depguard@0.5.0-local --environment local --out-dir my_runs
```

Prompts, tool results and model outputs are sent to your Sentry project. The benchmark manifests and users are synthetic; set your own redaction rules before you send real ones.

## How a plan is scored

The *oracle* ([`oracle.py`](src/depguard/oracle.py)) is a deterministic script, not a second model. It works out the right answer from the snapshot and checks the verdict, the advisory IDs it recognizes, whether vulnerable packages are covered, and whether the target versions exist, are safe and fit the Python runtime. A plan can pass without citing every advisory. Nobody ran the migration steps on a real application.

## Limits

- **The guardrail and the oracle share a parser.** Both import `ADVISORY_ID_RE` from [`provenance.py`](src/depguard/provenance.py), which needs GHSA groups of exactly four characters. `GHSA-05h86-8mv2-jq9f` doesn't match, so neither of them ever looked at it. An `ids_checked` lower than the number of citations is the only sign in the trace.
- **The lookup tool and the oracle share the version matching.** Both use [`versions.py`](src/depguard/versions.py) since v0.3. `verify_results.py` compares its answers with the affected-version lists in OSV, for every version pinned in a scenario or recommended in a plan, and finds no disagreement. The merging of duplicate advisories is also shared, and has no independent check.
- **One right answer is recorded as a failure.** In run `520b6f89…` (v0.5, scenario 8) the plan correctly says to move to Python 3.11 first. `benchmark.py` escapes the non-breaking space in that sentence before the oracle reads it, so the oracle misses it. It is the only run of the 500 whose result would change.
- **One oracle rule changed after the baseline.** Since commit `502d94d`, after v0.3, the oracle accepts "upgrade Python first" when no safe release supports the current runtime. Scoring the earlier runs again changed no result.
- **It is a regression suite.** The same 25 scenarios were used to find the problems and to check the fixes. I haven't measured DepGuard on manifests it has never seen.
- **The follow-up answer is not scored,** and the provenance check doesn't cover it.
- **The data are a snapshot** of 30 packages from 9 December 2026. Don't use DepGuard to decide what is safe to deploy today.
- **`GET /health` fails without a Sentry DSN.** The endpoint logs through a Sentry module that is only loaded when a DSN is set.

A next release would extract anything that looks like an advisory ID and validate it afterwards, record `ids_cited` next to `ids_checked`, and give the oracle its own parser.

## Repository

| path | content |
|---|---|
| `src/depguard/` | agents, API, MCP server, provenance check, oracle, scenarios, benchmark |
| `data/` | the frozen snapshot and its SHA-256, with [sources and licences](data/README.md) |
| `benchmarks/` | one JSON report per release, model and repeat, with every plan, brief and score; `pilot/` is not part of the 500 |
| `verification/` | the offline check and the exported traces |
| `tests/` | unit tests for names, versions, provenance and oracle |
| `requirements.lock.txt` | the exact package versions used for all 500 runs |

The tags `v0.1.0` to `v0.5.0` mark the code of each measured release. The version in `pyproject.toml` was never bumped.

## Licence

The code is under the [MIT licence](LICENSE). The data, and the advisory text quoted in the reports and traces, keep the licences of their sources: see [`data/README.md`](data/README.md).

I used AI assistants throughout this project, including implementation, analysis and writing.
