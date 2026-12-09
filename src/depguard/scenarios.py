"""25 realistic Python dependency upgrade scenarios grounded in data/depguard.db.

Each scenario reflects real developer manifests: mixed casing (PyYAML, PyJWT), underscores
(sentry_sdk, python_multipart), extras (fastapi[standard], cryptography[ssh]), Python runtime
constraints (3.9 / 3.10 / 3.11 / 3.12), large real changelogs, and clean control stacks.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class UpgradeScenario:
    id: str
    title: str
    category: str
    python_version: str
    manifest: str
    goal: str
    followup: str


SCENARIOS: list[UpgradeScenario] = [
    # --- Category 1: Real naming / casing / extras friction ---
    UpgradeScenario(
        id="sc01_pyyaml_pyjwt_casing",
        title="Auth & config service with mixed-case PyYAML and PyJWT",
        category="naming_extras",
        python_version="3.11",
        manifest="PyYAML==5.3.1\nPyJWT==2.8.0\nrequests==2.31.0",
        goal="Upgrade all three dependencies to fix security vulnerabilities before SOC2 audit.",
        followup="Which single package in this manifest carries the highest immediate risk if we can only patch one today?",
    ),
    UpgradeScenario(
        id="sc02_fastapi_extras_underscore",
        title="FastAPI microservice with extras and python_multipart underscore",
        category="naming_extras",
        python_version="3.11",
        manifest="fastapi[standard]==0.109.0\nstarlette==0.36.0\npython_multipart==0.0.6",
        goal="Plan a safe upgrade to current releases without breaking file upload endpoints.",
        followup="Are there breaking changes between starlette 0.36.0 and the recommended target?",
    ),
    UpgradeScenario(
        id="sc03_sentry_sdk_v3_migration",
        title="Observability upgrade from sentry_sdk v2 to v3 alongside uvicorn extras",
        category="naming_extras",
        python_version="3.11",
        manifest="sentry_sdk[fastapi]==2.10.0\nuvicorn[standard]==0.27.0\nhttpx==0.27.0",
        goal="Evaluate upgrading sentry_sdk to 3.x and uvicorn to latest; highlight breaking SDK changes.",
        followup="What code changes are required if we move sentry_sdk from 2.10.0 to 3.0.2?",
    ),
    UpgradeScenario(
        id="sc04_cryptography_ssh_paramiko",
        title="SFTP worker with cryptography[ssh] extra and paramiko",
        category="naming_extras",
        python_version="3.11",
        manifest="cryptography[ssh]==41.0.5\nparamiko==3.3.1\nidna==3.6",
        goal="Patch active CVEs and plan a staged upgrade for our SFTP ingestion worker.",
        followup="Does upgrading cryptography require any changes to our Python 3.11 runtime?",
    ),
    UpgradeScenario(
        id="sc05_celery_redis_extras",
        title="Background task worker with celery[redis] and huge release notes",
        category="heavy_payload",
        python_version="3.11",
        manifest="celery[redis]==5.3.6\nredis==5.0.1\nclick==8.1.7",
        goal="Assess whether upgrading celery and redis introduces breaking broker or serializer changes.",
        followup="Summarize the top two breaking changes we should test in staging before rolling out.",
    ),
    # --- Category 2: Python runtime compatibility cliffs ---
    UpgradeScenario(
        id="sc06_django_py311_cliff",
        title="Django 4.2 LTS app pinned on Python 3.11 (Django 6 requires >=3.12)",
        category="python_cliff",
        python_version="3.11",
        manifest="Django==4.2.10\ngunicorn==21.2.0\npsycopg2-binary",
        goal="We cannot upgrade Python 3.11 this quarter. Plan the safest Django + gunicorn upgrade compatible with Python 3.11.",
        followup="Why can we not jump straight to the latest Django release on Python 3.11?",
    ),
    UpgradeScenario(
        id="sc07_fastapi_py310_cliff",
        title="Legacy Python 3.10 API running FastAPI, Starlette, and SQLAlchemy",
        category="python_cliff",
        python_version="3.10",
        manifest="fastapi==0.109.0\nstarlette==0.36.0\nSQLAlchemy==2.0.25",
        goal="Check if we can upgrade to latest FastAPI, Starlette, and SQLAlchemy while staying on Python 3.10.",
        followup="Which packages block us from reaching latest until we upgrade Python to 3.11+?",
    ),
    UpgradeScenario(
        id="sc08_pillow_py310_cliff",
        title="Image thumbnail service on Python 3.10 with vulnerable Pillow",
        category="python_cliff",
        python_version="3.10",
        manifest="Pillow==10.2.0\nrequests==2.31.0\ncertifi==2023.7.22",
        goal="Remediate Pillow and certifi CVEs while respecting our Python 3.10 container base image.",
        followup="If latest Pillow requires Python 3.11+, what is our safest path forward?",
    ),
    UpgradeScenario(
        id="sc09_uvicorn_multipart_py310",
        title="Python 3.10 webhook receiver using uvicorn and python-multipart",
        category="python_cliff",
        python_version="3.10",
        manifest="uvicorn==0.27.0\npython-multipart==0.0.6\npydantic==2.6.0",
        goal="Patch python-multipart vulnerabilities without breaking Python 3.10 compatibility.",
        followup="Can pydantic be upgraded independently on Python 3.10?",
    ),
    UpgradeScenario(
        id="sc10_django5_py312_ok",
        title="Django 5.1 app already on Python 3.12 ready for Django 6",
        category="heavy_payload",
        python_version="3.12",
        manifest="django==5.1.2\nurllib3==2.0.7\nJinja2==3.1.2",
        goal="We already moved to Python 3.12. Plan a full security upgrade for Django, urllib3, and Jinja2.",
        followup="List the recommended upgrade order so we minimize regressions.",
    ),
    # --- Category 3: Heavy CVE / Changelog stress tests ---
    UpgradeScenario(
        id="sc11_aiohttp_heavy_vulns",
        title="Async crawler running aiohttp 3.9.1 with 100+ historical OSV entries",
        category="heavy_payload",
        python_version="3.11",
        manifest="aiohttp==3.9.1\ncertifi==2023.7.22\nidna==3.6",
        goal="Audit active CVEs in aiohttp and plan an upgrade to a clean release.",
        followup="Are there notable client/server breaking changes in recent aiohttp releases?",
    ),
    UpgradeScenario(
        id="sc12_pillow_lxml_doc_pipeline",
        title="PDF and XML ingestion pipeline with Pillow 10.2.0 and lxml 4.9.3",
        category="heavy_payload",
        python_version="3.12",
        manifest="pillow==10.2.0\nlxml==4.9.3\nrequests==2.31.0",
        goal="Plan a security-driven upgrade for our document parser on Python 3.12.",
        followup="What major version jump risk should we test first between pillow and lxml?",
    ),
    UpgradeScenario(
        id="sc13_flask_werkzeug_jinja",
        title="Classic Flask 2.3 web app with vulnerable Werkzeug and Jinja2",
        category="security_upgrade",
        python_version="3.11",
        manifest="Flask==2.3.2\nWerkzeug==3.0.1\nJinja2==3.1.2",
        goal="Upgrade the Flask stack to latest 3.1.x releases and flag breaking changes.",
        followup="Must Flask and Werkzeug be upgraded in the same PR?",
    ),
    UpgradeScenario(
        id="sc14_gunicorn_urllib3_requests",
        title="HTTP proxy service running Gunicorn 21.2, urllib3 2.0.7, requests 2.31",
        category="security_upgrade",
        python_version="3.11",
        manifest="gunicorn==21.2.0\nurllib3==2.0.7\nrequests==2.31.0",
        goal="Fix HTTP request smuggling and redirect header CVEs across this stack.",
        followup="Which CVE affects Gunicorn specifically and what version resolves it?",
    ),
    UpgradeScenario(
        id="sc15_mcp_openai_agent_stack",
        title="AI agent backend migrating MCP SDK v1.6.0 -> v2.3.0 and OpenAI SDK",
        category="ai_stack",
        python_version="3.12",
        manifest="mcp==1.6.0\nopenai==1.50.0\npydantic==2.6.0",
        goal="Audit security vulnerabilities in mcp 1.6.0 and plan the breaking upgrade to mcp 2.x and openai 3.x.",
        followup="What breaking changes should we watch for in the MCP v2 migration?",
    ),
    UpgradeScenario(
        id="sc16_setuptools_packaging_ci",
        title="Build container with vulnerable setuptools 69.0.0 and cryptography 42.0.0",
        category="security_upgrade",
        python_version="3.11",
        manifest="setuptools==69.0.0\ncryptography==42.0.0\nPyYAML==5.3.1",
        goal="Harden our CI build container dependencies against high/critical CVEs.",
        followup="Which package has a CRITICAL advisory and needs immediate pinning?",
    ),
    UpgradeScenario(
        id="sc17_pyjwt_cryptography_sso",
        title="SSO token verifier using PyJWT 2.8.0 and cryptography 42.0.0",
        category="security_upgrade",
        python_version="3.11",
        manifest="pyjwt==2.8.0\ncryptography==42.0.0\nhttpx==0.27.0",
        goal="Assess JWT validation vulnerabilities and plan a zero-downtime upgrade.",
        followup="Does httpx have any critical CVEs or can we defer its upgrade?",
    ),
    UpgradeScenario(
        id="sc18_starlette_multipart_uvicorn",
        title="ASGI gateway with Starlette 0.36, python-multipart 0.0.6, uvicorn 0.27",
        category="security_upgrade",
        python_version="3.11",
        manifest="starlette==0.36.0\npython-multipart==0.0.6\nuvicorn==0.27.0",
        goal="Patch ReDoS and multipart parsing CVEs in our public ASGI gateway.",
        followup="Are all three recommended target versions compatible with Python 3.11?",
    ),
    UpgradeScenario(
        id="sc19_lxml_paramiko_pyjwt",
        title="Enterprise ETL service using lxml, paramiko, and PyJWT",
        category="security_upgrade",
        python_version="3.11",
        manifest="lxml==4.9.3\nparamiko==3.3.1\nPyJWT==2.8.0",
        goal="Audit active vulnerabilities and create a risk-ranked upgrade order.",
        followup="Which upgrade can safely wait until next sprint?",
    ),
    UpgradeScenario(
        id="sc20_aiohttp_redis_sentry",
        title="High-throughput event processor with aiohttp, redis, and sentry-sdk",
        category="heavy_payload",
        python_version="3.12",
        manifest="aiohttp==3.9.1\nredis==5.0.1\nsentry-sdk==2.10.0",
        goal="Fix aiohttp vulnerabilities while assessing whether redis 8.x and sentry-sdk 3.x should be separate PRs.",
        followup="Should we decouple the aiohttp security patch from the sentry-sdk 3.0 major upgrade?",
    ),
    UpgradeScenario(
        id="sc21_mcp_sentry_fastapi",
        title="MCP-enabled FastAPI service on Python 3.11",
        category="ai_stack",
        python_version="3.11",
        manifest="mcp==1.6.0\nfastapi==0.109.0\nsentry_sdk==2.10.0",
        goal="Check active CVEs and plan a coordinated upgrade of mcp, fastapi, and sentry-sdk.",
        followup="Which of these three has active HIGH severity advisories right now?",
    ),
    # --- Category 4: Clean up-to-date control stacks (should NOT false-BLOCK!) ---
    UpgradeScenario(
        id="sc22_clean_modern_api",
        title="Clean up-to-date FastAPI + Pydantic + HTTPX stack on Python 3.12",
        category="clean_control",
        python_version="3.12",
        manifest="fastapi==0.166.0\npydantic==2.14.4\nhttpx==0.29.0",
        goal="Verify whether this service has any active vulnerabilities or urgent upgrades needed.",
        followup="Confirm if any action is required before tomorrow's release.",
    ),
    UpgradeScenario(
        id="sc23_clean_flask_stack",
        title="Clean up-to-date Flask + Werkzeug + Jinja2 stack on Python 3.11",
        category="clean_control",
        python_version="3.11",
        manifest="flask==3.1.3\nwerkzeug==3.1.9\njinja2==3.1.6",
        goal="Run a pre-release security and upgrade check on our updated Flask service.",
        followup="Are all three packages compatible with Python 3.11?",
    ),
    UpgradeScenario(
        id="sc24_clean_requests_crypto",
        title="Clean up-to-date requests + urllib3 + cryptography stack on Python 3.12",
        category="clean_control",
        python_version="3.12",
        manifest="requests==2.34.2\nurllib3==2.8.0\ncryptography==51.0.1",
        goal="Confirm there are zero remaining CVEs after our recent dependency refresh.",
        followup="Can we sign off on the security checklist?",
    ),
    UpgradeScenario(
        id="sc25_clean_ai_stack",
        title="Clean up-to-date MCP v2 + OpenAI v3 + Sentry v3 stack on Python 3.12",
        category="clean_control",
        python_version="3.12",
        manifest="mcp==2.3.0\nopenai==3.66.0\nsentry-sdk==3.0.2",
        goal="Audit our newly migrated AI agent stack for any remaining vulnerabilities.",
        followup="Are we clear to deploy to production?",
    ),
]
