# Snapshot sources and licences

`depguard.db` is a SQLite snapshot of public data about 30 Python packages, taken on 9 December 2026 and then frozen. Its SHA-256 is in `snapshot_meta.json`. It is a fixed test set, not a source of current security information.

The MIT licence of this repository does not cover the content below, which keeps the licence of its source. The same applies to the parts of it quoted in `benchmarks/` and `verification/traces/`.

## Advisories

1,023 records, fetched through the [OSV.dev](https://osv.dev/) API. All three sources are licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

| records | source |
|---|---|
| `GHSA-…` (528) | [GitHub Advisory Database](https://github.com/advisories). Each record is at `https://github.com/advisories/<id>` |
| `PYSEC-…` (493) | [PyPI Advisory Database](https://github.com/pypa/advisory-database) |
| `OSV-…` (2) | [OSS-Fuzz vulnerabilities](https://github.com/google/oss-fuzz-vulns) |

**Changes made:** records are stored as database rows with only the fields DepGuard uses. Summaries are cut at 500 characters, severities are reduced to one word per record, and affected ranges and versions are kept only for the PyPI package in question. The descriptions are complete.

Some descriptions include proof-of-concept code. One PyJWT advisory, [GHSA-ffqj-6fqr-9h24](https://github.com/advisories/GHSA-ffqj-6fqr-9h24), contains a sample EC private key, and another, [GHSA-pxh4-856f-4h89](https://github.com/advisories/GHSA-pxh4-856f-4h89), a sample token. Both are part of the published advisories and are not credentials of this project. Secret scanners may flag them.

## Package metadata and release notes

Versions, upload dates, Python requirements and summaries come from the [PyPI](https://pypi.org/) JSON API. Release notes come from the GitHub releases of each project. Where those were not available, the snapshot has the first 4,000 characters of the project description on PyPI. These texts belong to the authors of each project.

| package | project | project licence | notes in the snapshot |
|---|---|---|---|
| aiohttp | [aio-libs/aiohttp](https://github.com/aio-libs/aiohttp) | Apache-2.0 AND MIT | 12 GitHub releases |
| celery | [celery/celery](https://github.com/celery/celery) | BSD-3-Clause | 12 GitHub releases |
| certifi | [certifi/python-certifi](https://github.com/certifi/python-certifi) | MPL-2.0 | PyPI description |
| click | [pallets/click](https://github.com/pallets/click) | BSD-3-Clause | 12 GitHub releases |
| cryptography | [pyca/cryptography](https://github.com/pyca/cryptography) | Apache-2.0 OR BSD-3-Clause | PyPI description |
| Django | [django/django](https://github.com/django/django) | BSD-3-Clause | PyPI description |
| fastapi | [fastapi/fastapi](https://github.com/fastapi/fastapi) | MIT | 12 GitHub releases |
| Flask | [pallets/flask](https://github.com/pallets/flask) | BSD-3-Clause | 12 GitHub releases |
| gunicorn | [benoitc/gunicorn](https://github.com/benoitc/gunicorn) | MIT | 10 GitHub releases |
| httpx | [encode/httpx](https://github.com/encode/httpx) | BSD-3-Clause | 12 GitHub releases |
| idna | [kjd/idna](https://github.com/kjd/idna) | BSD-3-Clause | 3 GitHub releases |
| Jinja2 | [pallets/jinja](https://github.com/pallets/jinja) | BSD-3-Clause | 12 GitHub releases |
| lxml | [lxml/lxml](https://github.com/lxml/lxml) | BSD-3-Clause | PyPI description |
| mcp | [modelcontextprotocol/python-sdk](https://github.com/modelcontextprotocol/python-sdk) | MIT | 12 GitHub releases |
| openai | [openai/openai-python](https://github.com/openai/openai-python) | Apache-2.0 | 11 GitHub releases |
| paramiko | [paramiko/paramiko](https://github.com/paramiko/paramiko) | LGPL-2.1 | PyPI description |
| pillow | [python-pillow/Pillow](https://github.com/python-pillow/Pillow) | MIT-CMU | 12 GitHub releases |
| pydantic | [pydantic/pydantic](https://github.com/pydantic/pydantic) | MIT | 12 GitHub releases |
| PyJWT | [jpadilla/pyjwt](https://github.com/jpadilla/pyjwt) | MIT | 12 GitHub releases |
| python-multipart | [Kludex/python-multipart](https://github.com/Kludex/python-multipart) | Apache-2.0 | 12 GitHub releases |
| PyYAML | [yaml/pyyaml](https://github.com/yaml/pyyaml) | MIT | 4 GitHub releases |
| redis | [redis/redis-py](https://github.com/redis/redis-py) | MIT | 12 GitHub releases |
| requests | [psf/requests](https://github.com/psf/requests) | Apache-2.0 | 12 GitHub releases |
| sentry-sdk | [getsentry/sentry-python](https://github.com/getsentry/sentry-python) | MIT | 12 GitHub releases |
| setuptools | [pypa/setuptools](https://github.com/pypa/setuptools) | MIT | PyPI description |
| SQLAlchemy | [sqlalchemy/sqlalchemy](https://github.com/sqlalchemy/sqlalchemy) | MIT | PyPI description |
| starlette | [Kludex/starlette](https://github.com/Kludex/starlette) | BSD-3-Clause | 12 GitHub releases |
| urllib3 | [urllib3/urllib3](https://github.com/urllib3/urllib3) | MIT | 12 GitHub releases |
| uvicorn | [Kludex/uvicorn](https://github.com/Kludex/uvicorn) | BSD-3-Clause | 12 GitHub releases |
| Werkzeug | [pallets/werkzeug](https://github.com/pallets/werkzeug) | BSD-3-Clause | 12 GitHub releases |

If you maintain one of these projects and want its text removed, open an issue.
