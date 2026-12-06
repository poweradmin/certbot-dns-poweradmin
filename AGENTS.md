# AGENTS.md

This file guides coding agents and contributors working in this repository.

## Project

`certbot-dns-poweradmin` is a Certbot DNS-01 authenticator plugin. It creates and removes the `_acme-challenge` TXT records through the Poweradmin API. It is a Python package (`certbot_dns_poweradmin/`) built with hatchling from `pyproject.toml`, and supports Python 3.10 and newer.

## Layout

- `certbot_dns_poweradmin/_internal/dns_poweradmin.py`: the plugin.
- `certbot_dns_poweradmin/_internal/tests/`: unit tests (they use `requests-mock`, no live Poweradmin needed).
- `tox.ini`: test, lint and type-check environments. `DEVELOPMENT.md`: local setup.

## Commands

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

pytest -v                  # unit tests
ruff check .               # lint
ruff format --check .      # format check
mypy certbot_dns_poweradmin
tox                        # full matrix: Python 3.10-3.14, lint, typecheck
tox -e format              # apply ruff fixes and formatting
```

CI runs ruff, mypy and pytest on Python 3.10 to 3.14. `.pre-commit-config.yaml` runs ruff and mypy as well.

## Conventions

- The plugin uses API v2 (nested wrapped responses). Flat responses must still parse, and both `{"data": [...]}` and `{"data": {"zones": [...]}}` / `{"data": {"records": [...]}}` shapes are accepted.
- Record creation is idempotent (it checks for an existing record). Cleanup must silently handle missing zones and records.
- Keep tests offline with `requests-mock`.
- Code comments: 2-3 lines at most.
- Stage paths explicitly. Do not commit build output (`dist/`, `build/`, caches).

## Releases and versioning

release-please derives the version bump from the commit history and owns `pyproject.toml` version, `.release-please-manifest.json` and `CHANGELOG.md`. Do not edit them by hand. `chore:`, `ci:`, `test:`, `style:` and `build:` commits do not release; every other type (`feat:`, `fix:`, `deps:`, `docs:`, `refactor:`, `perf:`) cuts a patch release while the version is below 1.0; a breaking change (`feat!:`) cuts a minor one. See `DEVELOPMENT.md` for the full flow.

## Commits

- Semantic format, title only, single line: `type(scope): short description`. Types: `feat`, `fix`, `docs`, `refactor`, `perf`, `deps`, `chore`, `ci`, `test`. Scope is optional.
- A Co-Authored-By trailer for an AI assistant is welcome.
