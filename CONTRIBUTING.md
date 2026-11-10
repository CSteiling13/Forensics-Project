# Working on this project

Two of us work on this repository at the same time. These steps keep us from building the same thing twice or overwriting each other.

## One issue, one owner

1. Pick an issue nobody is assigned to. If the work has no issue, write one first: what it is for, which module it belongs in, and what "done" means.
2. Assign yourself before you start. An assigned issue belongs to that person and the other one leaves it alone.
3. If your issue turns out to need a change in something another open issue covers, say so on the issue before making it.

## One branch per issue

```bash
git switch main
git pull
git switch -c <issue-number>-short-name
```

Never commit on `main`. Keep commits small, and say in each message what changed and why.

## Before you push

```bash
uv sync
uv run ruff format .
uv run ruff check .
uv run mypy
uv run pytest
```

All four checks must pass. The tests include coverage (at least 90%) and `tests/test_architecture.py`, which fails if code is in the wrong module. If a check fails, fix the change, not the check.

## Pull requests

- Put `Closes #<issue-number>` in the description, and say what you checked and what you did not.
- The other person reviews and merges, with "Squash and merge". Nobody merges their own pull request.
- Delete the branch after the merge, then `git switch main && git pull` before starting anything else.

## Where code goes

Each stage has one module, listed under "Repository layout" in the README. Before adding a function, look for one that already does the job and extend it. Do not add a second way to hash, read a capture, build flows, compute features or set a threshold.

These files are shared by every stage. Change them only after agreeing on the issue, and in a pull request of their own:

- `src/ntad/contracts.py`
- `src/ntad/registry.py`
- `pyproject.toml` and `uv.lock`

## Evidence and data

- Captures and datasets stay out of the repository, apart from the small demo files in `data/`.
- A capture is opened only through `ntad.integrity`, never written to, and hashed before and after it is read.
- No passwords, keys or machine addresses in the repository.
