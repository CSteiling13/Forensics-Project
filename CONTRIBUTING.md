# How we work on this project

There are two of us working in this repository at the same time. These are the rules we set so we don't build the same thing twice or overwrite each other's work.

## One issue, one person

1. Pick an issue that nobody is assigned to. If there's no issue for what you want to do, write one first. Say what it's for, which module it belongs in, and how we'll know it's done.
2. Assign yourself before you start. Once an issue is assigned, the other person leaves it alone.
3. If your issue turns out to need a change to something another open issue covers, say so on the issue before you make the change.

## One branch per issue

```bash
git switch main
git pull
git switch -c <issue-number>-short-name
```

Don't commit straight to `main`. Keep commits small, and say in each message what changed and why.

## Before you push

```bash
uv sync
uv run ruff format .
uv run ruff check .
uv run mypy
uv run pytest
```

All four checks have to pass. The tests also check coverage, which has to stay at 90% or more, and `tests/test_architecture.py` fails if a module imports a later step, if hashing, network calls or reading the environment happen outside the modules that are allowed to do them, or if two modules define a public function or class with the same name. If a check fails, fix the code, not the check.

## Pull requests

- Put `Closes #<issue-number>` in the description, and say what you checked and what you didn't.
- Merge it with "Squash and merge" once the checks are green. Have the other person look at it first when they can.
- After it's merged, run `git switch main && git pull` before starting anything else.

## Where code goes

Each step of the tool has its own module. They're listed under "How it works" in the README. Before you add a function, look for one that already does the job and extend it. Don't add a second way to hash, read a capture, build flows, compute features or set a threshold.

A few files are used by every step. Only change them after we've agreed on the issue, and do it in a pull request of its own:

- `src/ntad/contracts.py`
- `src/ntad/registry.py`
- `pyproject.toml` and `uv.lock`

## Evidence and data

- Captures and datasets stay out of the repository. The only exception is the small demo files in `data/`.
- Only open a capture through `ntad.integrity`. Never write to one, and hash it before and after reading it.
- No passwords, keys or machine addresses in the repository.
