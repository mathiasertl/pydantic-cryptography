# AGENTS.md — pydantic-cryptography

## Overview

A typed Python library of [Pydantic](https://docs.pydantic.dev/latest/) models that wrap
[cryptography](https://cryptography.io/en/latest/) objects, so that they can be validated and serialized. The
package manager is **`uv`**.

The only runtime dependencies are `cryptography` and `pydantic`. Do not add others without a good reason, and
ask first.

## Critical rules

- Use only primitives from `cryptography`. Never implement custom cryptography.
- Use only the Pydantic v2 API.
- Follow the relevant standards (e.g. RFC 5280 for X.509). Reference the RFC section in a comment where the code
  implements or enforces one.
- When you are not sure how `cryptography` or Pydantic behave, look it up in their current documentation. The
  behavior has to be the same for all supported versions.

## Directory layout

```
pydantic_cryptography/     # the library
  base/                    # base classes, reusable type aliases and validators
  x509/                    # models for cryptography.x509
tests/                     # mirrors the layout of the library
  assertions.py            # assertion helpers for models
docs/                      # Sphinx documentation
```

Modules mirror the import path in `cryptography`: a model for a class in `cryptography.x509` is in
`pydantic_cryptography.x509`.

## Conventions for models

- A model is named like the class it wraps, plus `Model`: `NameAttributeModel` wraps `x509.NameAttribute`.
- Models inherit from `CryptographyModel`, or from `CryptographyRootModel` if they wrap a single value, such as a
  list.
- `model_validate()` accepts the wrapped `cryptography` object. Use a `model_validator(mode="before")` to convert
  it, and return any other input unchanged.
- The `cryptography` property returns the equivalent `cryptography` object.
- Models can be serialized to JSON and back without losing information. Represent values that JSON does not
  support as strings, e.g. object identifiers as dotted strings and bytes as base64.
- Validators raise `ValueError` with a message that names the invalid value.
- Put validators and annotated types used by more than one model in `base/`.
- Export public models in the `__init__.py` of their package, including `__all__`.

## Tests

- Use `assert_cryptography_model()` to test valid input. It tests conversion in both directions and JSON
  serialization. Pass `has_equality=False` if the wrapped class does not implement `__eq__`, and compare the
  relevant attributes in the test instead.
- Use `assert_validation_errors()` to test invalid input.
- Examples in docstrings and in `docs/*.rst` are run as doctests.
- Tests run in random order and must not depend on each other.
- Test coverage must be 100%, or the test run fails. Do not exclude code from coverage just to achieve this.

## Commands

Run all commands from the root of the worktree you are working in.

```bash
uv sync                      # set up the environment
uv run ruff format .         # format code (line length 100)
uv run ruff check --fix .    # lint
uv run mypy .
uv run pytest                # includes doctests and coverage
uv run make -C docs html
uv run make -C docs spelling # requires the enchant C library
```

Add correct words that the spell checker does not know to `docs/spelling_wordlist.txt`.

## Documentation

- Public models, types and validators are included in the documentation in `docs/`.
- Documentation of a model includes an example that parses a `cryptography` object.
- Link to classes from `cryptography` with the `cg` prefix: ``:py:class:`~cg:cryptography.x509.Name` ``.

## Supported dependency versions

The supported versions of Python, `cryptography` and Pydantic are set in several places, which must match:

- `requires-python`, `dependencies`, `classifiers`, `[dependency-groups]` and `[tool.uv]` in `pyproject.toml`
- the matrix and the `NEWEST_*` variables in `.github/workflows/tests.yml`

The newest version of `cryptography` and Pydantic supported by one release must also be supported by the next one,
so that users can upgrade this library and the dependency independently. Only older versions can be dropped.

## Workflow

- Work on a feature or bugfix starts with a GitHub issue and is merged with a pull request.
- Every branch has its own git worktree in `.claude/worktrees/`, which is ignored by git. Each worktree needs its
  own virtualenv, so run `uv sync` in every new one.
- Branches are named `feature/<version>-<description>` or `bugfix/<version>-<description>`.

## Version and changelog

The version under development is the topmost version in `docs/changelog.rst`.

Changes relevant to users are listed there, with a link to the issue they resolve:

```rst
* Add support for XYZ (fixes `#123 <https://github.com/mathiasertl/pydantic-cryptography/issues/123>`_).
```

## Definition of done

- The change has tests, and public functionality is documented.
- Changes relevant to users are in the changelog.
- `ruff`, `mypy`, `pytest` and both documentation builds pass, without new warnings.
