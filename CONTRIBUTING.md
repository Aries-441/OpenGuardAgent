# Contributing to OpenGuardAgent

First off, thank you for considering contributing to OpenGuardAgent! It's people like you that make open source such a fantastic community.

## Where to Start

- **Bug Reports**: If you find a bug, please open an issue and include as much detail as possible (e.g., OS, Python version, error stack trace).
- **Feature Requests**: We welcome ideas! Open an issue to discuss your proposal before starting significant work.
- **Pull Requests**: For small fixes (typos, minor bugs), feel free to open a PR directly. For larger changes, please discuss them in an issue first.

## Development Setup

1. Fork and clone the repository.
2. We recommend using a virtual environment.
3. Install the project in editable mode:
   ```bash
   pip install -e .
   ```
4. Run tests before submitting a PR:
   ```bash
   pytest tests/
   ```

## Code Style

- We follow PEP 8 standards.
- Please use type hints (`typing`) wherever possible.
- Keep the `cli.py` clean; avoid adding complex logic directly into the CLI layer.

Thank you!
