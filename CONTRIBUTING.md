# Contributing to NetBaseline

Thank you for your interest in contributing to **NetBaseline**!

## Development Setup

```powershell
git clone https://github.com/danielharderpi-png/NetBaseline.git
cd NetBaseline
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Running Tests

Before opening a pull request, make sure the test suite passes:

```powershell
python -m unittest discover -s tests -v
```

## Guidelines

* **Stay Non-Destructive**: NetBaseline is strictly a read-only security auditing tool. Do not introduce exploitation payloads, denial-of-service probes, or configuration-mutating behavior.
* **Keep Changes Focused**: Submit one logical change or fix per pull request, with unit tests covering new behavior or bug fixes.
* **Plain-English Clarity**: When adding new port findings or risk rules in `translator.py` or `scoring.py`, include clear non-technical explanations for Client Mode and executive reports.
* **Update Documentation**: Update `README.md` or `CHANGELOG.md` if your change adds user-facing features or alters build/usage steps.
