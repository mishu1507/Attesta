# Contributing to Attesta

Try the [isolated demo](README.md#try-five-synthetic-servers). A useful first contribution is a documentation correction, an accessibility fix or a regression test with synthetic data. Discuss large changes in an issue before implementation.

Use a feature branch, Python 3.11+ in a virtual environment and Node 22.12+. From the repository root run

```sh
python -m pip install -e ".[dev]"
python -m pytest -q
(cd frontend && npm ci && npm run build)
python scripts/build_release.py
python scripts/check_secrets.py
```

Run the secret check again after staging. Include expected behavior and tests in your pull request. Keep local workflows usable without provider tokens. Include fixed, affected and missing-evidence cases for rule changes. Never commit customer observations or secrets. Use the [security policy](SECURITY.md) for private reports.

Follow the [code of conduct](CODE_OF_CONDUCT.md). Submit only changes you have the right to contribute under [Apache 2.0](LICENSE).
