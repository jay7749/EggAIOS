# Third-party licenses

Nothing is bundled. `requirements.lock` is shared with EggAIOS CLI Console; the coordination core itself imports only the
Python standard library plus `fastapi` (and its dependencies). All locked packages are MIT, BSD-3-Clause, Apache-2.0, PSF-2.0 or MPL-2.0 (certifi, unmodified).
The full table with versions is in https://github.com/jay7749/EggAIOS-CLI-Console/blob/main/THIRD_PARTY_LICENSES.md.
`playwright` and `opentelemetry-api` are present in the lock file but not imported by this project.
