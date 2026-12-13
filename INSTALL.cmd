@echo off
@rem SPDX-License-Identifier: Apache-2.0
setlocal
cd /d "%~dp0"
if not exist ".local\venv\Scripts\python.exe" py -3.12 -m venv ".local\venv"
if not exist ".local\venv\Scripts\python.exe" exit /b 1
".local\venv\Scripts\python.exe" -m pip install --only-binary=:all: --require-hashes -r requirements.lock
exit /b %errorlevel%
