@echo off
@rem SPDX-License-Identifier: Apache-2.0
setlocal
cd /d "%~dp0"
if not exist ".local\venv\Scripts\python.exe" (
  call INSTALL.cmd
  if errorlevel 1 exit /b 1
)
set PYTHONIOENCODING=utf-8
".local\venv\Scripts\python.exe" -m unittest discover tests
exit /b %errorlevel%
