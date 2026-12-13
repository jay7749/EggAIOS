@echo off
@rem SPDX-License-Identifier: Apache-2.0
setlocal
cd /d "%~dp0"
echo Your coordination data lives in .local\coordination (or EGG_COORD_DIR); it is NOT touched here.
set /p CONFIRM="Remove .local\venv now? (y/N): "
if /i "%CONFIRM%"=="y" (
  if exist ".local\venv" rmdir /s /q ".local\venv"
  echo Removed .local\venv.
) else (
  echo Cancelled.
)
exit /b 0
