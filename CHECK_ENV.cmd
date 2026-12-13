@echo off
@rem SPDX-License-Identifier: Apache-2.0
chcp 65001 >nul
setlocal
where git >nul 2>&1 && (for /f "delims=" %%v in ('git --version') do echo [OK] %%v) || echo [MISSING] git
py -3.12 --version >nul 2>&1 && (for /f "delims=" %%v in ('py -3.12 --version') do echo [OK] %%v) || echo [MISSING] Python 3.12 x64 with py launcher
exit /b 0
