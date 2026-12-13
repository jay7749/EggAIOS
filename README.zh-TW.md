# EggAIOS - 多 AI 協作核心（Alpha）

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

> **狀態：Alpha `v0.2.0-alpha.1`** - Windows 10/11 - 僅本機 - [English](README.md)
> 姊妹專案：[EggAIOS CLI Console](https://github.com/jay7749/EggAIOS-CLI-Console)（AI CLI 統一監控台）

Claude Code、Codex、Antigravity 同時修改同一個專案時，會互相覆蓋、重複說明脈絡浪費 Token，也沒人知道誰負責哪些檔案。
**EggAIOS 是它們之間的協作層**：共用看板，每個 AI 寫檔前必須先「認領」範圍、持續心跳、由「另一個」AI 交叉審查，額度用完時以書面檢查點交接。

## 目前已可用（`VERIFY.cmd`：69 項離線測試；`DEMO.cmd`）

- **任務看板與獨占寫入認領**：第二個寫入者會被拒絕。
- **禁止自我審查**：交叉審查必須由另一個代理提出。
- **代理憑證**以 Windows DPAPI 保護；簽發／輪替須提供**你自己設定**的操作者金鑰（金鑰錯誤即拒絕）。
- **心跳、過期認領復原、fencing token、埠號租約**、額度交接與書面交接。
- **Git 鎖守門與工作樹認領**、**額度自動暫停／恢復監看**（零 AI 成本）。
- **全部是 CLI（`COORD.cmd`）**，任何能執行 shell 指令的 AI 都能參與，見 [docs/AGENT_PLAYBOOK.md](docs/AGENT_PLAYBOOK.md)。

## 尚未完成（誠實揭露）

- **尚未在本版驗證三個真實 AI 會員的端到端自主協作。** 示範與測試不使用任何 AI，只證明協作規則本身。
- 沒有會自動「啟動」三個 AI 的派發器（私有主庫有未完成版本，未納入）。
- 本次抽離不含網頁儀表板。
- 僅支援 Windows；`tools/coord.py` 內的種子代理只是範例，請自行修改。
- 核心錯誤訊息多為繁體中文（英文化是很好的第一個貢獻）。
- 69 項測試只是私有測試集的子集（僅保留不依賴已移除模組者）。

## 安裝與使用

需求：Windows 10/11 x64、Python 3.12 x64（含 `py` 啟動器）、Git。

```bat
INSTALL.cmd   REM 建立隔離 .local\venv 並安裝雜湊鎖定套件（不需管理員、不動登錄檔）
VERIFY.cmd    REM 69 項離線測試
DEMO.cmd      REM 在暫存資料夾示範：認領 -> 進度 -> 交叉審查 -> 交接
COORD.cmd status
UNINSTALL.cmd REM 移除 .local\venv（刪除整個資料夾即完全移除）
```

實際使用前請設定你自己的 `EGG_OPERATOR_OVERRIDE_KEY`（見 [.env.example](.env.example)），切勿提交到版本庫。

## 授權
Apache License 2.0，見 [LICENSE](LICENSE)、[NOTICE](NOTICE)。廠商名稱為其所有人之商標，本專案與其無隸屬關係。
