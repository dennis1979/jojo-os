# 參與貢獻指南（Contributing to JoJo / jojo-os）

感謝你對 **JoJo（`jojo-os`）** 的興趣！這個專案正在探索 AI 時代新一代作業系統的安全模型、隔離架構與開放式信任體系，歡迎系統開發者、資安研究員、AI 工程師與對 OS 架構有想法的夥伴一起參與。

## 你可以如何參與

* **架構討論與 RFC**：閱讀 [docs/architecture-rfc.zh-TW.md](docs/architecture-rfc.zh-TW.md)（或 [英文版](docs/architecture-rfc.md)），歡迎開 Issue 挑戰安全假設、提出新的攻擊場景或改進架構設計。
* **安全規則與紅隊測資**：為 `prototype/auditor.py` 補充更多靜態逃逸偵測規則或對抗性提示詞注入（Prompt Injection）測試案例。
* **原型實作演進**：協助將目前的 Python 概念驗證推進到真正的密碼學簽章（Ed25519）、Wasm / MicroVM 沙盒整合，或地端模型意圖編譯器。

## 開發與測試流程

本專案原型目前採零外部依賴設計（僅需 Python 3.10+）：

1. Fork 本專案並建立你的功能分支：
   ```bash
   git checkout -b feat/your-feature-name
   ```
2. 撰寫程式碼與對應單元測試。
3. 提交前請確認全部自動化測試通過：
   ```bash
   python3 -m unittest discover -s prototype -v
   ```
4. 發起 Pull Request，簡述你的改動動機、威脅模型考量與測試結果。

## 核心設計原則

所有貢獻請盡量遵守專案的四條安全底線：
1. **預設拒絕（Default-Deny）**：未在 Capability Manifest 明確宣告的資源與系統呼叫一律拒絕。
2. **確定性把關（Deterministic Enforcement）**：安全紅線必須由確定性規則引擎強制執行，不單獨依賴機率性 AI 自我約束。
3. **可驗證開放（Sealed yet User-Owned）**：底層架構封閉隔離，但程式碼開源、審計透明、信任政策歸屬使用者。
4. **最小依賴與可重現性**：保持核心驗證邏輯精簡、清晰、可重現。
