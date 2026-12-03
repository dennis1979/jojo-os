# JoJo (`jojo-os`)

[English](README.md) | 繁體中文

> **Sealed yet User-Owned**：面向 AI 時代的新一代作業系統架構草案、Capability Manifest 規格與安全隔離最小原型。

傳統作業系統建立在「人類是可信任操作者，程式只是人類意志延伸」的假設之上。當操作主體轉變為機率性的 AI Agent、軟體大量由 AI 自動生成時，**人為誤操作、惡意程式碼與提示詞注入（Prompt Injection）**會讓傳統身分制權限模型全面失效。

**JoJo**（`jojo-os`）靈感來自「本體與替身、嚴格能力面板與絕對規則戰」的設計隱喻，探索一種全新的開源作業系統典範：**底層封閉隔離、主權歸屬使用者、透過獨立自動化審計建立信任**，並同時支撐「純 AI 無頭運作」與「人類半封閉 OaaS（OS as a Service）體驗切片」。

## 核心架構一覽

```text
┌──────────────────────────────────────────────────────────────────────┐
│  [意圖層 & Trusted UI]  自然語言 → 結構化計畫 → L0–L3 風險分流與核心審批  │
├─────────────────────────────────┬────────────────────────────────────┤
│  形態 A：純 AI 無頭模式          │  形態 B：人類半封閉 OaaS 切片       │
│  (Autonomous Agent + 拋棄沙盒)   │  (遊戲／音樂／創作，唯讀數位卡匣)     │
├─────────────────────────────────┴────────────────────────────────────┤
│  [極簡不可變微核心]  Capability 檢查 │ 資訊流汙染追蹤 │ 三段式可見度隔離  │
├──────────────────────────────────────────────────────────────────────┤
│  [加密個人資料保險庫 Vault]  系統與狀態徹底解耦，僅動態掛載受限虛擬視圖    │
└──────────────────────────────────────────────────────────────────────┘
        ▲ 上架前把關：開源可重現建置 ＋ 「無情第三者」聯邦自動化審計憑證
```

### 四大核心支柱
* **雙重安全防線**：上架前由獨立自動化審計節點（「無情第三者」）進行可重現建置比對、靜態指令逃逸檢查與紅隊提示詞注入壓測並簽發 **Behavioral Attestation**；執行期由核心層 **資訊流汙染追蹤（Taint Tracking）** 阻斷「讀取機密 Vault ＋ 接觸外部不可信資料 → 資料外洩」的受騙代理人攻擊。
* **極簡不可變微核心＋加密 Vault**：捨棄全域檔案系統，所有切片與 Agent 預設零權限，僅能存取 Manifest 明確宣告的虛擬視圖與網域白名單。
* **雙形態 OaaS 隔離與三段式可見度**：同一套底層同時支援純 AI 無頭模式與人類半封閉體驗切片；地端 AI 管家預設採 `on_demand`（按需喚醒），並提供硬體級 `blind`（盲區純淨模式）與強制綁定汙染追蹤的 `copilot` 模式。
* **L0–L3 風險分流與核心級 Trusted UI**：L0 靜默放行、L1 自動快照可一秒回滾、L2 由唯讀核心繪製參數雜湊綁定的審批卡片防竄改、L3 強制硬體生物辨識確認。

完整設計細節請見 **[docs/architecture-rfc.zh-TW.md](docs/architecture-rfc.zh-TW.md)**。

## 快速體驗（零外部依賴，僅需 Python 3.10+）

### 1. 執行一鍵攻防演練
親眼觀察核心如何攔截未達審計門檻的套件、阻斷提示詞注入外洩，以及擋下 Trusted UI 核准後的參數偷改：

```bash
python3 -m prototype.cli_sim --demo
```

### 2. 啟動互動式 CLI 模擬器
自由切換報銷助理 Agent 與人類音樂切片，即時觀察沙盒汙染狀態（`CLEAN` → `CONFIDENTIAL` → `EXFILTRATION RISK`）與審計日誌：

```bash
python3 -m prototype.cli_sim
```

### 3. 執行地端優先意圖編譯器與政策預審 Dry-Run
```bash
python3 -m prototype.intent_compiler --demo
```

### 4. 執行完整自動化測試套件（23 項測試）
```bash
python3 -m unittest discover -s prototype -v
```

### 5. 在 QEMU 上裸機開機執行 ARM64 Rust `no_std` 微核心（v0.9）
需先安裝 `qemu-system-aarch64`（`brew install qemu`）與 Rust 裸機目標（`rustup target add aarch64-unknown-none`）：

```bash
# 無頭序列埠模式（EL0 SVC + MMU TTBR0/ASID + 加密快照 Vault + Wasm 1.0 + VirtIO-Net）
cd kernel && make run

# 圖形視窗模式（啟動 EL1 專屬保護的 640x480 RAMFB Trusted UI 與 VirtIO 鍵盤）
cd kernel && make run-gui
```

## 專案目錄結構

```text
jojo-os/
├── kernel/                                    # ARM64 (aarch64) Rust no_std 裸機微核心 (v0.9)
│   ├── Cargo.toml / Makefile / linker.ld      # 零依賴裸機建置與 QEMU virt 一鍵啟動
│   └── src/
│       ├── arch/aarch64/                      # boot.rs、exceptions.rs (EL0 SVC)、mmu.rs (TTBR0/ASID)、uart.rs
│       ├── drivers/                           # virtio_blk.rs、virtio_net.rs、virtio_input.rs、ramfb.rs (Trusted UI)
│       ├── crypto.rs / aead.rs / vault.rs     # RFC 8032 Ed25519、RFC 8439 ChaCha20-Poly1305 加密快照 Vault
│       ├── wasm_cartridge.rs                  # Ed25519 驗簽把關的 WebAssembly 1.0 數位卡匣直譯器
│       └── jojo_core.rs / main.rs             # 零配置 Policy Gate、汙染追蹤與開機硬體自檢
├── docs/
│   ├── architecture-rfc.md                    # 三階段完整架構設計文件（英文版）
│   └── architecture-rfc.zh-TW.md              # 三階段完整架構設計文件（繁體中文版）
├── spec/
│   ├── capability-manifest.schema.json        # Capability Manifest 正式 JSON Schema
│   └── examples/
│       ├── music-player-slice.manifest.json   # 人類半封閉 OaaS 音樂切片範例
│       └── expense-agent.manifest.json        # 純 AI 報銷助理範例
├── prototype/
│   ├── crypto.py                              # 零依賴 RFC 8032 Ed25519 簽章與透明日誌
│   ├── manifest.py                            # Manifest 格式、Ed25519 公鑰驗簽與 Quorum
│   ├── policy_gate.py                         # 確定性政策閘門、汙染追蹤、L0–L3 路由
│   ├── auditor.py                             # 「無情第三者」靜態 AST 掃描＋紅隊壓測器
│   ├── cli_sim.py                             # 互動式 CLI 模擬器與 --demo 攻防演練
│   ├── test_crypto.py                         # RFC 8032 Ed25519 與透明日誌單元測試
│   ├── test_prototype.py                      # Manifest 與政策閘門單元測試
│   ├── test_auditor.py                        # 聯邦審計與偽造簽章端對端測試
│   └── test_cli_sim.py                        # CLI 模擬器自動化測試
├── CONTRIBUTING.md                            # 社群參與與開發指南
└── LICENSE                                    # MIT License
```

## 路線圖（Roadmap）

* [x] **v0.1 概念驗證**：完成三階段 Architecture RFC、Capability Manifest 規格、確定性汙染追蹤閘門、無情第三者自動化審計原型與互動式 CLI 模擬器。
* [x] **v0.2a 真實密碼學與透明日誌**：完成零依賴 RFC 8032 Ed25519 非對稱簽章驗證、審計節點公鑰環與不可竄改雜湊鏈透明日誌。
* [x] **v0.2b–v0.8 ARM64 裸機微核心（`kernel/`）**：完成零依賴 Rust `no_std` ARM64 微核心（QEMU `virt`），涵蓋硬體 EL1/EL0 `SVC #0` 閘門、4 KiB W^X ＋ Per-Slice `TTBR0_EL1`/ASID 跨切片隔離、核心內建 RFC 8032 Ed25519 與 RFC 8439 ChaCha20-Poly1305 加密快照 Vault（VirtIO-Block）、Ed25519 簽章把關的 WebAssembly 1.0 數位卡匣，以及 EL1 專屬保護的 RAMFB Trusted UI。
* [x] **v0.9 VirtIO 鍵盤／網路閘門與地端意圖編譯器**：完成 VirtIO 鍵盤 GUI 直控、VirtIO-Net 網卡層汙染防火牆，以及 `prototype/intent_compiler.py`（自然語言 → Typed Action Plan → 確定性政策 Dry-Run 差異預覽）。
* [ ] **v1.0 實體硬體落地**：推進至 Raspberry Pi 5 與 ARM64 KVM MicroVM 實機開機。

## 參與貢獻

我們非常歡迎對 AI 安全、作業系統架構、形式化驗證或開源社群有熱情的開發者加入討論與實作！請參閱 **[CONTRIBUTING.md](CONTRIBUTING.md)** 了解參與方式。

## 授權條款

本專案採用 **[MIT License](LICENSE)** 開源授權。
