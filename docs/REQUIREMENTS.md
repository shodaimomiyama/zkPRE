# 要件定義書：暗号化データ共有のための Capability 型アクセス制御標準（ERC化前提）

Status: Approved for implementation
Date: 2026-07-07
Source: `mitou_v5_figures.md`（未踏IT提案書 v5）

---

## 1. 提案者の意図（原提案からの抽出）

原提案から読み取れる、変えてはならない核となる意図は以下の5点である。

1. **自己主権性**：秘密データと復号能力はベンダーや運営主体のサーバに預けず、利用者がローカルで保持する。オンチェーンに置くのは commitment・policy 参照・nullifier などの**最小表現のみ**。
2. **正当性のオンチェーン検証**：「誰が・何を・どの条件で」利用できるかの正当性を、利用者自身が Ethereum L1 上で検証できる。追加の運営主体や独自ネットワーク（閾値暗号ネットワーク等）を信頼根に置かない。
3. **Capability lifecycle の一級市民化**：共有先を固定的な recipient ではなく capability-bearing subject として扱い、受信権限の**発行（issue）・利用（claim）・委譲（delegate）・失効（revoke）・更新**をプロトコルの対象にする。
4. **Policy のモジュール化**：アクセス条件のロジックは標準化せず、**policy reference interface だけをコアに持ち**、token 保有判定・role 判定・署名 challenge 等は外部コントラクトとして差し替え可能にする。
5. **Programmatic な主体への拡張**：人間のアカウントだけでなく、AI agent / MCP 経由のソフトウェア主体が同じ仕組みで capability を扱えること。ERC/EIP として共通インターフェースを標準化し、エコシステムに接続可能な基盤として出すこと。

## 2. Ethereum エコシステムへの貢献形式

本プロジェクトの成果物は「アプリ」ではなく「標準」である。貢献度を最大化するため、以下の形式を取る。

- **ERC ドラフト**（EIP-1 / eip-template 準拠、英語）：`ercs/erc-7xxx.md`
- **リファレンス実装**（Foundry / Solidity 0.8.x、MIT/CC0）：`src/`
- **テストスイート**（forge test、仕様の各 MUST 条項に対応）：`test/`
- **監査記録**（findings と対応、ERC の Security Considerations に反映）：`docs/AUDIT.md`

既存標準との接続：ERC-165（インターフェース検出）、EIP-712（署名 challenge）、EIP-5630（暗号化公開鍵の意味論）、ERC-1271（コントラクトアカウント署名＝AI agent / AA ウォレット対応）。

## 3. 原提案の空白を埋める設計判断

原提案には未定義の2点があり、ERC として成立させるために以下の通り確定する。

### 3.1 復号能力（鍵）の受け渡し — Key Envelope モデル

L1 が行うのは資格の検証までであり、鍵素材そのものはチェーンに置けない。そこで：

- 受信主体は **Encryption Key Registry** に自身の暗号化公開鍵（X25519 等、EIP-5630 の意味論に整合）を binding する。
- データはローカルで DEK（data encryption key）により暗号化され、DEK は受信者の bound key へ **off-chain で wrap**（HPKE 等）される。wrap 結果を **key envelope** と呼ぶ。
- 標準が定めるのは**コントロールプレーン**（誰がいつどの envelope を受け取る資格があるか）と、envelope の受け渡しを駆動する**イベント**である。envelope 本体は calldata/event に載せてもよいし、URI 参照でもよい（データプレーンは規定しない）。
- フローは2形態：
  - **Direct grant**：受信者が既知。grant と同時に envelope を添付。
  - **Open grant（条件付き共有）**：受信者が事前に未知。資格を満たす主体が `claim(evidence)` を出すと `Claimed` イベントが発火し、grantor（または委譲者）のローカル runtime がそれを監視して claimant の bound key へ wrap した envelope を `fulfill` で投稿する。**grantor の可用性が必要**であることを標準の限界として明記する（proxy re-encryption / witness encryption による非対話化は拡張 ERC の領域とする）。

### 3.2 資格証明の手段 — 透明検証をコア、zk 秘匿を拡張

- **コア（本実装スコープ）**：policy contract がオンチェーン状態（token 残高、role registry）と EIP-712/ERC-1271 署名 challenge を**透明に**検証する。誰が claim したかはチェーン上で可視。
- **拡張（インターフェースのみ定義）**：commitment・nullifier による**主体秘匿 claim**。nullifier registry はコアに含め（一回性・失効の一意性管理に共用）、zk verifier を policy module として差し込める形にする。これにより Tornado Cash 型構造への接続点を標準側に用意しつつ、コアは zk 非依存で成立する。

## 4. 機能要件

| ID | 要件 | MUST/SHOULD |
|----|------|-------------|
| F-1 | 主体は暗号化公開鍵を registry に binding／更新／削除できる | MUST |
| F-2 | grantor は resource commitment・policy 参照・有効期限・委譲深度を指定して capability を発行できる | MUST |
| F-3 | 資格を満たす主体は evidence を提示して capability を claim できる | MUST |
| F-4 | grantor は claim 済み主体へ key envelope を fulfill できる | MUST |
| F-5 | capability 保持者は委譲深度の範囲内で下位 capability を委譲できる | MUST |
| F-6 | grantor および各委譲者は自分が発行した部分木を失効でき、失効は子孫全体に伝播する | MUST |
| F-7 | 任意の第三者が capability の現在有効性を view 関数で検証できる | MUST |
| F-8 | policy はコアから独立した外部コントラクトであり、標準 interface（ERC-165 検出可能）を満たせば差し替え可能 | MUST |
| F-9 | nullifier の消費を記録し、二重利用を拒否できる | MUST |
| F-10 | ERC-1271 コントラクトアカウント（AA ウォレット・agent）を主体として扱える | MUST |
| F-11 | 参考 policy として ERC-20 保有判定・role registry 判定・署名 challenge の3種を提供 | SHOULD |

## 5. 非機能要件

- **N-1 信頼根**：Ethereum L1 とローカル runtime のみ。標準が動作するために追加のオフチェーンサービス・閾値ネットワーク・indexer を必須としない（イベント監視は素の JSON-RPC で可能な範囲）。
- **N-2 ガス**：lifecycle 操作（grant/claim/fulfill/delegate/revoke）は各1トランザクションで完結する。失効伝播は子孫の逐次列挙ではなく**親参照の遅延評価**（有効性検証時にチェーンを遡る）で O(depth) に抑える。
- **N-3 平文非漏洩**：DEK・平文・policy の秘密パラメータがチェーン上に現れないこと。チェーンに置くのは commitment / 参照 / envelope（暗号文）のみ。
- **N-4 検証容易性**：外部プロダクトが `isValid(capId, subject)` の一回の view 呼び出しで有効性を判定できる。
- **N-5 ライセンス**：仕様は CC0、実装は MIT。

## 6. スコープ外（明示）

- proxy re-encryption / witness encryption による grantor 非対話化（拡張 ERC）
- zk 回路そのものの実装（インターフェース接続点のみ用意）
- データプレーン（暗号文の保管・転送方式、IPFS 等）
- L2 デプロイ最適化、mainnet デプロイ、正式な第三者監査

## 7. 受け入れ基準

1. `forge test` が全緑で、仕様の各 MUST 条項に対応するテストが存在する。
2. ERC ドラフトが eip-template の必須セクションを満たし、Specification のインターフェースと `src/interfaces/` が一致する。
3. 監査（内部レビュー）で検出された High/Medium findings がすべて修正または明示的に受容され、`docs/AUDIT.md` に記録されている。
