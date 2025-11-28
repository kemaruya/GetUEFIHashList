# Get-SecureBootCertificateHashes

Secure Boot の DB/DBX/KEK/PK に登録されている証明書とハッシュの一覧を表示する PowerShell スクリプトです。

## 概要

このスクリプトは、UEFI Secure Boot データベースに登録されている以下の情報を解析・表示します：

- **PK (Platform Key)**: プラットフォームキー
- **KEK (Key Exchange Key)**: キー交換キー
- **DB (Signature Database)**: 許可された署名データベース
- **DBX (Forbidden Signature Database)**: 禁止された署名データベース（ブラックリスト）

## 要件

- Windows PowerShell 5.0 以降
- 管理者権限（UEFI 変数へのアクセスに必要）
- UEFI モードで起動している Windows

## 使用方法

### 基本的な使用方法

```powershell
.\Get-SecureBootCertificateHashes.ps1
```

すべての証明書とハッシュの詳細情報を表示します。非管理者で実行した場合は、自動的に管理者権限での再実行を試みます。

### サマリーのみ表示

```powershell
.\Get-SecureBootCertificateHashes.ps1 -SummaryOnly
```

各データベースのエントリ数とタイプ別の内訳のみを表示します。

### CSV エクスポート

```powershell
.\Get-SecureBootCertificateHashes.ps1 -ExportCsv ".\SecureBootHashes.csv"
```

結果を CSV ファイルにエクスポートします。

### パラメータの組み合わせ

```powershell
.\Get-SecureBootCertificateHashes.ps1 -SummaryOnly -ExportCsv ".\SecureBootHashes.csv"
```

## 出力情報

### X.509 証明書の場合

- Subject（サブジェクト）
- Issuer（発行者）
- SerialNumber（シリアル番号）
- Thumbprint（SHA-1 サムプリント）
- SHA-256 Hash（証明書の SHA-256 ハッシュ）
- Valid From / Valid To（有効期間）
- Public Key Algorithm（公開鍵アルゴリズム）

### ハッシュエントリの場合

- SHA-256 / SHA-384 / SHA-512 / SHA-1 ハッシュ値

## サポートする署名タイプ

| GUID | タイプ |
|------|--------|
| `a5c059a1-94e4-4aa7-87b5-ab155c2bf072` | X.509 Certificate |
| `c1c41626-504c-4092-aca9-41f936934328` | SHA-256 Hash |
| `826ca512-cf10-4ac9-b187-be01496631bd` | SHA-1 Hash |
| `ff3e5307-9fd0-48c9-85f1-8ad56c701e01` | SHA-384 Hash |
| `093e0fae-a6c4-4f50-9f1b-d41e2b89c19a` | SHA-512 Hash |
| `3c5766e8-269c-4e34-aa14-ed776e85b3b6` | RSA-2048 Key |
| `e2b36190-879b-4a3d-ad8d-f2e7bba32784` | RSA-2048 + SHA-256 |
| `3bd2a492-96c0-4079-b420-fcf98ef103ed` | X.509 SHA-256 Hash |
| `7076876e-80c2-4ee6-aad2-28b349a6865b` | X.509 SHA-384 Hash |
| `446dbf63-2502-4cda-bcfa-2465d2b0fe9d` | X.509 SHA-512 Hash |

## 出力例

```text
=============================================
 Secure Boot 証明書/ハッシュ一覧表示ツール
=============================================

Secure Boot: 有効

■ DB (Signature Database) を取得中...
  → 5 件のエントリを検出
■ DBX (Forbidden Signature Database) を取得中...
  → 431 件のエントリを検出
■ KEK (Key Exchange Key) を取得中...
  → 3 件のエントリを検出
■ PK (Platform Key) を取得中...
  → 1 件のエントリを検出

=============================================
 サマリー
=============================================

PK: 1 件
  - X.509 Certificate: 1 件

KEK: 3 件
  - X.509 Certificate: 3 件

DB: 5 件
  - X.509 Certificate: 5 件

DBX: 431 件
  - SHA-256 Hash: 431 件
```

## 技術的な詳細

このスクリプトは以下の処理を行います：

1. `Get-SecureBootUEFI` コマンドレットを使用して UEFI 変数を取得
2. EFI_SIGNATURE_LIST 構造体を解析
3. 各署名タイプに応じたデータ処理
4. X.509 証明書の場合は .NET の `X509Certificate2` クラスで解析
5. 結果をコンソールに表示（オプションで CSV エクスポート）

### EFI_SIGNATURE_LIST 構造体

```text
Offset  Size  Field
------  ----  -----
0       16    SignatureType (GUID)
16      4     SignatureListSize
20      4     SignatureHeaderSize
24      4     SignatureSize
28      var   SignatureHeader (optional)
28+hdr  var   Signatures[]
```

各 Signature は以下の構造：

```text
Offset  Size  Field
------  ----  -----
0       16    SignatureOwner (GUID)
16      var   SignatureData
```

## ライセンス

MIT License

## 作成者

Kenichi Maruyama

## 更新履歴

- 2025-11-28: 初版リリース
  - Get-SecureBootUEFI からの直接データ取得
  - 管理者権限の自動昇格機能
  - Windows PowerShell 5.0 対応
