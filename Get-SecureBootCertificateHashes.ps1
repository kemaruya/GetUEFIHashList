<#
.SYNOPSIS
    Secure Boot の DB/DBX/KEK に登録されている証明書とハッシュの一覧を表示します。

.DESCRIPTION
    Get-SecureBootUEFI コマンドを使用して UEFI 変数を直接取得し、
    登録されている X.509 証明書の情報と SHA-256 ハッシュを表示します。
    管理者権限が必要です。非管理者で実行した場合は自動的に昇格を試みます。

.PARAMETER ExportCsv
    結果を CSV ファイルにエクスポートする場合のファイルパス。

.PARAMETER SummaryOnly
    サマリーのみを表示します（詳細な一覧を表示しません）。

.EXAMPLE
    .\Get-SecureBootCertificateHashes.ps1

.EXAMPLE
    .\Get-SecureBootCertificateHashes.ps1 -ExportCsv ".\SecureBootHashes.csv"

.EXAMPLE
    .\Get-SecureBootCertificateHashes.ps1 -SummaryOnly

.NOTES
    Author: Kenichi Maruyama
    Date: 2025-11-28
    Requires: Windows PowerShell 5.0 以降、管理者権限必須
#>

#Requires -Version 5.0

param(
    [string]$ExportCsv,
    [switch]$SummaryOnly
)

# ============================================
# 管理者権限チェックと昇格処理
# ============================================
function Test-Administrator {
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($currentUser)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Request-Elevation {
    Write-Host "このスクリプトは管理者権限が必要です。" -ForegroundColor Yellow
    Write-Host "管理者として再実行します..." -ForegroundColor Yellow
    
    # 引数を再構築
    $arguments = @()
    if ($ExportCsv) {
        $arguments += "-ExportCsv `"$ExportCsv`""
    }
    if ($SummaryOnly) {
        $arguments += "-SummaryOnly"
    }
    
    $scriptPath = $MyInvocation.ScriptName
    if (-not $scriptPath) {
        $scriptPath = $PSCommandPath
    }
    
    $argString = $arguments -join " "
    $command = "-NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`" $argString"
    
    try {
        Start-Process -FilePath "powershell.exe" -ArgumentList $command -Verb RunAs -Wait
    }
    catch {
        Write-Host "管理者権限での実行がキャンセルされました。" -ForegroundColor Red
        exit 1
    }
    
    exit 0
}

# 管理者権限チェック
if (-not (Test-Administrator)) {
    Request-Elevation
}

# ============================================
# 既知の EFI GUID 定義
# ============================================
$script:EFI_CERT_X509_GUID = New-Object System.Guid("a5c059a1-94e4-4aa7-87b5-ab155c2bf072")
$script:EFI_CERT_SHA256_GUID = New-Object System.Guid("c1c41626-504c-4092-aca9-41f936934328")
$script:EFI_CERT_RSA2048_GUID = New-Object System.Guid("3c5766e8-269c-4e34-aa14-ed776e85b3b6")
$script:EFI_CERT_RSA2048_SHA256_GUID = New-Object System.Guid("e2b36190-879b-4a3d-ad8d-f2e7bba32784")
$script:EFI_CERT_SHA1_GUID = New-Object System.Guid("826ca512-cf10-4ac9-b187-be01496631bd")
$script:EFI_CERT_SHA384_GUID = New-Object System.Guid("ff3e5307-9fd0-48c9-85f1-8ad56c701e01")
$script:EFI_CERT_SHA512_GUID = New-Object System.Guid("093e0fae-a6c4-4f50-9f1b-d41e2b89c19a")
$script:EFI_CERT_X509_SHA256_GUID = New-Object System.Guid("3bd2a492-96c0-4079-b420-fcf98ef103ed")
$script:EFI_CERT_X509_SHA384_GUID = New-Object System.Guid("7076876e-80c2-4ee6-aad2-28b349a6865b")
$script:EFI_CERT_X509_SHA512_GUID = New-Object System.Guid("446dbf63-2502-4cda-bcfa-2465d2b0fe9d")

# ============================================
# ヘルパー関数
# ============================================

# GUID からタイプ名を取得する関数
function Get-SignatureTypeName {
    param([System.Guid]$Guid)
    
    if ($Guid -eq $script:EFI_CERT_X509_GUID) { return "X.509 Certificate" }
    if ($Guid -eq $script:EFI_CERT_SHA256_GUID) { return "SHA-256 Hash" }
    if ($Guid -eq $script:EFI_CERT_RSA2048_GUID) { return "RSA-2048 Key" }
    if ($Guid -eq $script:EFI_CERT_RSA2048_SHA256_GUID) { return "RSA-2048 + SHA-256" }
    if ($Guid -eq $script:EFI_CERT_SHA1_GUID) { return "SHA-1 Hash" }
    if ($Guid -eq $script:EFI_CERT_SHA384_GUID) { return "SHA-384 Hash" }
    if ($Guid -eq $script:EFI_CERT_SHA512_GUID) { return "SHA-512 Hash" }
    if ($Guid -eq $script:EFI_CERT_X509_SHA256_GUID) { return "X.509 SHA-256 Hash" }
    if ($Guid -eq $script:EFI_CERT_X509_SHA384_GUID) { return "X.509 SHA-384 Hash" }
    if ($Guid -eq $script:EFI_CERT_X509_SHA512_GUID) { return "X.509 SHA-512 Hash" }
    return "Unknown ($Guid)"
}

# バイト配列から GUID を読み取る関数
function Read-Guid {
    param(
        [byte[]]$Bytes,
        [int]$Offset
    )
    
    if (($Offset + 16) -gt $Bytes.Length) {
        return $null
    }
    
    $guidBytes = New-Object byte[] 16
    [Array]::Copy($Bytes, $Offset, $guidBytes, 0, 16)
    
    try {
        return New-Object System.Guid(,$guidBytes)
    }
    catch {
        return $null
    }
}

# バイト配列から UINT32 を読み取る関数
function Read-UInt32 {
    param(
        [byte[]]$Bytes,
        [int]$Offset
    )
    
    if (($Offset + 4) -gt $Bytes.Length) {
        return 0
    }
    
    return [BitConverter]::ToUInt32($Bytes, $Offset)
}

# バイト配列のサブセットを取得する関数
function Get-ByteSubset {
    param(
        [byte[]]$Bytes,
        [int]$Offset,
        [int]$Length
    )
    
    if (($Offset + $Length) -gt $Bytes.Length) {
        $Length = $Bytes.Length - $Offset
    }
    
    if ($Length -le 0) {
        return $null
    }
    
    $result = New-Object byte[] $Length
    [Array]::Copy($Bytes, $Offset, $result, 0, $Length)
    return $result
}

# X.509 証明書を解析する関数
function Parse-X509Certificate {
    param(
        [byte[]]$CertBytes
    )
    
    try {
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,$CertBytes)
        
        # 証明書の SHA-256 ハッシュ（Thumbprint は SHA-1 なので SHA-256 を計算）
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        $certHash = $sha256.ComputeHash($CertBytes)
        $sha256HashString = ($certHash | ForEach-Object { "{0:X2}" -f $_ }) -join ""
        
        return [PSCustomObject]@{
            Subject = $cert.Subject
            Issuer = $cert.Issuer
            SerialNumber = $cert.SerialNumber
            Thumbprint = $cert.Thumbprint
            SHA256Hash = $sha256HashString
            NotBefore = $cert.NotBefore
            NotAfter = $cert.NotAfter
            PublicKeyAlgorithm = $cert.PublicKey.Oid.FriendlyName
        }
    }
    catch {
        return [PSCustomObject]@{
            Subject = "Parse Error: $($_.Exception.Message)"
            Issuer = ""
            SerialNumber = ""
            Thumbprint = ""
            SHA256Hash = ""
            NotBefore = $null
            NotAfter = $null
            PublicKeyAlgorithm = ""
        }
    }
}

# バイト配列を16進数文字列に変換する関数
function Convert-BytesToHex {
    param(
        [byte[]]$Bytes
    )
    
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) {
        return ""
    }
    
    return ($Bytes | ForEach-Object { "{0:X2}" -f $_ }) -join ""
}

# ============================================
# EFI_SIGNATURE_LIST 解析関数
# ============================================
function Parse-EfiSignatureList {
    param(
        [byte[]]$Bytes,
        [string]$VariableName
    )
    
    $results = @()
    $offset = 0
    $signatureListIndex = 0
    
    while ($offset -lt $Bytes.Length) {
        # EFI_SIGNATURE_LIST ヘッダーを読み取り（最低 28 バイト必要）
        if (($offset + 28) -gt $Bytes.Length) {
            break
        }
        
        $signatureTypeGuid = Read-Guid -Bytes $Bytes -Offset $offset
        if ($null -eq $signatureTypeGuid) {
            break
        }
        
        $signatureListSize = Read-UInt32 -Bytes $Bytes -Offset ($offset + 16)
        $signatureHeaderSize = Read-UInt32 -Bytes $Bytes -Offset ($offset + 20)
        $signatureSize = Read-UInt32 -Bytes $Bytes -Offset ($offset + 24)
        
        # 有効性チェック
        if ($signatureListSize -eq 0 -or $signatureSize -eq 0) {
            break
        }
        
        if (($offset + $signatureListSize) -gt $Bytes.Length) {
            break
        }
        
        $signatureTypeName = Get-SignatureTypeName -Guid $signatureTypeGuid
        
        # 署名データの開始オフセット
        $signaturesOffset = $offset + 28 + $signatureHeaderSize
        $signaturesEndOffset = $offset + $signatureListSize
        
        # 各署名を処理
        $signatureIndex = 0
        $currentSigOffset = $signaturesOffset
        
        while ($currentSigOffset -lt $signaturesEndOffset) {
            if (($currentSigOffset + $signatureSize) -gt $Bytes.Length) {
                break
            }
            
            # SignatureOwner GUID (最初の16バイト)
            $signatureOwner = Read-Guid -Bytes $Bytes -Offset $currentSigOffset
            if ($null -eq $signatureOwner) {
                $currentSigOffset += $signatureSize
                continue
            }
            
            # 署名データ（SignatureOwner の後）
            $signatureDataOffset = $currentSigOffset + 16
            $signatureDataSize = $signatureSize - 16
            
            if ($signatureDataSize -le 0) {
                $currentSigOffset += $signatureSize
                continue
            }
            
            $signatureData = Get-ByteSubset -Bytes $Bytes -Offset $signatureDataOffset -Length $signatureDataSize
            
            if ($null -eq $signatureData) {
                $currentSigOffset += $signatureSize
                continue
            }
            
            $entry = [PSCustomObject]@{
                Variable = $VariableName
                ListIndex = $signatureListIndex
                SignatureIndex = $signatureIndex
                SignatureType = $signatureTypeName
                SignatureTypeGuid = $signatureTypeGuid.ToString()
                SignatureOwner = $signatureOwner.ToString()
                SignatureSize = $signatureDataSize
            }
            
            # 署名タイプに応じた処理
            if ($signatureTypeGuid -eq $script:EFI_CERT_X509_GUID) {
                $certInfo = Parse-X509Certificate -CertBytes $signatureData
                $entry | Add-Member -NotePropertyName "Subject" -NotePropertyValue $certInfo.Subject
                $entry | Add-Member -NotePropertyName "Issuer" -NotePropertyValue $certInfo.Issuer
                $entry | Add-Member -NotePropertyName "SerialNumber" -NotePropertyValue $certInfo.SerialNumber
                $entry | Add-Member -NotePropertyName "Thumbprint" -NotePropertyValue $certInfo.Thumbprint
                $entry | Add-Member -NotePropertyName "SHA256Hash" -NotePropertyValue $certInfo.SHA256Hash
                $entry | Add-Member -NotePropertyName "NotBefore" -NotePropertyValue $certInfo.NotBefore
                $entry | Add-Member -NotePropertyName "NotAfter" -NotePropertyValue $certInfo.NotAfter
                $entry | Add-Member -NotePropertyName "PublicKeyAlgorithm" -NotePropertyValue $certInfo.PublicKeyAlgorithm
            }
            elseif ($signatureTypeGuid -eq $script:EFI_CERT_SHA256_GUID) {
                $hashString = Convert-BytesToHex -Bytes $signatureData
                $entry | Add-Member -NotePropertyName "SHA256Hash" -NotePropertyValue $hashString
            }
            elseif ($signatureTypeGuid -eq $script:EFI_CERT_SHA1_GUID) {
                $hashString = Convert-BytesToHex -Bytes $signatureData
                $entry | Add-Member -NotePropertyName "SHA1Hash" -NotePropertyValue $hashString
            }
            elseif ($signatureTypeGuid -eq $script:EFI_CERT_SHA384_GUID) {
                $hashString = Convert-BytesToHex -Bytes $signatureData
                $entry | Add-Member -NotePropertyName "SHA384Hash" -NotePropertyValue $hashString
            }
            elseif ($signatureTypeGuid -eq $script:EFI_CERT_SHA512_GUID) {
                $hashString = Convert-BytesToHex -Bytes $signatureData
                $entry | Add-Member -NotePropertyName "SHA512Hash" -NotePropertyValue $hashString
            }
            elseif ($signatureTypeGuid -eq $script:EFI_CERT_X509_SHA256_GUID) {
                # X509 SHA256 は、証明書の SHA256 ハッシュ + ToBeSignedHash
                if ($signatureData.Length -ge 32) {
                    $certHashBytes = Get-ByteSubset -Bytes $signatureData -Offset 0 -Length 32
                    $certHash = Convert-BytesToHex -Bytes $certHashBytes
                    $entry | Add-Member -NotePropertyName "CertificateSHA256" -NotePropertyValue $certHash
                    
                    if ($signatureData.Length -gt 32) {
                        $tbsHashBytes = Get-ByteSubset -Bytes $signatureData -Offset 32 -Length ($signatureData.Length - 32)
                        $tbsHash = Convert-BytesToHex -Bytes $tbsHashBytes
                        $entry | Add-Member -NotePropertyName "ToBeSignedHash" -NotePropertyValue $tbsHash
                    }
                }
            }
            else {
                # その他のタイプは生データを16進数で表示
                $dataHex = Convert-BytesToHex -Bytes $signatureData
                $entry | Add-Member -NotePropertyName "RawDataHex" -NotePropertyValue $dataHex
            }
            
            $results += $entry
            $signatureIndex++
            $currentSigOffset += $signatureSize
        }
        
        $signatureListIndex++
        $offset += $signatureListSize
    }
    
    return $results
}

# ============================================
# Get-SecureBootUEFI からデータを取得する関数
# ============================================
function Get-SecureBootVariableBytes {
    param(
        [string]$Name
    )
    
    try {
        $uefiVar = Get-SecureBootUEFI -Name $Name -ErrorAction Stop
        if ($uefiVar -and $uefiVar.Bytes) {
            return [byte[]]$uefiVar.Bytes
        }
        return $null
    }
    catch {
        Write-Warning "$Name の取得に失敗しました: $($_.Exception.Message)"
        return $null
    }
}

# ============================================
# メイン処理
# ============================================
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host " Secure Boot 証明書/ハッシュ一覧表示ツール" -ForegroundColor Cyan
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host ""

# Secure Boot が有効かどうかを確認
try {
    $secureBootEnabled = Confirm-SecureBootUEFI -ErrorAction SilentlyContinue
    if ($secureBootEnabled) {
        Write-Host "Secure Boot: 有効" -ForegroundColor Green
    }
    else {
        Write-Host "Secure Boot: 無効" -ForegroundColor Yellow
    }
}
catch {
    Write-Host "Secure Boot 状態: 確認できません (UEFI モードではない可能性があります)" -ForegroundColor Yellow
}
Write-Host ""

$allResults = @()

# DB の処理
Write-Host "■ DB (Signature Database) を取得中..." -ForegroundColor Green
$dbBytes = Get-SecureBootVariableBytes -Name "db"
if ($dbBytes -and $dbBytes.Length -gt 0) {
    $dbResults = Parse-EfiSignatureList -Bytes $dbBytes -VariableName "DB"
    $allResults += $dbResults
    Write-Host "  → $($dbResults.Count) 件のエントリを検出" -ForegroundColor Gray
}
else {
    Write-Host "  DB を取得できませんでした" -ForegroundColor Yellow
}

# DBX の処理
Write-Host "■ DBX (Forbidden Signature Database) を取得中..." -ForegroundColor Green
$dbxBytes = Get-SecureBootVariableBytes -Name "dbx"
if ($dbxBytes -and $dbxBytes.Length -gt 0) {
    $dbxResults = Parse-EfiSignatureList -Bytes $dbxBytes -VariableName "DBX"
    $allResults += $dbxResults
    Write-Host "  → $($dbxResults.Count) 件のエントリを検出" -ForegroundColor Gray
}
else {
    Write-Host "  DBX を取得できませんでした" -ForegroundColor Yellow
}

# KEK の処理
Write-Host "■ KEK (Key Exchange Key) を取得中..." -ForegroundColor Green
$kekBytes = Get-SecureBootVariableBytes -Name "KEK"
if ($kekBytes -and $kekBytes.Length -gt 0) {
    $kekResults = Parse-EfiSignatureList -Bytes $kekBytes -VariableName "KEK"
    $allResults += $kekResults
    Write-Host "  → $($kekResults.Count) 件のエントリを検出" -ForegroundColor Gray
}
else {
    Write-Host "  KEK を取得できませんでした" -ForegroundColor Yellow
}

# PK の処理（オプション）
Write-Host "■ PK (Platform Key) を取得中..." -ForegroundColor Green
$pkBytes = Get-SecureBootVariableBytes -Name "PK"
if ($pkBytes -and $pkBytes.Length -gt 0) {
    $pkResults = Parse-EfiSignatureList -Bytes $pkBytes -VariableName "PK"
    $allResults += $pkResults
    Write-Host "  → $($pkResults.Count) 件のエントリを検出" -ForegroundColor Gray
}
else {
    Write-Host "  PK を取得できませんでした" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host " 解析結果" -ForegroundColor Cyan
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host ""

# 結果を変数ごとにグループ化して表示
if (-not $SummaryOnly) {
    foreach ($varName in @("PK", "KEK", "DB", "DBX")) {
        $varResults = $allResults | Where-Object { $_.Variable -eq $varName }
        
        if ($varResults.Count -eq 0) {
            continue
        }
        
        Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor Yellow
        Write-Host " $varName ($($varResults.Count) 件)" -ForegroundColor Yellow
        Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor Yellow
        Write-Host ""
        
        $index = 1
        foreach ($entry in $varResults) {
            Write-Host "[$index] $($entry.SignatureType)" -ForegroundColor White
            Write-Host "    SignatureOwner: $($entry.SignatureOwner)" -ForegroundColor Gray
            
            if ($entry.SignatureType -eq "X.509 Certificate") {
                Write-Host "    Subject: $($entry.Subject)" -ForegroundColor Cyan
                Write-Host "    Issuer: $($entry.Issuer)" -ForegroundColor Gray
                Write-Host "    SerialNumber: $($entry.SerialNumber)" -ForegroundColor Gray
                Write-Host "    Thumbprint (SHA-1): $($entry.Thumbprint)" -ForegroundColor Gray
                Write-Host "    SHA-256 Hash: $($entry.SHA256Hash)" -ForegroundColor Magenta
                Write-Host "    Valid From: $($entry.NotBefore)" -ForegroundColor Gray
                Write-Host "    Valid To: $($entry.NotAfter)" -ForegroundColor Gray
                Write-Host "    Public Key: $($entry.PublicKeyAlgorithm)" -ForegroundColor Gray
            }
            elseif ($entry.SignatureType -eq "SHA-256 Hash") {
                Write-Host "    SHA-256 Hash: $($entry.SHA256Hash)" -ForegroundColor Magenta
            }
            elseif ($entry.SignatureType -eq "SHA-1 Hash") {
                Write-Host "    SHA-1 Hash: $($entry.SHA1Hash)" -ForegroundColor Magenta
            }
            elseif ($entry.SignatureType -eq "SHA-384 Hash") {
                Write-Host "    SHA-384 Hash: $($entry.SHA384Hash)" -ForegroundColor Magenta
            }
            elseif ($entry.SignatureType -eq "SHA-512 Hash") {
                Write-Host "    SHA-512 Hash: $($entry.SHA512Hash)" -ForegroundColor Magenta
            }
            elseif ($entry.SignatureType -eq "X.509 SHA-256 Hash") {
                Write-Host "    Certificate SHA-256: $($entry.CertificateSHA256)" -ForegroundColor Magenta
                if ($entry.ToBeSignedHash) {
                    Write-Host "    ToBeSigned Hash: $($entry.ToBeSignedHash)" -ForegroundColor Gray
                }
            }
            elseif ($entry.RawDataHex) {
                $displayHex = if ($entry.RawDataHex.Length -gt 64) { 
                    $entry.RawDataHex.Substring(0, 64) + "..." 
                } else { 
                    $entry.RawDataHex 
                }
                Write-Host "    Data: $displayHex" -ForegroundColor Gray
            }
            
            Write-Host ""
            $index++
        }
    }
}

# サマリー
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host " サマリー" -ForegroundColor Cyan
Write-Host "=============================================" -ForegroundColor Cyan

$summary = $allResults | Group-Object Variable | ForEach-Object {
    $typeBreakdown = $_.Group | Group-Object SignatureType | ForEach-Object {
        "  - $($_.Name): $($_.Count) 件"
    }
    
    [PSCustomObject]@{
        Variable = $_.Name
        Count = $_.Count
        TypeBreakdown = $typeBreakdown -join "`n"
    }
}

foreach ($s in $summary) {
    Write-Host ""
    Write-Host "$($s.Variable): $($s.Count) 件" -ForegroundColor Yellow
    Write-Host $s.TypeBreakdown -ForegroundColor Gray
}

Write-Host ""

# CSV エクスポート
if ($ExportCsv) {
    $csvData = $allResults | ForEach-Object {
        $hash = if ($_.SHA256Hash) { $_.SHA256Hash }
                elseif ($_.SHA1Hash) { $_.SHA1Hash }
                elseif ($_.SHA384Hash) { $_.SHA384Hash }
                elseif ($_.SHA512Hash) { $_.SHA512Hash }
                elseif ($_.CertificateSHA256) { $_.CertificateSHA256 }
                else { "" }
        
        $notBeforeStr = ""
        $notAfterStr = ""
        if ($_.NotBefore) {
            $notBeforeStr = $_.NotBefore.ToString("yyyy-MM-dd HH:mm:ss")
        }
        if ($_.NotAfter) {
            $notAfterStr = $_.NotAfter.ToString("yyyy-MM-dd HH:mm:ss")
        }
        
        [PSCustomObject]@{
            Variable = $_.Variable
            SignatureType = $_.SignatureType
            SignatureOwner = $_.SignatureOwner
            Hash = $hash
            Subject = if ($_.Subject) { $_.Subject } else { "" }
            Issuer = if ($_.Issuer) { $_.Issuer } else { "" }
            Thumbprint = if ($_.Thumbprint) { $_.Thumbprint } else { "" }
            NotBefore = $notBeforeStr
            NotAfter = $notAfterStr
        }
    }
    
    $csvData | Export-Csv -Path $ExportCsv -NoTypeInformation -Encoding UTF8
    Write-Host "結果を CSV ファイルにエクスポートしました: $ExportCsv" -ForegroundColor Green
}

Write-Host ""
Write-Host "完了しました。" -ForegroundColor Green

# 結果をエクスポート用に返す
return $allResults
