# Tải bộ dữ liệu thật flaws.cloud CloudTrail (~240 MB, ~1.94 triệu sự kiện) qua HTTPS
# và kiểm định cứng mã băm MD5 chính thức của Summit Route trước khi cho phép sử dụng.

$ErrorActionPreference = "Stop"
$ExpectedMd5 = "4F0481C6BE700FFC7610DBBF8CEE5578"
$OutDir = Join-Path $PSScriptRoot "..\data\real_datasets\flaws_cloud"
$TarPath = Join-Path $OutDir "flaws_cloudtrail_logs.tar"
$DownloadUrl = "https://summitroute.com/downloads/flaws_cloudtrail_logs.tar"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

if (Test-Path $TarPath) {
    Write-Host "[1/2] Phát hiện tệp đã tải sẵn, đang kiểm tra chữ ký băm MD5..." -ForegroundColor Cyan
} else {
    Write-Host "[1/2] Đang tải flaws_cloudtrail_logs.tar (~240 MB) qua HTTPS từ summitroute.com..." -ForegroundColor Cyan
    curl.exe -fL $DownloadUrl -o $TarPath
}

Write-Host "[2/2] Đang đối chiếu mã băm mật mã MD5..." -ForegroundColor Cyan
$ActualHash = (Get-FileHash -Path $TarPath -Algorithm MD5).Hash.ToUpper()

if ($ActualHash -ne $ExpectedMd5) {
    Remove-Item -Force $TarPath -ErrorAction SilentlyContinue
    throw "[CẢNH BÁO BẢO MẬT] Mã băm MD5 KHÔNG KHỚP! Kỳ vọng: $ExpectedMd5 | Thực tế: $ActualHash. Đã xóa tệp ngay lập tức!"
}

$SizeMb = [math]::Round((Get-Item $TarPath).Length / 1MB, 2)
Write-Host "[OK] XÁC THỰC TOÀN VẸN 100%! MD5 = $ActualHash | Dung lượng = $SizeMb MB" -ForegroundColor Green
Write-Host "Tệp lưu an toàn tại: $TarPath (Eldreda Rust sẽ đọc streaming trực tiếp từ .tar, không cần giải nén ra ổ D:!)" -ForegroundColor Green
