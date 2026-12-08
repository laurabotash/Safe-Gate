# Установка корневого сертификата SafeGate на рабочую станцию Windows.
# Запуск в PowerShell от имени администратора:
#   powershell -ExecutionPolicy Bypass -File install-ca-windows.ps1 -Cert mitmproxy-ca-cert.cer
# Chrome и Edge используют хранилище Windows; Firefox — тоже (enterprise roots).
param([string]$Cert = "mitmproxy-ca-cert.cer")

if (-not (Test-Path $Cert)) { Write-Host "Нет файла $Cert" -ForegroundColor Red; exit 1 }
Import-Certificate -FilePath $Cert -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Write-Host "Сертификат SafeGate Root CA установлен. Перезапустите браузер." -ForegroundColor Green
