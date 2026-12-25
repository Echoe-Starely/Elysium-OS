@echo off
setlocal
chcp 65001 >nul
if not exist "%~dp0Update-Elysium.ps1" (
  echo 请先完整解压升级工具，再双击此文件。
  pause
  exit /b 1
)
pushd "%~dp0" || exit /b 1
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -STA -ExecutionPolicy RemoteSigned -File "%~dp0Update-Elysium.ps1"
set "update_exit=%ERRORLEVEL%"
popd
pause
exit /b %update_exit%
