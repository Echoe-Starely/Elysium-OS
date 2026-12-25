@echo off
setlocal
chcp 65001 >nul
pushd "%~dp0" || exit /b 1
if not exist "Update-Elysium.ps1" goto incomplete
if not exist "components\" goto incomplete
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -STA -ExecutionPolicy RemoteSigned -File "%~dp0Update-Elysium.ps1" -CompleteBundle
set "update_exit=%ERRORLEVEL%"
popd
pause
exit /b %update_exit%

:incomplete
echo 请先完整解压 r1197 升级包，再双击此文件。
popd
pause
exit /b 1
