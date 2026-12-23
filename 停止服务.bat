@echo off
chcp 65001 >nul
title 编解码工具箱 - 停止本地服务

echo 正在停止 8792 端口上的本地服务...
for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":8792" ^| findstr "LISTENING"') do (
    echo   结束进程 PID=%%a
    taskkill /F /PID %%a >nul 2>&1
)
echo 已停止。
timeout /t 2 >nul
