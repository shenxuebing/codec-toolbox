@echo off
chcp 65001 >nul
title 编解码工具箱 - 本地服务
cd /d "%~dp0"

REM 已在运行则提示后退出
netstat -ano | findstr ":8792" | findstr "LISTENING" >nul 2>&1
if %errorlevel%==0 (
    echo 服务已在运行：http://127.0.0.1:8792/index.html
    start "" "http://127.0.0.1:8792/index.html"
    pause
    exit /b 0
)

echo ============================================
echo   编解码工具箱 本地服务启动中...
echo   地址：http://127.0.0.1:8792/index.html
echo   关闭本窗口或运行 停止服务.bat 即可停止
echo ============================================

REM 自动打开浏览器
start "" "http://127.0.0.1:8792/index.html"
python -m http.server 8792 --bind 127.0.0.1

REM python 不存在时降级提示
echo.
echo [错误] 未找到 python，请先安装 Python 3 并加入 PATH。
pause
