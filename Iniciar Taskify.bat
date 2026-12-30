@echo off
title Taskify
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo.
  echo  Falta instalar o Node.js. Baixe a versao LTS em https://nodejs.org
  echo  Depois de instalar, abra este arquivo de novo.
  echo.
  pause
  exit /b 1
)
node -e "const [a,b]=process.versions.node.split('.').map(Number);process.exit(a>22||(a===22&&b>=13)?0:1)"
if errorlevel 1 (
  echo.
  echo  Seu Node.js e antigo. Baixe a versao LTS em https://nodejs.org
  echo.
  pause
  exit /b 1
)
node server.mjs
pause
