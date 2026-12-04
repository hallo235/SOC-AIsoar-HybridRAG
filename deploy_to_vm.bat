@echo off
setlocal enabledelayedexpansion

echo ==========================================================
echo   SOC-AISOAR-HYBRIDRAG: ONE-CLICK DEPLOY TO UBUNTU VM
echo ==========================================================
echo.

set /p VM_IP="[1/3] Nhap dia chi IP cua may ao Ubuntu (vd: 192.168.123.10): "
if "%VM_IP%"=="" (
    echo [ERROR] IP khong duoc de trong!
    pause
    exit /b 1
)

set /p VM_USER="[2/3] Nhap ten user tren Ubuntu (mac dinh: ubuntu): "
if "%VM_USER%"=="" set VM_USER=ubuntu

echo.
echo [3/3] Dang dong goi va gui ma nguon sang %VM_USER%@%VM_IP%...
echo.

REM Kiem tra ssh va scp co san tren Windows
where scp >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Khong tim thay lenh scp tren Windows!
    pause
    exit /b 1
)

REM Tao thu muc tren Ubuntu neu chua co
ssh %VM_USER%@%VM_IP% "mkdir -p ~/SOC-AIsoar-HybridRAG"

REM Dong goi bang tar va gui qua SSH de toc do copy nhanh nhat
echo Dang nen va copy ma nguon...
tar --exclude=".git" --exclude="__pycache__" --exclude=".venv" --exclude="*.tar.gz" -czf _temp_soar_deploy.tar.gz .
scp _temp_soar_deploy.tar.gz %VM_USER%@%VM_IP%:~/SOC-AIsoar-HybridRAG/
del _temp_soar_deploy.tar.gz >nul 2>&1

echo.
echo ==========================================================
echo   Dang kich hoat tu dong cai dat tren Ubuntu...
echo ==========================================================
ssh -t %VM_USER%@%VM_IP% "cd ~/SOC-AIsoar-HybridRAG && tar -xzf _temp_soar_deploy.tar.gz && rm -f _temp_soar_deploy.tar.gz && chmod +x quick_start.sh deploy/ubuntu/*.sh && sudo ./quick_start.sh"

echo.
echo ==========================================================
echo   HOAN TAT! Ban co the mo Dashboard tai http://%VM_IP%:8765
echo ==========================================================
pause
