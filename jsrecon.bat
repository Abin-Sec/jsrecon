@echo off
REM Windows launcher for jsrecon.py
REM Usage: jsrecon.bat -d example.com
where py >/dev/null 2>/dev/null && goto :use_py
where python >/dev/null 2>/dev/null && goto :use_python
echo [-] Python 3 is required: https://www.python.org/downloads/ (tick "Add python.exe to PATH")
exit /b 1
:use_py
py -3 "%~dp0jsrecon.py" %*
exit /b
:use_python
python "%~dp0jsrecon.py" %*
exit /b
