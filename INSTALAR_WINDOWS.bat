@echo off
python -m pip install -r "%~dp0requirements.txt"
if errorlevel 1 echo Falha na instalacao. Verifique o Python e a internet.
pause
