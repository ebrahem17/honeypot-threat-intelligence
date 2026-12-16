@echo off
echo Stopping Honeypot (auto_retrain, dashboard, Cowrie)...
rem 1) stop auto_retrain + dashboard cleanly (finish the current write, save state)
wsl.exe -- bash -lc "cd /mnt/c/Users/HP/Downloads/honeypot_project && bash start_all.sh stop"
rem 2) then shut WSL down (stops Cowrie without asking for a sudo password)
wsl.exe --shutdown
echo Done.
timeout /t 3 >nul
