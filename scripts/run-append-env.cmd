@echo off
rem Run append-env.ps1 on 188 via ssh (remote powershell invocation, ASCII+CRLF only)
ssh ge@192.168.124.188 "powershell -NoProfile -ExecutionPolicy Bypass -File C:\server\rdlink-console\append-env.ps1"
