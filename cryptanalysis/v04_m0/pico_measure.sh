#!/bin/bash
# SPDX-License-Identifier: MIT
# Flash Pico images from WSL and record their USB serial output.
#   cryptanalysis/v04_m0/pico_measure.sh LOGDIR NAME=UF2 [NAME=UF2 ...]
# For each image: wait for the BOOTSEL drive (E:, INFO_UF2.TXT, up to
# 20 min), copy the UF2, read the serial port (PICO_PORT, default COM9) for
# PICO_READ seconds (default 70), then send 'B' so that the firmware
# (examples/pico/main.c) reboots into BOOTSEL for the next image.
set -u
LOGDIR=$1; shift
PORT=${PICO_PORT:-COM9}; READ=${PICO_READ:-70}
DISTRO=${WSL_DISTRO_NAME:-Ubuntu}
mkdir -p "$LOGDIR"
ps() { powershell.exe -NoProfile -Command "$1" 2>&1 | tr -d '\r'; }
for pair in "$@"; do
    name=${pair%%=*}; uf2=$(realpath "${pair#*=}")
    win="\\\\wsl.localhost\\$DISTRO${uf2//\//\\}"
    echo "[$(date +%T)] $name: waiting for BOOTSEL drive"
    ok=$(ps "\$end=(Get-Date).AddMinutes(20); while((Get-Date) -lt \$end){ if(Test-Path 'E:\\INFO_UF2.TXT'){ 'yes'; break }; Start-Sleep -Milliseconds 500 }")
    [ "$ok" = yes ] || { echo "$name: no BOOTSEL drive, stopping"; exit 1; }
    sha256sum "$uf2" > "$LOGDIR/$name.uf2.sha256"
    ps "Copy-Item '$win' 'E:\\'" ; echo "[$(date +%T)] $name: copied $uf2"
    ps "\$end=(Get-Date).AddSeconds(60); while((Get-Date) -lt \$end){ if([System.IO.Ports.SerialPort]::GetPortNames() -contains '$PORT'){ break }; Start-Sleep -Milliseconds 500 }; Start-Sleep -Seconds 2
\$p = New-Object System.IO.Ports.SerialPort '$PORT',115200; \$p.DtrEnable=\$true; \$p.ReadTimeout=1000; \$p.Open()
\$end=(Get-Date).AddSeconds($READ); \$out=''
while((Get-Date) -lt \$end){ try { \$out += \$p.ReadExisting() } catch {}; Start-Sleep -Milliseconds 200 }
\$p.Write('B'); Start-Sleep -Seconds 4; try { \$out += \$p.ReadExisting() } catch {}; try { \$p.Close() } catch {}; \$out" > "$LOGDIR/$name.txt"
    echo "[$(date +%T)] $name: $(grep -c 'RESULT -> PASS' "$LOGDIR/$name.txt") PASS runs, $(grep -c 'FAIL' "$LOGDIR/$name.txt") FAIL lines"
done
