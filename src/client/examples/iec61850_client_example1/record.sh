#!/bin/bash

# Változók beállítása
INTERFACE="any"
PORT="61850"
OUTPUT_FILE="capture.pcapng"

echo "--- IEC 61850 Forgalomrögzítés Indítása ---"
echo "Interfész: $INTERFACE"
echo "Port: $PORT"
echo "Mentés helye: $OUTPUT_FILE"
echo "Leállításhoz nyomj [CTRL+C]-t!"
echo "-------------------------------------------"

# A tcpdump futtatása
# -i: interfész, -w: fájlba írás, 'tcp port...': szűrő
sudo tcpdump -i $INTERFACE tcp port $PORT -w $OUTPUT_FILE
