#!/bin/bash

PCAP_FILE="capture.pcapng"
KEYLOG_FILE="$(pwd)/tls_key_client.log"
OUTPUT_FILE="output.txt"

tshark  -r "$PCAP_FILE" \
	-o "tls.keylog_file:$KEYLOG_FILE" \
	-d tcp.port==61850,tls \
	-d tls.port==61850,tpkt \
	-V > "$OUTPUT_FILE"
