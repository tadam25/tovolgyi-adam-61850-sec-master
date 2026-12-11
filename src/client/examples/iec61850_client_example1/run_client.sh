#!/bin/bash

mkdir -p ./vmd-filestore
export SSLKEYLOGFILE="$(pwd)/tls_key_client.log"
echo "SSLKEYLOGFILE=$SSLKEYLOGFILE"

./client_example1 10.75.1.9
