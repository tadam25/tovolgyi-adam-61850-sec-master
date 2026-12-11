#!/bin/bash

set -e

if [ $# -ne 1 ]; then
    echo "Használat: $0 <CN>"
    exit 1
fi

CN="$1"

rm -f client.csr client.key client.crt

openssl genrsa -out client.key 2048
openssl req -new -key client.key -out client.csr -subj "/CN=${CN}"
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out client.crt -days 365 -sha256

echo "Új kliens tanúsítvány elkészült CN=${CN}"
openssl x509 -in client.crt -noout -subject
