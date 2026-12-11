#!/bin/bash
export RBAC_LDAP_URI="ldaps://localhost:6360"
export RBAC_LDAP_CA_FILE="$(pwd)/ca.crt"
export RBAC_LDAP_BIND_DN="cn=admin,ou=people,dc=example,dc=com"
export RBAC_LDAP_BIND_PW="adminpassword"
export RBAC_LDAP_BASE_DN="ou=people,dc=example,dc=com"
export RBAC_LDAP_GROUP_BASE_DN="ou=groups,dc=example,dc=com"
export SSLKEYLOGFILE="$(pwd)/tls_keys.log"

sudo --preserve-env=RBAC_LDAP_URI,RBAC_LDAP_CA_FILE,RBAC_LDAP_BIND_DN,RBAC_LDAP_BIND_PW,RBAC_LDAP_BASE_DN,RBAC_LDAP_GROUP_BASE_DN,SSLKEYLOGFILE ./server_example_access_control
