#!/bin/bash
# Cseréld le a dc részeket arra, amit a fenti namingContexts parancs kiadott!
ldapsearch -H ldap://localhost:3890 -x \
    -D "uid=admin,ou=people,dc=crysys,dc=hu" \
    -w "admin_password" \
    -b "ou=people,dc=crysys,dc=hu" \
    "(objectClass=person)" | grep -E "dn:|uid:|iec62351RoleID:"
