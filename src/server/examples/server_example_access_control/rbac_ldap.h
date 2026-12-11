#ifndef RBAC_LDAP_H
#define RBAC_LDAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
/**
 * @brief A jogokhoz tartozó azonosítók bitshiftelt értékei
 * 
 */
#define RIGHT_VIEW (1u << 0)
#define RIGHT_READ (1u << 1)
#define RIGHT_DATASET (1u << 2)
#define RIGHT_REPORTING (1u << 3)
#define RIGHT_FILEREAD (1u << 4)
#define RIGHT_FILEWRITE (1u << 5)
#define RIGHT_FILEMNGT (1u << 6)
#define RIGHT_CONTROL (1u << 7)
#define RIGHT_CONFIG (1u << 8)
#define RIGHT_SETTINGGRP (1u << 9)
#define RIGHT_SECURITY (1u << 10)

/**
 * @brief A jogkörökhöz tartozó azonosítók (késebbi roleID-k)
 * 
 */
#define ROLE_VIEWER 0
#define ROLE_OPERATOR 1
#define ROLE_ENGINEER 2
#define ROLE_INSTALLER 3
#define ROLE_SECADM 4
#define ROLE_SECAUD 5
#define ROLE_RBACMNT 6
#define MAX_LDAP_ROLES 16
/**
 * @brief Az LDAP-lekérdezés alatt az LdapRoleSet struktúrát töltjük fel értékkel
 * 
 */
typedef struct
{
    int roleIds[MAX_LDAP_ROLES];
    size_t roleCount;
    uint32_t rights;
} LdapRoleSet;

uint32_t get_rights_for_role(int roleID);
bool has_permission(int roleID, uint32_t required_right);
bool has_rights(uint32_t rights, uint32_t required_right);
bool get_roles_from_ldap(const char* username, LdapRoleSet* roleSet);

#endif
