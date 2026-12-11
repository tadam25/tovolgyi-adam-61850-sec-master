#include "rbac_ldap.h"
#include <ldap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/**
 * @brief A jogkörhöz tartozó ID alapján bitshift módszerrel össze vagyolja a jogkörhöz tartozó jogosultságokat.
 * 
 * @param roleID A jogkörhöz tartozó ID.
 * @return uint32_t a bitshift végeredményeként kapott 32 bites szám.
 */
 uint32_t get_rights_for_role(int roleID) {
    switch (roleID)
    {
    case 0: /* VIEWER */
        return RIGHT_VIEW | RIGHT_REPORTING;

    case 1: /* OPERATOR */
        return RIGHT_VIEW | RIGHT_READ | RIGHT_REPORTING | RIGHT_CONTROL;

    case 2: /* ENGINEER */
        return RIGHT_VIEW | RIGHT_READ | RIGHT_DATASET | RIGHT_REPORTING | RIGHT_FILEREAD | RIGHT_FILEWRITE |
               RIGHT_FILEMNGT | RIGHT_CONFIG;
    case 3: /* INSTALLER */
        return RIGHT_VIEW | RIGHT_READ | RIGHT_REPORTING | RIGHT_FILEREAD | RIGHT_FILEWRITE | RIGHT_CONFIG;

    case 4: /* SECADM */
        return RIGHT_VIEW | RIGHT_READ | RIGHT_DATASET | RIGHT_FILEREAD | RIGHT_FILEWRITE | RIGHT_FILEMNGT |
               RIGHT_CONTROL | RIGHT_CONFIG | RIGHT_SETTINGGRP | RIGHT_SECURITY;

    case 5: /* SECAUD */
        return RIGHT_VIEW | RIGHT_READ | RIGHT_REPORTING | RIGHT_FILEREAD;

    case 6: /* RBACMNT */
        return RIGHT_VIEW | RIGHT_READ | RIGHT_FILEREAD | RIGHT_FILEMNGT | RIGHT_CONFIG | RIGHT_SETTINGGRP;

    default:
        return 0;
    }
}
/**
 * @brief Egyik bemenete a jog, amely az adott feladathoz kell (pl.: file írás/olvasás),
 * másik bemenete a klienshez tartozó rights értéke.
 * Ellenőrzi, hogy a kettő fedi-e egymást.
 * @param rights A kliens jogai.
 * @param required_right A szükséges jogosultság, amely a feladathoz kell.
 * @return true A kliens jogosult a feladatra
 * @return false A kliens nem jogosult a feladatra.
 */
bool has_rights(uint32_t rights, uint32_t required_right) {
    return (rights & required_right) != 0;
}
/**
 * @brief Beállítja a környezeti változókat a program futásához.
 * Ha van beállított alapérték, azt használja, ha nincs, akkor a paraméterként megadott name-et.
 * 
 * @param name Ha nincs alapérték beállítva, ez lesz a környezeti változó értéke.
 * @param defaultValue Alapérték, amelyet a program használ.
 * @return const char* A környezeti változó, amit a program véglegesen használ.
 */
static const char* get_env_or_default(const char* name, const char* defaultValue) {
    const char* value = getenv(name);

    if (value && value[0] != '\0')
        return value;

    return defaultValue;
}
/**
 * @brief Vannak olyan karakterek, amelyeket egy LDAP-lekérdezés nem úgy értelmez, ahogy azt mi gondoljuk
 * Emiatt bizonyos karaktereket meg kell változtatni, hogy a bind sikeres legyen.
 * 
 * @param input bemeneti karaktersorozat
 * @param output kimeneti karaktersorozat escape-elés után
 * @param outputSize a kimeneti karaktersorozat mérete
 * @return int sikeres visszatérés esetén 0, sikertelen esetén -1
 */
static int ldap_escape_filter_value(const char* input, char* output, size_t outputSize) {
    size_t inPos = 0;
    size_t outPos = 0;

    if (!input || !output || outputSize == 0)
        return -1;

    while (input[inPos] != '\0')
    {
        const char* replacement = NULL;
        char hexBuf[4];

        switch (input[inPos])
        {
        case '*':
            replacement = "\\2a";
            break;
        case '(':
            replacement = "\\28";
            break;
        case ')':
            replacement = "\\29";
            break;
        case '\\':
            replacement = "\\5c";
            break;
        default:
            hexBuf[0] = input[inPos];
            hexBuf[1] = '\0';
            replacement = hexBuf;
            break;
        }

        size_t replLen = strlen(replacement);
        if ((outPos + replLen + 1) > outputSize)
            return -1;

        memcpy(output + outPos, replacement, replLen);
        outPos += replLen;
        inPos++;
    }

    output[outPos] = '\0';
    return 0;
}
/**
 * @brief Az LLDAP-ban a jogkörök csoportokként vannak elmentve. Amikor a csoportokon végigiterálok a bind-ban,
 * a csoportok neveit ID-vá alakítom, majd ezeket mentem el.
 * 
 * @param groupName A csoport nevét tartalmazó string.
 * @return int A csoporthoz tartozó ID.
 */
static int role_id_from_group_name(const char* groupName) {
    if (groupName == NULL)
        return -1;

    if (strcmp(groupName, "viewer-role") == 0)
        return 0;

    if (strcmp(groupName, "operator-role") == 0)
        return 1;

    if (strcmp(groupName, "engineer-role") == 0)
        return 2;

    if (strcmp(groupName, "installer-role") == 0)
        return 3;

    if (strcmp(groupName, "secadm-role") == 0)
        return 4;

    if (strcmp(groupName, "secaud-role") == 0)
        return 5;

    if (strcmp(groupName, "rbacmnt-role") == 0)
        return 6;

    return -1;
}
/**
 * @brief Biztonsági okokból ellenőrizni kell, hogy egy kliens nem tartozik-e véletlen ugyanahhoz a csoporthoz többször.
 * A függvény végigiterál az LdapRoleSet-ben lévő roleID-kon. Ha megtalálja benne az aktuális értéket, akkor hibát dob.
 * 
 * @param roleSet A kapcsolat felépítése alatt használt struktúra, amely az RBAC adatokat tartalmazza.
 * @param roleID Az akutális, ellenőrizendő jogkör ID-ja.
 * @return true Igazzal tér vissza, ha már szerepel előzőleg ebben a jogkörben.
 * @return false Hamissal tér vissza, ha még nem szerepel a jogkörben.
 */
static bool role_already_present(const LdapRoleSet* roleSet, int roleID) {
    if (roleSet == NULL)
        return false;

    for (size_t i = 0; i < roleSet->roleCount; i++) {
        if (roleSet->roleIds[i] == roleID)
            return true;
    }
    return false;
}
/**
 * @brief Megkeresei a felhasználóhoz tartozó teljes elérési utat (DN). Két lépésben tudja ezt megtenni.
 * Először a teljes elérési út (uid) alapján szűr. Ha így nincs találat, név (CN) alapján is keresést indít.
 * Ha megtalálta a DN-t, egyből kicseréli a helytelen karakereket az ldap_escape_filter_value függvénnyel.
 * 
 * @param ld LDAP kapcsolat objektuma
 * @param peopleBaseDn A keresés bázis útvonala, ahonnan a keresést indítja.
 * @param username A keresett név.
 * @param userDnBuf A megtalált név tárolására szükséges puffer.
 * @param userDnBufSize A puffer mérete bájtban.
 * @return true Sikeres találat esetén true-val tér vissza.
 * @return false Sikertelen találat esetén false-szal tér vissza.
 */
static bool find_user_dn(LDAP* ld, const char* peopleBaseDn, const char* username, char* userDnBuf, size_t userDnBufSize) {
    int rc;
    char escapedUsername[512];
    char filter[640];
    char* attrs[] = {"dn", NULL};
    LDAPMessage* res = NULL;
    LDAPMessage* entry = NULL;
    char* dn = NULL;

    if (!ld || !peopleBaseDn || !username || !userDnBuf || userDnBufSize == 0)
        return false;

    userDnBuf[0] = '\0';

    if (ldap_escape_filter_value(username, escapedUsername, sizeof(escapedUsername)) != 0) {
        fprintf(stderr, "ERROR: failed to escape LDAP username\n");
        return false;
    }

    snprintf(filter, sizeof(filter), "(uid=%s)", escapedUsername);
    rc = ldap_search_ext_s(ld, peopleBaseDn, LDAP_SCOPE_SUBTREE, filter, attrs, 0, NULL, NULL, NULL, 0, &res);

    if (rc != LDAP_SUCCESS) {
        fprintf(stderr, "ldap_search_ext_s failed for filter %s: %s\n", filter, ldap_err2string(rc));
        return false;
    }

    entry = ldap_first_entry(ld, res);

    if (entry == NULL) {
        ldap_msgfree(res);
        snprintf(filter, sizeof(filter), "(cn=%s)", escapedUsername);

        rc = ldap_search_ext_s(ld, peopleBaseDn, LDAP_SCOPE_SUBTREE, filter, attrs, 0, NULL, NULL, NULL, 0, &res);

        if (rc != LDAP_SUCCESS) {
            fprintf(stderr, "ldap_search_ext_s failed for filter %s: %s\n", filter, ldap_err2string(rc));
            return false;
        }

        entry = ldap_first_entry(ld, res);
    }

    if (entry == NULL) {
        fprintf(stderr, "WARN: user '%s' not found in LDAP base '%s' by uid or cn\n", username, peopleBaseDn);
        ldap_msgfree(res);
        return false;
    }

    dn = ldap_get_dn(ld, entry);
    if (dn == NULL) {
        ldap_msgfree(res);
        return false;
    }

    strncpy(userDnBuf, dn, userDnBufSize - 1);
    userDnBuf[userDnBufSize - 1] = '\0';

    ldap_memfree(dn);
    ldap_msgfree(res);
    return true;
}
/**
 * @brief Végigiterál a csoportokon. Ha talál olyan csoportot, amelynek tagja a kliens, annak a csoportnak a nevét
 * átalakítja roleID-vá, és a roleID-t, valamint a hozzá tartozó jogköröket elmenti a klien LdapRoleSet struktúrájába.
 *
 * @param ld LDAP kapcsolat objektuma.
 * @param groupsBaseDn A keresett bázis útvonala, ahonnan a keresést indítja.
 * @param userDn A kliens DN-je (teljes elérési útvonala).
 * @param roleSet A kapcsolat felépítése alatt használt struktúra, amely az RBAC adatokat tartalmazza.
 * @return true Ha van találat, true-val tér vissza.
 * @return false Ha bármely hiba miatt a kliens keresése vagy a csoportok keresése hibár, false-szal tér vissza.
 */
static bool load_roles_from_groups(LDAP* ld, const char* groupsBaseDn, const char* userDn, LdapRoleSet* roleSet) {
    int rc;
    char escapedUserDn[1024];
    char filter[1400];
    char* attrs[] = {"cn", NULL};
    LDAPMessage* res = NULL;
    LDAPMessage* entry = NULL;

    if (!ld || !groupsBaseDn || !userDn || !roleSet)
        return false;

    roleSet->roleCount = 0;
    roleSet->rights = 0;

    if (ldap_escape_filter_value(userDn, escapedUserDn, sizeof(escapedUserDn)) != 0)
    {
        fprintf(stderr, "ERROR: failed to escape LDAP user DN\n");
        return false;
    }

    int written = snprintf(filter, sizeof(filter), "(|(member=%s)(uniqueMember=%s))", escapedUserDn, escapedUserDn);

    if (written < 0 || written >= (int)sizeof(filter))
    {
        fprintf(stderr, "ERROR: LDAP group filter too long\n");
        return false;
    }

    rc = ldap_search_ext_s(ld, groupsBaseDn, LDAP_SCOPE_SUBTREE, filter, attrs, 0, NULL, NULL, NULL, 0, &res);

    if (rc != LDAP_SUCCESS)
    {
        fprintf(stderr, "ldap_search_ext_s failed for group filter %s: %s\n", filter, ldap_err2string(rc));
        return false;
    }

    for (entry = ldap_first_entry(ld, res); entry != NULL; entry = ldap_next_entry(ld, entry))
    {
        struct berval** vals = ldap_get_values_len(ld, entry, "cn");

        if (vals && vals[0] && vals[0]->bv_val)
        {
            int roleID = role_id_from_group_name(vals[0]->bv_val);

            if (roleID >= 0 && !role_already_present(roleSet, roleID))
            {
                if (roleSet->roleCount < MAX_LDAP_ROLES)
                {
                    roleSet->roleIds[roleSet->roleCount++] = roleID;
                    roleSet->rights |= get_rights_for_role(roleID);
                }
            }
        }

        if (vals)
            ldap_value_free_len(vals);
    }

    ldap_msgfree(res);
    return (roleSet->roleCount > 0);
}
/**
 * @brief Az előző függvények itt "érnek össze".
 * A környezeti változók alapján kiépít egy LDAP kapcsolatot.
 * Elvégzi a bind-ot, majd megkeresi a kliens DN-jét, ezután lekéri a hozzá tartozó jogköröket,
 * amelyek adatait egy LdapRoleSet struktúrába menti ki.
 *
 * @param username A keresendő kliens neve.
 * @param roleSet A kapcsolat felépítése alatt használt struktúra, amely az RBAC adatokat tartalmazza.
 * @return true True-val tér vissza, ha sikeres volt a klienshez tartozó jogkörök azonosítása.
 * @return false Ha bármely bemenet üres
 *  - ha nem sikerült az LDAP kapcsolat kiépítése, vagy a bind
 *  - esetleg a klienst nem lehetett megtalálni és nincs hozzárendelve csoport, false-szal tér vissza.
 */
bool get_roles_from_ldap(const char* username, LdapRoleSet* roleSet) {
    LDAP* ld = NULL;
    int rc;
    int version = LDAP_VERSION3;
    char userDn[1024];

    const char* ldapUri = get_env_or_default("RBAC_LDAP_URI", "ldaps://localhost:6360");
    const char* ldapCaFile = get_env_or_default("RBAC_LDAP_CA_FILE", "ca.crt");
    const char* bindDn = get_env_or_default("RBAC_LDAP_BIND_DN", "cn=admin,ou=people,dc=example,dc=com");
    const char* bindPw = get_env_or_default("RBAC_LDAP_BIND_PW", "adminpassword");
    const char* peopleBaseDn = get_env_or_default("RBAC_LDAP_BASE_DN", "ou=people,dc=example,dc=com");
    const char* groupsBaseDn = get_env_or_default("RBAC_LDAP_GROUP_BASE_DN", "ou=groups,dc=example,dc=com");

    if (!username || username[0] == '\0' || roleSet == NULL)
        return false;

    memset(roleSet, 0, sizeof(LdapRoleSet));
    userDn[0] = '\0';

    rc = ldap_initialize(&ld, ldapUri);
    if (rc != LDAP_SUCCESS)
    {
        fprintf(stderr, "ldap_initialize failed: %s\n", ldap_err2string(rc));
        return false;
    }

    ldap_set_option(ld, LDAP_OPT_PROTOCOL_VERSION, &version);

    {
    int requireCert = LDAP_OPT_X_TLS_DEMAND;

    rc = ldap_set_option(NULL, LDAP_OPT_X_TLS_CACERTFILE, ldapCaFile);
    if (rc != LDAP_OPT_SUCCESS)
        fprintf(stderr, "WARN: failed to set LDAP CA cert file: %s\n", ldapCaFile);

    rc = ldap_set_option(NULL, LDAP_OPT_X_TLS_REQUIRE_CERT, &requireCert);
    if (rc != LDAP_OPT_SUCCESS)
        fprintf(stderr, "WARN: failed to require LDAP certificate validation\n");
    }

    printf("Connecting to LDAP via %s using CA file %s\n", ldapUri, ldapCaFile);

    {
        struct berval cred;
        cred.bv_val = (char*)bindPw;
        cred.bv_len = strlen(bindPw);

        rc = ldap_sasl_bind_s(ld, bindDn, LDAP_SASL_SIMPLE, &cred, NULL, NULL, NULL);
        if (rc != LDAP_SUCCESS)
        {
            fprintf(stderr, "ldap_sasl_bind_s failed for bind DN '%s': %s\n", bindDn, ldap_err2string(rc));
            ldap_unbind_ext_s(ld, NULL, NULL);
            return false;
        }
    }

    if (!find_user_dn(ld, peopleBaseDn, username, userDn, sizeof(userDn)))
    {
        ldap_unbind_ext_s(ld, NULL, NULL);
        return false;
    }

    if (!load_roles_from_groups(ld, groupsBaseDn, userDn, roleSet))
    {
        fprintf(stderr, "WARN: user '%s' has no recognized role groups\n", username);
        ldap_unbind_ext_s(ld, NULL, NULL);
        return false;
    }

    printf("LDAP group role lookup success: user='%s' dn='%s' roleCount=%u rights=0x%08x\n", username, userDn,
           (unsigned)roleSet->roleCount, (unsigned)roleSet->rights);

    ldap_unbind_ext_s(ld, NULL, NULL);
    return true;
}
