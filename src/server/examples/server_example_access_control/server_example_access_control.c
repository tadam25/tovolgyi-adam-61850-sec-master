#include "hal_thread.h"
#include "iec61850_server.h"
#include "iso_connection_parameters.h"
#include "mbedtls/oid.h"
#include "mbedtls/x509_crt.h"
#include "mms_server.h"
#include "rbac_ldap.h"
#include "static_model.h"
#include "tls_config.h"

#include <math.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TLS_CA_CERT_FILE "ca.crt"
#define TLS_SERVER_CERT_FILE "server.crt"
#define TLS_SERVER_KEY_FILE "server.key"

#define TLS_PORT 61850
/**
 * @brief Miután az LDAP lekérdezés megtörtént a get_roles_from_ldap-pal, utána a program
 * egy SecurityContext-ben struktúrában tárolja a klienshez tartozó RBAC attribútumokat.
 * 
 */
typedef struct {
    char cn[256];
    int roleIds[MAX_LDAP_ROLES];
    size_t roleCount;
    uint32_t rights;
} SecurityContext;

typedef struct sConnectionRightsEntry
{
    char clientAddress[64];
    uint32_t rights;
    struct sConnectionRightsEntry* next;
} ConnectionRightsEntry;

static ConnectionRightsEntry* g_connectionRights = NULL;

/**
 * @brief A függvény a klienstől kapott cert-ből kiolvassa a CN (common name) értékét.
 * Létrehoz egy x509 cert típusú változót -> ha sikertelen, kilép a függvényből
 * Ha sikeres, megpróbálja kiolvasni a cert-ből a 'name' field-et.
 * 
 * @param certDer A tanúsítvány bináris formája.
 * @param certLen A tanúsítvány hossza.
 * @param cnBuf Karakterosozat, ahova a kinyert CN kerül.
 * @param cnBufLen A kinyert CN hossza.
 * @return true Sikeres találat esetén true-val tér vissza.
 * @return false Sikertelen találat esetén false-szal tér vissza.
 */
static bool extractCNFromDer(const uint8_t* certDer, size_t certLen, char* cnBuf, size_t cnBufLen) {
    if (!certDer || certLen == 0 || !cnBuf || cnBufLen == 0)
        return false;

    cnBuf[0] = '\0';

    mbedtls_x509_crt cert;
    mbedtls_x509_crt_init(&cert);

    int ret = mbedtls_x509_crt_parse_der(&cert, certDer, certLen);
    if (ret != 0) {
        fprintf(stderr, "ERROR: mbedtls_x509_crt_parse_der failed: -0x%04X\n", (unsigned)(-ret));
        mbedtls_x509_crt_free(&cert);
        return false;
    }

    bool found = false;
    const mbedtls_x509_name* name = &cert.subject;

    while (name != NULL) {
        if (MBEDTLS_OID_CMP(MBEDTLS_OID_AT_CN, &name->oid) == 0) {
            size_t copyLen = (name->val.len < (cnBufLen - 1)) ? name->val.len : (cnBufLen - 1);
            memcpy(cnBuf, name->val.p, copyLen);
            cnBuf[copyLen] = '\0';
            found = true;
            break;
        }
        name = name->next;
    }

    mbedtls_x509_crt_free(&cert);
    return found;
}
/**
 * @brief Visszaadja a paraméterként megadott kapcsolathoz tartozó SecurityContext-ben
 * lévő rights-ot, ami 32 biten tárolja a jogokat.
 * 
 * @param connection A klien-szerver kapcsolatot tartalmazó objektum.
 * @return uint32_t A kliens SecurityContext-jének a right értéke.
 */
static uint32_t getRightsFromConnection(ClientConnection connection) {
    SecurityContext* ctx = (SecurityContext*)ClientConnection_getSecurityToken(connection);
    if (ctx == NULL)
        return 0;
    return ctx->rights;
}
/**
 * @brief A paraméterként megadott SecurityContext-ben lévő jogköröket írja ki a konzolra.
 * 
 * @param ctx A kliens inicializálásakor létrejövő SecurityContext.
 */
static void printRoles(const SecurityContext* ctx)
{
    if (ctx == NULL)
        return;

    printf("Roles for %s:", ctx->cn);

    for (size_t i = 0; i < ctx->roleCount; i++)
        printf(" %d", ctx->roleIds[i]);

    printf("\n");
}
/**
 * @brief Ez a függvény hitelesíti a klienst.
 * Ellenőrzi, hogy a hitelesítés TLS alapú-e. Kinyeri a CN mezőt a extractCNFromDer függvénnyel,
 * lekéri a kliens jogosultságait, majd létrehoz egy SecurityContext objektumot,
 * amelybe eltárolja az LDAP kérés alatt összeállított LdapRoleSet struktúrát.
 *
 * @param parameter A libiec61850 által definiált általános pointer, nincs használva.
 * @param authParameter A kliens tanúsítványát tartalmazó objektum.
 * @param securityToken Ide fog mentődnia SecurityContext
 * @param appReference ISO alkalmazási hivatkozás, nincs használva.
 * @return true Sikeres lefutás esetén true-val tér vissza.
 * @return false Sikertelen lefutás esetén false-szal tér vissza.
 */
static bool authenticator(void* parameter, AcseAuthenticationParameter authParameter, void** securityToken,
              IsoApplicationReference* appReference) {
    (void)parameter;
    (void)appReference;

    if (securityToken)
        *securityToken = NULL;

    if (authParameter == NULL) {
        fprintf(stderr, "Authentication failed: missing auth parameter\n");
        return false;
    }

    if (authParameter->mechanism != ACSE_AUTH_TLS) {
        fprintf(stderr, "Authentication failed: TLS client certificate required\n");
        return false;
    }

    char cnBuf[256];

    if (!extractCNFromDer(authParameter->value.certificate.buf, (size_t)authParameter->value.certificate.length, cnBuf,
                          sizeof(cnBuf))) {
        fprintf(stderr, "Authentication failed: cannot extract CN from client certificate\n");
        return false;
    }

    LdapRoleSet roleSet;

    if (!get_roles_from_ldap(cnBuf, &roleSet)) {
        fprintf(stderr, "Authentication failed for CN=%s: no LDAP role\n", cnBuf);
        return false;
    }

    SecurityContext* ctx = (SecurityContext*)calloc(1, sizeof(SecurityContext));
    if (ctx == NULL) {
        fprintf(stderr, "Authentication failed: out of memory\n");
        return false;
    }

    strncpy(ctx->cn, cnBuf, sizeof(ctx->cn) - 1);
    ctx->cn[sizeof(ctx->cn) - 1] = '\0';
    ctx->roleCount = roleSet.roleCount;
    ctx->rights = roleSet.rights;

    for (size_t i = 0; i < roleSet.roleCount; i++)
        ctx->roleIds[i] = roleSet.roleIds[i];

    if (securityToken)
        *securityToken = ctx;

    printf("Authenticated client CN=%s roleCount=%u rights=0x%08x\n", ctx->cn, (unsigned)ctx->roleCount,
           (unsigned)ctx->rights);

    printRoles(ctx);
    return true;
}


static int running = 0;
static IedServer iedServer = NULL;
/**
 * @brief Megszakítási kéréseket kezelő függvény. Ctrl+C esetén a kilépés előtt
 * felszabadítja az szükséges erőforrásokat, meggátolva ezzel a helytelen kilépést.
 * 
 * @param signalId Rendszerüzenet azonosítója.
 */
void sigint_handler(int signalId)
{
    running = 0;
}

/**
 * @brief ACSIClass (Abstract Communication Service Interface) bemenetből csinál karakterláncot.
 * Ezt később logoláshoz lehet használni, hogy könnyebben lehessen olvasni a ACSI-k értékeit.
 *
 * @param acsiClass A konvertálandó ACSI objektum.
 * @return const char* Az ACSI neve.
 */
static const char* ACSIClassToStr(ACSIClass acsiClass) {
    switch (acsiClass) {
    case ACSI_CLASS_BRCB:
        return "BRCB";
    case ACSI_CLASS_URCB:
        return "URCB";
    case ACSI_CLASS_GoCB:
        return "GoCB";
    case ACSI_CLASS_SGCB:
        return "SGCB";
    case ACSI_CLASS_LCB:
        return "LCB";
    case ACSI_CLASS_GsCB:
        return "GsCB";
    case ACSI_CLASS_LOG:
        return "log";
    case ACSI_CLASS_DATA_SET:
        return "dataset";
    case ACSI_CLASS_DATA_OBJECT:
        return "data-object";
    case ACSI_CLASS_MSVCB:
        return "MSVCB";
    case ACSI_CLASS_USVCB:
        return "USVCB";
    default:
        return "unknown";
    }
}
/**
 * @brief Amikor a kliens ACSI Control művelete szeretne végezni, ez a függvény fut le.
 * Feladata, hogy frissítse az objektum állapotát és logolja a frissítés időpontját is.
 *
 * @param action A vezérlés típusa.
 * @param parameter Az adatmodell-objeuktum mutatója.
 * @param value A kliens által küldött új érték.
 * @param test Bit, amellyel be lehet állítani, hogy a függvényt valóban használni szeretnénk-e, vagy sem.
 * @return ControlHandlerResult libiec61850 által deklarált ControlHandlerResult típusú változó,
 * amely a módosítás állapotáról ad visszajelzést.
 */
static ControlHandlerResult controlHandlerForBinaryOutput(ControlAction action, void* parameter, MmsValue* value, bool test) {
    (void)action;

    if (test)
        return CONTROL_RESULT_FAILED;

    if (MmsValue_getType(value) == MMS_BOOLEAN)
        printf("received binary control command: %s\n", MmsValue_getBoolean(value) ? "on" : "off");
    else
        return CONTROL_RESULT_FAILED;

    uint64_t timeStamp = Hal_getTimeInMs();

    if (parameter == IEDMODEL_GenericIO_GGIO1_SPCSO1) {
        IedServer_updateUTCTimeAttributeValue(iedServer, IEDMODEL_GenericIO_GGIO1_SPCSO1_t, timeStamp);
        IedServer_updateAttributeValue(iedServer, IEDMODEL_GenericIO_GGIO1_SPCSO1_stVal, value);
    }
    if (parameter == IEDMODEL_GenericIO_GGIO1_SPCSO2) {
        IedServer_updateUTCTimeAttributeValue(iedServer, IEDMODEL_GenericIO_GGIO1_SPCSO2_t, timeStamp);
        IedServer_updateAttributeValue(iedServer, IEDMODEL_GenericIO_GGIO1_SPCSO2_stVal, value);
    }
    if (parameter == IEDMODEL_GenericIO_GGIO1_SPCSO3) {
        IedServer_updateUTCTimeAttributeValue(iedServer, IEDMODEL_GenericIO_GGIO1_SPCSO3_t, timeStamp);
        IedServer_updateAttributeValue(iedServer, IEDMODEL_GenericIO_GGIO1_SPCSO3_stVal, value);
    }
    if (parameter == IEDMODEL_GenericIO_GGIO1_SPCSO4) {
        IedServer_updateUTCTimeAttributeValue(iedServer, IEDMODEL_GenericIO_GGIO1_SPCSO4_t, timeStamp);
        IedServer_updateAttributeValue(iedServer, IEDMODEL_GenericIO_GGIO1_SPCSO4_stVal, value);
    }

    return CONTROL_RESULT_OK;
}
/**
 * @brief A kliens-szerver kapcsolatért felelős függvény.
 * Gondoskodik a kapcsolatok létrejöveteléről és bontásáról,
 * valamint az esetleges TLS titkosításról is.
 * 
 * @param self Az IedServer példánya.
 * @param connection A kliens-szerver kapcsolathoz tartozó objektum.
 * @param connected Bit, amely jelzi, hogy van-e kapcsolat, vagy nincs.
 * @param parameter Felhasználói paraméter, nincs használva.
 */

static void normalizeClientAddress(const char* input, char* output, size_t outputSize)
{
    size_t i = 0;

    if ((input == NULL) || (output == NULL) || (outputSize == 0))
    {
        return;
    }

    while ((input[i] != '\0') && (input[i] != ':') && (i < outputSize - 1))
    {
        output[i] = input[i];
        i++;
    }

    output[i] = '\0';
}

static void storeRightsForClientAddress(const char* clientAddress, uint32_t rights) {
    char normalized[64];
    ConnectionRightsEntry* entry;

    normalizeClientAddress(clientAddress, normalized, sizeof(normalized));

    printf("STORE rights client=%s normalized=%s rights=0x%08x\n", clientAddress ? clientAddress : "-", normalized,
           (unsigned)rights);

    entry = g_connectionRights;

    while (entry != NULL)
    {
        if (strcmp(entry->clientAddress, normalized) == 0)
        {
            entry->rights = rights;
            return;
        }

        entry = entry->next;
    }

    entry = (ConnectionRightsEntry*)calloc(1, sizeof(ConnectionRightsEntry));

    if (entry == NULL)
        return;

    strncpy(entry->clientAddress, normalized, sizeof(entry->clientAddress) - 1);
    entry->rights = rights;
    entry->next = g_connectionRights;
    g_connectionRights = entry;
}

static uint32_t getRightsForClientAddress(const char* clientAddress) {
    char normalized[64];
    ConnectionRightsEntry* entry = g_connectionRights;

    normalizeClientAddress(clientAddress, normalized, sizeof(normalized));

    while (entry != NULL)
    {
        if (strcmp(entry->clientAddress, normalized) == 0)
            return entry->rights;

        entry = entry->next;
    }

    return 0;
}

static void connectionHandler(IedServer self, ClientConnection connection, bool connected, void* parameter) {
    (void)self;
    (void)parameter;

    SecurityContext* ctx = (SecurityContext*)ClientConnection_getSecurityToken(connection);

    if (connected)
    {
        if (ctx != NULL)
        {
            printf("Connection opened for user: %s (rights=0x%08x)\n", ctx->cn, (unsigned)ctx->rights);
            printRoles(ctx);
        }
        else
            printf("Connection opened without security context\n");
    }
    else
    {
        if (ctx != NULL)
        {
            printf("Connection closed for user: %s (rights=0x%08x)\n", ctx->cn, (unsigned)ctx->rights);
            free(ctx);
        }
        else
            printf("Connection closed without security context\n");
    }
}

/**
 * @brief A függvény az LDAP-ból lekért jogosultságok alapján eldönti,
 * hogy van-e joga a kliensnek a Reporting vagy Controlling objektumokat írni, vagy olvasni.
 * 
 * @param parameter Felhasználói paraméter, nincs használva.
 * @param connection A kliens-szerver kapcsolathoz tartozó objektum.
 * @param acsiClass Az írandó-olvasandó ACSI-hoz tartozó objektum.
 * @param ld A logial device-hoz tartozó objektum.
 * @param ln A logical node-hoz tartozó objektum.
 * @param objectName Az objektum neve.
 * @param subObjectName Az alobjektum neve (opcionális).
 * @param accessType A hozzáférés típusa (read/write).
 * @return true Sikeres művelet esetén true-val tér vissza.
 * @return false Sikertelen művelet esetén false-szal tér vissza.
 */
static bool controlBlockAccessHandler(void* parameter, ClientConnection connection, ACSIClass acsiClass, LogicalDevice* ld,
                          LogicalNode* ln, const char* objectName, const char* subObjectName,
                          IedServer_ControlBlockAccessType accessType) {
    (void)parameter;

    uint32_t rights = getRightsFromConnection(connection);

    printf("%s %s access %s/%s.%s.%s (rights: %d)\n", ACSIClassToStr(acsiClass),
           accessType == IEC61850_CB_ACCESS_TYPE_WRITE ? "write" : "read", ld->name, ln->name, objectName,
           subObjectName ? subObjectName : "", rights);

    if (accessType == IEC61850_CB_ACCESS_TYPE_READ)
        return has_rights(rights, RIGHT_VIEW);

    if (accessType == IEC61850_CB_ACCESS_TYPE_WRITE)
    {
        if (acsiClass == ACSI_CLASS_BRCB || acsiClass == ACSI_CLASS_URCB)
            return has_rights(rights, RIGHT_REPORTING);

        if (acsiClass == ACSI_CLASS_SGCB)
            return has_rights(rights, RIGHT_SETTINGGRP);

        return has_rights(rights, RIGHT_CONTROL);
    }

    return false;
}
/**
 * @brief A naplózáshoz tartozó handler. Az event paraméter alapján eldönti,
 * hogy az adott eseményt engedélyezni, esetleg írni-olvasni szeretné-e a kliens.
 * 
 * @param parameter Felhasználói paraméter, nincs használva.
 * @param rcb Az RCB objektum, amelyet a függvényben írni/olvasni/engedélyezni fog a kliens.
 * @param connection A kliens-szerver kapcsolathoz tartozó objektum.
 * @param event A beavatkozás típusa (írás/olvasás/stb.).
 * @param parameterName A módosított paraméter neve.
 * @param serviceError A művelet eredményét jelző hibakód.
 */
 static void rcbEventHandler(void* parameter, ReportControlBlock* rcb, ClientConnection connection, IedServer_RCBEventType event,
                const char* parameterName, MmsDataAccessError serviceError) {
    (void)parameter;
    (void)connection;

    if (event == RCB_EVENT_SET_PARAMETER || event == RCB_EVENT_GET_PARAMETER)
    {
        printf("RCB: %s event: %i\n", ReportControlBlock_getName(rcb), event);
        printf("  param:  %s\n", parameterName);
        printf("  result: %i\n", serviceError);
    }

    if (event == RCB_EVENT_ENABLE)
    {
        printf("RCB: %s event: %i\n", ReportControlBlock_getName(rcb), event);
        char* rptId = ReportControlBlock_getRptID(rcb);
        char* dataSet = ReportControlBlock_getDataSet(rcb);
        printf("   rptID:  %s\n", rptId);
        printf("   datSet: %s\n", dataSet);
        free(rptId);
        free(dataSet);
    }
}
/**
 * @brief Szabályozza az adatkészletek elérését. Mivel olvasáshoz, illetve az
 * adatok módosításához és törléséhez más-más szintű jogkör szükséges,
 * ezért ezt szükséges egy függvénnyel ellenőrizni.
 *
 * @param parameter Felhasználói paraméter, nincs használva.
 * @param connection A kliens-szerver kapcsolathoz tartozó objektum.
 * @param operation A végrehajtandó művelet típusa.
 * @param datasetRef Az érintett adatkészletre való szöveges hivatkozás.
 * @return true Ha a kliens rendelkezik a szükséges jogosultsággal, true-val tér vissza.
 * @return false Ha a kliens nem rendelkezik a szükséges jogosultsággal, false-szal tér vissza.
 */
static bool dataSetAccessHandler(void* parameter, ClientConnection connection, IedServer_DataSetOperation operation,
                     const char* datasetRef) {
    (void)parameter;

    uint32_t rights = getRightsFromConnection(connection);
    printf("Data set access: %s operation: %i (rights=0x%08x)\n", datasetRef, operation, (unsigned)rights);

    if (operation != DATASET_READ)
        return has_rights(rights, RIGHT_DATASET);

    return has_rights(rights, RIGHT_VIEW);
}

static bool isAttributeNamed(DataAttribute* dataAttribute, const char* expectedName)
{
    if ((dataAttribute == NULL) || (expectedName == NULL))
        return false;

    if (dataAttribute->name == NULL)
        return false;

    return (strcmp(dataAttribute->name, expectedName) == 0);
}

static bool isConfigAttribute(DataAttribute* dataAttribute)
{
    if (dataAttribute == NULL)
        return false;

    if (dataAttribute == IEDMODEL_GenericIO_LLN0_NamPlt_vendor)
        return true;

    if (dataAttribute == IEDMODEL_GenericIO_LLN0_NamPlt_d)
        return true;

    if (dataAttribute == IEDMODEL_GenericIO_LLN0_NamPlt_configRev)
        return true;

    if (dataAttribute == IEDMODEL_GenericIO_LLN0_NamPlt_ldNs)
        return true;

    if (dataAttribute == IEDMODEL_GenericIO_GGIO1_NamPlt_vendor)
        return true;

    if (dataAttribute == IEDMODEL_GenericIO_GGIO1_NamPlt_d)
        return true;

    return false;
}

static bool isSecurityAttribute(DataAttribute* dataAttribute)
{
    if (dataAttribute == NULL)
        return false;

    if (dataAttribute == IEDMODEL_GenericIO_LLN0_NamPlt_swRev)
        return true;

    if (dataAttribute == IEDMODEL_GenericIO_GGIO1_NamPlt_swRev)
        return true;

    return false;
}

static MmsDataAccessError writeAccessHandler(DataAttribute* dataAttribute, MmsValue* value, ClientConnection connection, void* parameter)
{
    (void)value;
    (void)parameter;

    uint32_t rights = getRightsFromConnection(connection);

    printf("Write access to %s (rights=0x%08x)\n", dataAttribute ? dataAttribute->name : "-", (unsigned)rights);

    if (isSecurityAttribute(dataAttribute))
    {
        printf("  classified as SECURITY attribute\n");

        if (!has_rights(rights, RIGHT_SECURITY))
            return DATA_ACCESS_ERROR_OBJECT_ACCESS_DENIED;

        return DATA_ACCESS_ERROR_SUCCESS;
    }

    if (isConfigAttribute(dataAttribute))
    {
        printf("  classified as CONFIG attribute\n");

        if (!has_rights(rights, RIGHT_CONFIG))
            return DATA_ACCESS_ERROR_OBJECT_ACCESS_DENIED;

        return DATA_ACCESS_ERROR_SUCCESS;
    }

    return DATA_ACCESS_ERROR_SUCCESS;
}

/**
 * @brief A függvény azt ellenőrzi, hogy a kliensnek van-e joga megtekinteni az objektumokat.
 * A paraméterként megadott ClientConnection-ből kiszedi a jogokat és ha benne van a RIGHT_WRITE,
 * akkor engedélyezi az olvasást.
 *
 * @param parameter Felhasználói paraméter, nincs használva.
 * @param connection A kliens-szerver kapcsolathoz tartozó objektum.
 * @param acsiClass Az olvasandó ACSI-hoz tartozó objektum.
 * @param ld A kilistázandó Logial Device-hoz tartozó objektum.
 * @param ln A kilistázandó Logial Node-hoz tartozó objektum.
 * @param objectName Az objektum neve.
 * @param subObjectName Az alobjektum (ha van ilyen, nem mindig alkalmazzák).
 * @param fc Functional Contstraint. A 61850-hez tartozó, tulajdonságleíró attribútum.
 * @return true True-val tér vissza, ha a listázás elvégezhező az adott kliens számára.
 * @return false False-szal tér vissza, ha a listázás a kliens jogköréhez nem tartozik hozzá.
 */
static bool listObjectsAccessHandler(void* parameter, ClientConnection connection, ACSIClass acsiClass, LogicalDevice* ld,
                         LogicalNode* ln, const char* objectName, const char* subObjectName, FunctionalConstraint fc) {
    (void)parameter;

    uint32_t rights = getRightsFromConnection(connection);

    if (subObjectName)
        printf("list objects access to %s/%s.%s.%s [%s] [FC=%s] (rights: %d)\n", ld->name, ln ? ln->name : "-",
               objectName, subObjectName, ACSIClassToStr(acsiClass), FunctionalConstraint_toString(fc), rights);
    else
        printf("list objects access to %s/%s.%s [%s] [FC=%s] (rights: %d)\n", ld->name, ln ? ln->name : "-", objectName,
               ACSIClassToStr(acsiClass), FunctionalConstraint_toString(fc), rights);

    return has_rights(rights, RIGHT_VIEW);
}
/**
 * @brief Ez a függvény ellenőrzi, hogy a kliensnek van-e joga
 * az objektumokat tartalmazó directory feltérképezésére.
 * Például, hogy tud-e Logical Device-t, DataSet-et, vagy adatokat listázni.
 * Kilistázza az LD-ket, a DataSeteket, a Data-kat és a Logokat, ha a kliens rendelkezik RIGHT_VIEW joggal.
 *
 * @param parameter Felhasználói paraméter, nincs használva.
 * @param connection A kliens-szerver kapcsolathoz tartozó objektum.
 * @param category Beépített típus, amely a kiírandó adat jellegét tartalmazza.
 * @param logicalDevice a Logical Device, aminek a nevét ki szeretnénk íratni.
 * @return true True-val tér vissza, ha a kliensnek van joga kiíratni az adatokat.
 * @return false False-szal tér vissza, ha a kliensnek nincs joga kiírani az adatokat.
 */
static bool directoryAccessHandler(void* parameter, ClientConnection connection, IedServer_DirectoryCategory category,
                       LogicalDevice* logicalDevice) {
    (void)parameter;

    uint32_t rights = getRightsFromConnection(connection);

    switch (category)
    {
    case DIRECTORY_CAT_LD_LIST:
        printf("Get list of logical devices from %s (rights: %d)\n", ClientConnection_getPeerAddress(connection),
               rights);
        break;
    case DIRECTORY_CAT_DATASET_LIST:
        printf("Get list of datasets for LD %s from %s (rights: %d)\n", ModelNode_getName((ModelNode*)logicalDevice),
               ClientConnection_getPeerAddress(connection), rights);
        break;
    case DIRECTORY_CAT_DATA_LIST:
        printf("Get list of data for LD %s from %s (rights: %d)\n", ModelNode_getName((ModelNode*)logicalDevice),
               ClientConnection_getPeerAddress(connection), rights);
        break;
    case DIRECTORY_CAT_LOG_LIST:
        printf("Get list of logs for LD %s from %s -> reject (rights: %d)\n",
               ModelNode_getName((ModelNode*)logicalDevice), ClientConnection_getPeerAddress(connection), rights);
        return false;
    }

    return has_rights(rights, RIGHT_VIEW);
}
/**
 * @brief Ez a függvény akkor fut le, amikor a kliens egy adatot akar kiolvasni.
 * Ellenőrzi, hogy a kliens rendelkezik-e a RIGHT_READ jogosultsággal és, ha igen,
 * abban az esetben engedélyezi az objektum kiolvasását.
 *
 * @param ld Kiolvasandó Logical Device-ra mutató pointer.
 * @param ln Kiolvasandó Logical Node-ra mutató pointer.
 * @param dataObject Kiolvasandó Data-ra mutató pointer.
 * @param fc Functional Contstraint. A 61850-hez tartozó, tulajdonságleíró attribútum.
 * @param connection A kliens-szerver kapcsolathoz tartozó objektum.
 * @param parameter Felhasználói paraméter, nincs használva.
 * @return MmsDataAccessError A módosítás sikerességét jelző érték.
 */
static MmsDataAccessError readAccessHandler(LogicalDevice* ld, LogicalNode* ln, DataObject* dataObject, FunctionalConstraint fc,
                  ClientConnection connection, void* parameter) {
    (void)fc;
    (void)parameter;

    uint32_t rights = getRightsFromConnection(connection);
    const char* clientAddress = ClientConnection_getPeerAddress(connection);

    printf("READ handler storing rights for clientAddress=%s rights=0x%08x\n", clientAddress ? clientAddress : "-",
           (unsigned)rights);

    storeRightsForClientAddress(clientAddress, rights);

    printf("Read access to %s/%s.%s (rights=0x%08x)\n", ld->name, ln->name, dataObject ? dataObject->name : "-",
           (unsigned)rights);

    if (!has_rights(rights, RIGHT_READ))
        return DATA_ACCESS_ERROR_OBJECT_ACCESS_DENIED;

    return DATA_ACCESS_ERROR_SUCCESS;
}

static MmsError mmsFileAccessHandler(void* parameter, MmsServerConnection connection, MmsFileServiceType service, const char* fileName,
                     const char* secondFileName) {
    (void)parameter;
    (void)secondFileName;

    const char* clientAddress = MmsServerConnection_getClientAddress(connection);
    uint32_t rights = getRightsForClientAddress(clientAddress);

    printf("MMS file access service=%d file=%s client=%s rights=0x%08x\n", service, fileName ? fileName : "-",
           clientAddress ? clientAddress : "-", (unsigned)rights);

    switch (service)
    {
    case MMS_FILE_ACCESS_TYPE_READ_DIRECTORY:
    case MMS_FILE_ACCESS_TYPE_OPEN:
        if (has_rights(rights, RIGHT_FILEREAD) || has_rights(rights, RIGHT_FILEWRITE) ||
            has_rights(rights, RIGHT_FILEMNGT))
            return MMS_ERROR_NONE;

        return MMS_ERROR_FILE_FILE_ACCESS_DENIED;

    case MMS_FILE_ACCESS_TYPE_OBTAIN:
        if (has_rights(rights, RIGHT_FILEWRITE) || has_rights(rights, RIGHT_FILEMNGT))
            return MMS_ERROR_NONE;

        return MMS_ERROR_FILE_FILE_ACCESS_DENIED;

    case MMS_FILE_ACCESS_TYPE_DELETE:
    case MMS_FILE_ACCESS_TYPE_RENAME:
        if (has_rights(rights, RIGHT_FILEMNGT))
            return MMS_ERROR_NONE;

        return MMS_ERROR_FILE_FILE_ACCESS_DENIED;

    default:
        return MMS_ERROR_FILE_FILE_ACCESS_DENIED;
    }
}

int main(int argc, char** argv)
{
    int tcpPort = TLS_PORT;
    if (argc > 1)
        tcpPort = atoi(argv[1]);

    printf("Using libIEC61850 version %s\n", LibIEC61850_getVersionString());

    TLSConfiguration tlsConfig = TLSConfiguration_create();

    if (!TLSConfiguration_addCACertificateFromFile(tlsConfig, TLS_CA_CERT_FILE))
    {
        printf("ERROR: Failed to load CA certificate from '%s'!\n", TLS_CA_CERT_FILE);
        TLSConfiguration_destroy(tlsConfig);
        return -1;
    }

    if (!TLSConfiguration_setOwnCertificateFromFile(tlsConfig, TLS_SERVER_CERT_FILE))
    {
        printf("ERROR: Failed to load server certificate from '%s'!\n", TLS_SERVER_CERT_FILE);
        TLSConfiguration_destroy(tlsConfig);
        return -1;
    }

    if (!TLSConfiguration_setOwnKeyFromFile(tlsConfig, TLS_SERVER_KEY_FILE, NULL))
    {
        printf("ERROR: Failed to load server key from '%s'!\n", TLS_SERVER_KEY_FILE);
        TLSConfiguration_destroy(tlsConfig);
        return -1;
    }

    /* Kolcsonos TLS: a kliens tanusitvany ellenorzese kotelezo */
    TLSConfiguration_setChainValidation(tlsConfig, true);

    printf("TLS configuration loaded successfully\n");

    IedServerConfig config = IedServerConfig_create();

    IedServerConfig_setReportBufferSize(config, 200000);
    IedServerConfig_setEdition(config, IEC_61850_EDITION_2);
    IedServerConfig_setFileServiceBasePath(config, "./vmd-filestore/");
    IedServerConfig_enableFileService(config, true);
    IedServerConfig_enableDynamicDataSetService(config, true);
    IedServerConfig_enableLogService(config, false);
    IedServerConfig_setMaxMmsConnections(config, 16);

    iedServer = IedServer_createWithConfig(&iedModel, tlsConfig, config);
    IedServer_handleWriteAccess(iedServer, IEDMODEL_GenericIO_LLN0_NamPlt_vendor, writeAccessHandler, NULL);
    IedServer_handleWriteAccess(iedServer, IEDMODEL_GenericIO_LLN0_NamPlt_swRev, writeAccessHandler, NULL);
    IedServer_handleWriteAccess(iedServer, IEDMODEL_GenericIO_LLN0_NamPlt_d, writeAccessHandler, NULL);
    IedServer_handleWriteAccess(iedServer, IEDMODEL_GenericIO_LLN0_NamPlt_configRev, writeAccessHandler, NULL);
    IedServer_handleWriteAccess(iedServer, IEDMODEL_GenericIO_LLN0_NamPlt_ldNs, writeAccessHandler, NULL);

    IedServer_handleWriteAccess(iedServer, IEDMODEL_GenericIO_GGIO1_NamPlt_vendor, writeAccessHandler, NULL);
    IedServer_handleWriteAccess(iedServer, IEDMODEL_GenericIO_GGIO1_NamPlt_swRev, writeAccessHandler, NULL);
    IedServer_handleWriteAccess(iedServer, IEDMODEL_GenericIO_GGIO1_NamPlt_d, writeAccessHandler, NULL);

    MmsServer_installFileAccessHandler(IedServer_getMmsServer(iedServer), mmsFileAccessHandler, NULL);

    IedServerConfig_destroy(config);

    IedServer_setServerIdentity(iedServer, "libiec61850.com", "access control example", "1.0.0");

    /* A kliens tanusitvany CN kiolvasasa es LDAP alapu szerepkor hozzarendelese */
    IedServer_setAuthenticator(iedServer, authenticator, NULL);

    /* Vezerles kezelok */
    IedServer_setControlHandler(iedServer, IEDMODEL_GenericIO_GGIO1_SPCSO1,
                                (ControlHandler)controlHandlerForBinaryOutput, IEDMODEL_GenericIO_GGIO1_SPCSO1);
    IedServer_setControlHandler(iedServer, IEDMODEL_GenericIO_GGIO1_SPCSO2,
                                (ControlHandler)controlHandlerForBinaryOutput, IEDMODEL_GenericIO_GGIO1_SPCSO2);
    IedServer_setControlHandler(iedServer, IEDMODEL_GenericIO_GGIO1_SPCSO3,
                                (ControlHandler)controlHandlerForBinaryOutput, IEDMODEL_GenericIO_GGIO1_SPCSO3);
    IedServer_setControlHandler(iedServer, IEDMODEL_GenericIO_GGIO1_SPCSO4,
                                (ControlHandler)controlHandlerForBinaryOutput, IEDMODEL_GenericIO_GGIO1_SPCSO4);

    /* Esemeny- es hozzaferes-kezelok */
    IedServer_setConnectionIndicationHandler(iedServer, (IedConnectionIndicationHandler)connectionHandler, NULL);
    IedServer_setRCBEventHandler(iedServer, rcbEventHandler, NULL);
    IedServer_setControlBlockAccessHandler(iedServer, controlBlockAccessHandler, NULL);
    IedServer_setWriteAccessPolicy(iedServer, IEC61850_FC_DC, ACCESS_POLICY_ALLOW);
    IedServer_setDataSetAccessHandler(iedServer, dataSetAccessHandler, NULL);
    IedServer_setReadAccessHandler(iedServer, readAccessHandler, NULL);
    IedServer_setDirectoryAccessHandler(iedServer, directoryAccessHandler, NULL);
    IedServer_setListObjectsAccessHandler(iedServer, listObjectsAccessHandler, NULL);

    /* Szerver inditasa */
    IedServer_start(iedServer, tcpPort);

    if (!IedServer_isRunning(iedServer))
    {
        printf("Starting server failed! Exit.\n");
        IedServer_destroy(iedServer);
        TLSConfiguration_destroy(tlsConfig);
        exit(-1);
    }

    printf("Server started on port %d (TLS enabled)\n", tcpPort);

    running = 1;
    signal(SIGINT, sigint_handler);

    float t = 0.f;

    while (running)
    {
        uint64_t timestamp = Hal_getTimeInMs();
        t += 0.1f;

        float an1 = sinf(t);
        float an2 = sinf(t + 1.f);
        float an3 = sinf(t + 2.f);
        float an4 = sinf(t + 3.f);

        Timestamp iecTimestamp;
        Timestamp_clearFlags(&iecTimestamp);
        Timestamp_setTimeInMilliseconds(&iecTimestamp, timestamp);
        Timestamp_setLeapSecondKnown(&iecTimestamp, true);

        if (((int)t % 2) == 0)
            Timestamp_setClockNotSynchronized(&iecTimestamp, true);

        IedServer_lockDataModel(iedServer);

        IedServer_updateTimestampAttributeValue(iedServer, IEDMODEL_GenericIO_GGIO1_AnIn1_t, &iecTimestamp);
        IedServer_updateFloatAttributeValue(iedServer, IEDMODEL_GenericIO_GGIO1_AnIn1_mag_f, an1);

        IedServer_updateTimestampAttributeValue(iedServer, IEDMODEL_GenericIO_GGIO1_AnIn2_t, &iecTimestamp);
        IedServer_updateFloatAttributeValue(iedServer, IEDMODEL_GenericIO_GGIO1_AnIn2_mag_f, an2);

        IedServer_updateTimestampAttributeValue(iedServer, IEDMODEL_GenericIO_GGIO1_AnIn3_t, &iecTimestamp);
        IedServer_updateFloatAttributeValue(iedServer, IEDMODEL_GenericIO_GGIO1_AnIn3_mag_f, an3);

        IedServer_updateTimestampAttributeValue(iedServer, IEDMODEL_GenericIO_GGIO1_AnIn4_t, &iecTimestamp);
        IedServer_updateFloatAttributeValue(iedServer, IEDMODEL_GenericIO_GGIO1_AnIn4_mag_f, an4);

        IedServer_unlockDataModel(iedServer);

        Thread_sleep(100);
    }

    IedServer_stop(iedServer);
    IedServer_destroy(iedServer);
    TLSConfiguration_destroy(tlsConfig);

    return 0;
}
