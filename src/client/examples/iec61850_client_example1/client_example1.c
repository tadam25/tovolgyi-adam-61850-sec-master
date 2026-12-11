#include "iec61850_client.h"
#include "tls_config.h"
#include <stdio.h>
#include <stdlib.h>
#include "hal_thread.h"
#define TLS_CA_CERT_FILE "ca.crt"
#define TLS_CLIENT_CERT_FILE "client.crt"
#define TLS_CLIENT_KEY_FILE "client.key"

/**
 * @brief Kezeli a szervertől kapott jelentéseket
 * Csak akkor fut le, amikor a szerver megváltoztat egy adathalmazt.
 * és arról értesítést küld. A függvény kiírja a konzolra a változást
 * és annak okát is.
 * @param parameter Felhasználói adatmutató
 * @param report Az adatokat tartalmazó jelentés objektuma
 */
void reportCallbackFunction(void* parameter, ClientReport report) {
    MmsValue* dataSetValues = ClientReport_getDataSetValues(report);

    printf("received report for %s\n", ClientReport_getRcbReference(report));

    int i;
    for (i = 0; i < 4; i++) {
        ReasonForInclusion reason = ClientReport_getReasonForInclusion(report, i);

        if (reason != IEC61850_REASON_NOT_INCLUDED) {
            printf("  GGIO1.SPCSO%i.stVal: %i (included for reason %i)\n", i,
                   MmsValue_getBoolean(MmsValue_getElement(dataSetValues, i)), reason);
        }
    }
}
/**
 * @brief Megpróbál módosítani egy LN-t (GGIO1.SPCS01).
 * A módosítás kérését elküldi a szervernek, amely ellenőrzi,
 * hogy a módosítás megtörténhet-t.
 * 
 * @param con A szerverhez való kapcsolódáshoz szükséges objektum.
 */
static void testControl(IedConnection con) {
    IedClientError error = IED_ERROR_OK;

    ControlObjectClient control = ControlObjectClient_create("simpleIOGenericIO/GGIO1.SPCSO1", con);

    if (control == NULL) {
        printf("failed to create control object client\n");
        return;
    }

    ControlModel model = ControlObjectClient_getControlModel(control);
    printf("control model for SPCSO1: %i\n", model);

    ControlObjectClient_setOrigin(control, "client_example1_tls", 3);
    ControlObjectClient_setInterlockCheck(control, false);
    ControlObjectClient_setSynchroCheck(control, false);
    ControlObjectClient_setTestMode(control, false);

    MmsValue* ctlVal = MmsValue_newBoolean(true);

    bool success = ControlObjectClient_operate(control, ctlVal, 0);

    if (!success) {
        error = ControlObjectClient_getLastError(control);
        printf("control operate failed (error=%i)\n", error);
    } else {
        printf("control operate succeeded\n");
    }

    MmsValue_delete(ctlVal);
    ControlObjectClient_destroy(control);
}
/**
 * @brief A dinamikus adathalmazok módosítását mutatja be.
 * Létrehoz egy adathalmazt -> lekérdezi a struktúráját -> kiolvassa a szereplőket -> törli az adathalmazt
 *
 * @param con A szerverhez való kapcsolódáshoz szükséges objektum.
 */
static void
testDynamicDataSet(IedConnection con)
{
    IedClientError error = IED_ERROR_OK;
    const char* dataSetRef = "simpleIOGenericIO/LLN0.rbacTestDs";

    LinkedList dataSetElements = LinkedList_create();

    LinkedList_add(dataSetElements, strdup("simpleIOGenericIO/GGIO1.SPCSO1.stVal[ST]"));
    LinkedList_add(dataSetElements, strdup("simpleIOGenericIO/GGIO1.SPCSO2.stVal[ST]"));

    IedConnection_createDataSet(con, &error, dataSetRef, dataSetElements);

    if (error != IED_ERROR_OK)
    {
        printf("create dataset failed (error=%i)\n", error);
        LinkedList_destroyDeep(dataSetElements, free);
        return;
    }

    printf("dynamic dataset created: %s\n", dataSetRef);

    bool isDeletable = false;
    LinkedList directory = IedConnection_getDataSetDirectory(con, &error, dataSetRef, &isDeletable);

    if (error != IED_ERROR_OK)
    {
        printf("get dataset directory failed (error=%i)\n", error);
    }
    else
    {
        printf("dataset directory read succeeded, deletable=%i\n", isDeletable);

        LinkedList element = LinkedList_getNext(directory);
        while (element != NULL)
        {
            char* ref = (char*)LinkedList_getData(element);

            if (ref != NULL)
                printf("  member: %s\n", ref);

            element = LinkedList_getNext(element);
        }
    }

    ClientDataSet clientDataSet = IedConnection_readDataSetValues(con, &error, (char*)dataSetRef, NULL);

    if ((clientDataSet == NULL) || (error != IED_ERROR_OK))
    {
        printf("read dataset values failed (error=%i)\n", error);
    }
    else
    {
        printf("dataset values read succeeded, members=%i\n", ClientDataSet_getDataSetSize(clientDataSet));
        printf("dataset reference returned by server: %s\n", ClientDataSet_getReference(clientDataSet));
        ClientDataSet_destroy(clientDataSet);
    }

    if (!IedConnection_deleteDataSet(con, &error, (char*)dataSetRef))
    {
        printf("delete dataset failed (error=%i)\n", error);
    }
    else
    {
        printf("dynamic dataset deleted: %s\n", dataSetRef);
    }

    if (directory != NULL)
        LinkedList_destroy(directory);

    LinkedList_destroyDeep(dataSetElements, free);
}

/**
 * @brief Szerverről érkező file fogadását és mentését végzi.
 *
 * @param parameter Korábbi mutató, ahova a file-ok íródtak.
 * @param buffer Az érkezett adatokat tartalmazó puffer.
 * @param bytesRead A pufferben található byte-ok száma.
 * @return true Sikeres írás
 * @return false Érvénytelen filemutató esetén
 */
static bool fileReceiver(void* parameter, uint8_t* buffer, uint32_t bytesRead) {
    FILE* fp = (FILE*)parameter;

    if (fp == NULL)
        return false;

    if (bytesRead > 0)
        fwrite(buffer, 1, bytesRead, fp);

    return true;
}
/**
 * @brief A fileolvasáshoz szükséges kliens kérés implementációja.
 * Lekéri a szervernél található fileok listáját.
 *
 * @param con A szerverhez való kapcsolódáshoz szükséges objektum.
 */
static void testFileRead(IedConnection con) {
    IedClientError error = IED_ERROR_OK;
    LinkedList files = IedConnection_getFileDirectory(con, &error, NULL);

    if (error != IED_ERROR_OK) {
        printf("get file directory failed (error=%i)\n", error);
        return;
    }

    printf("file directory read succeeded\n");

    LinkedList element = LinkedList_getNext(files);
    while (element != NULL) {
        FileDirectoryEntry entry = (FileDirectoryEntry)LinkedList_getData(element);
        printf("  file: %s size=%u\n", FileDirectoryEntry_getFileName(entry), FileDirectoryEntry_getFileSize(entry));
        element = LinkedList_getNext(element);
    }

    FILE* fp = fopen("downloaded_test.txt", "wb");

    if (fp == NULL) {
        printf("failed to open local output file\n");
        LinkedList_destroyDeep(files, (LinkedListValueDeleteFunction)FileDirectoryEntry_destroy);
        return;
    }

    uint32_t bytesReceived = IedConnection_getFile(con, &error, "test.txt", fileReceiver, fp);

    fclose(fp);

    if (error != IED_ERROR_OK)
        printf("get file failed (error=%i)\n", error);
    else
        printf("file download succeeded, received=%u bytes\n", bytesReceived);

    LinkedList_destroyDeep(files, (LinkedListValueDeleteFunction)FileDirectoryEntry_destroy);
}
/**
 * @brief A fileolvasáshoz szükséges kliens kérés implementációja.
 * Megpróbál beleírni az upload_tests.txt-be.
 *
 * @param con A szerverhez való kapcsolódáshoz szükséges objektum.
 */
static void
testFileWrite(IedConnection con)
{
    IedClientError error = IED_ERROR_OK;

    FILE* fp = fopen("./vmd-filestore/upload_test.txt", "wb");
    if (fp == NULL)
    {
        printf("failed to create local ./vmd-filestore/upload_test.txt\n");
        return;
    }

    fputs("IEC 61850 RBAC file write test\n", fp);
    fclose(fp);

    IedConnection_setFile(con, &error, "upload_test.txt", "upload_test_server.txt");

    if (error != IED_ERROR_OK)
        printf("file upload failed (error=%i)\n", error);
    else
        printf("file upload succeeded: upload_test_server.txt\n");
}

/**
 * @brief Lekéri és kiírja a fájlok listáját.
 * Meghívja a fájllistázó függvényt, végigiterál az eredményen,
 * majd kiírja a fájlok neveit és méreteit.
 *
 * @param con A szerverhez való kapcsolódáshoz szükséges objektum.
 * @param label Szöveges címke, amit a függvényhívásnál formázáshoz használ a program
 */
static void printFileDirectory(IedConnection con, const char* label) {
    IedClientError error = IED_ERROR_OK;
    LinkedList files = IedConnection_getFileDirectory(con, &error, NULL);

    if (error != IED_ERROR_OK) {
        printf("%s failed (error=%i)\n", label, error);
        return;
    }

    printf("%s\n", label);

    LinkedList element = LinkedList_getNext(files);
    while (element != NULL) {
        FileDirectoryEntry entry = (FileDirectoryEntry)LinkedList_getData(element);

        printf("  file: %s size=%u\n", FileDirectoryEntry_getFileName(entry), FileDirectoryEntry_getFileSize(entry));

        element = LinkedList_getNext(element);
    }

    LinkedList_destroyDeep(files, (LinkedListValueDeleteFunction)FileDirectoryEntry_destroy);
}
/**
 * @brief Kezeli a fájlkezelési ciklus minden fázisát.
 * Létrehoz egy fájlt, lekéri a szerver fájllistáját. Feltölti a fájlt a szerverre,
 * újra lekéri a listát. Ezek után törli a létrehozott fájlt, majd megint lekéri a listát.
 *
 * @param con A szerverhez való kapcsolódáshoz szükséges objektum.
 */
static void testFileManagement(IedConnection con) {

    IedClientError error = IED_ERROR_OK;

    printf("testing file management\n");
    FILE* fp = fopen("./vmd-filestore/upload_test.txt", "wb");

    if (fp == NULL) {
        printf("failed to create local upload_test.txt\n");
        return;
    }

    fputs("IEC 61850 RBAC file management test\n", fp);
    fclose(fp);
    printFileDirectory(con, "file directory before upload:");

    IedConnection_setFile(con, &error, "upload_test.txt", "upload_test_server.txt");

    if (error != IED_ERROR_OK) {
        printf("file upload failed (error=%i)\n", error);
        return;
    }

    printf("file upload succeeded: upload_test.txt\n");

    printFileDirectory(con, "file directory after upload:");

    IedConnection_deleteFile(con, &error, "upload_test_server.txt");

    if (error != IED_ERROR_OK) {
        printf("file delete failed (error=%i)\n", error);
        return;
    }

    printf("file delete succeeded: upload_test.txt\n");
    printFileDirectory(con, "file directory after delete:");
}
/**
 * @brief Megpróbálja módosítani a simpleIOGenericIO/GGIO1.NamPlt.swRev értékét.
 * A statikus paraméterek módosításához tartozó függvény.
 *
 * @param con A szerverhez való kapcsolódáshoz szükséges objektum.
 */
static void testSecurityWrite(IedConnection con) {
    IedClientError error = IED_ERROR_OK;
    MmsValue* value = MmsValue_newVisibleString("SECURITY-UPDATED");

    IedConnection_writeObject(con, &error, "simpleIOGenericIO/GGIO1.NamPlt.swRev", IEC61850_FC_DC, value);

    if (error != IED_ERROR_OK)
        printf("security write failed (error=%i)\n", error);
    else
        printf("security write succeeded\n");

    MmsValue_delete(value);
}

int main(int argc, char** argv) {

    char* hostname;
    int tcpPort = 61850; /* TLS alapértelmezett port */

    if (argc > 1)
        hostname = argv[1];
    else
        hostname = "localhost";

    if (argc > 2)
        tcpPort = atoi(argv[2]);

    printf("Connecting to %s:%i (TLS)\n", hostname, tcpPort);

    TLSConfiguration tlsConfig = TLSConfiguration_create();

    if (!TLSConfiguration_addCACertificateFromFile(tlsConfig, TLS_CA_CERT_FILE)) {
        printf("ERROR: Failed to load CA certificate from '%s'!\n", TLS_CA_CERT_FILE);
        TLSConfiguration_destroy(tlsConfig);
        return -1;
    }

    if (!TLSConfiguration_setOwnCertificateFromFile(tlsConfig, TLS_CLIENT_CERT_FILE)) {
        printf("ERROR: Failed to load client certificate from '%s'!\n", TLS_CLIENT_CERT_FILE);
        TLSConfiguration_destroy(tlsConfig);
        return -1;
    }

    if (!TLSConfiguration_setOwnKeyFromFile(tlsConfig, TLS_CLIENT_KEY_FILE, NULL)) {
        printf("ERROR: Failed to load client key from '%s'!\n", TLS_CLIENT_KEY_FILE);
        TLSConfiguration_destroy(tlsConfig);
        return -1;
    }

    TLSConfiguration_setChainValidation(tlsConfig, true);
    printf("TLS configuration loaded successfully\n");

    IedClientError error;
    IedConnection con = IedConnection_createWithTlsSupport(tlsConfig);

    IedConnection_connect(con, &error, hostname, tcpPort);
    
    if (error == IED_ERROR_OK) {
        printf("TLS connection established successfully!\n");
        IedConnection_setFilestoreBasepath(con, ".");
        testControl(con);
        testDynamicDataSet(con);
        testFileRead(con);
        testFileWrite(con);
        testFileManagement(con);
        testSecurityWrite(con);

        MmsValue* value = IedConnection_readObject(con, &error, "simpleIOGenericIO/GGIO1.AnIn1.mag.f", IEC61850_FC_MX);

        if (value != NULL)
        {
            if (MmsValue_getType(value) == MMS_FLOAT) {
                float fval = MmsValue_toFloat(value);
                printf("read float value: %f\n", fval);
            } else if (MmsValue_getType(value) == MMS_DATA_ACCESS_ERROR) {
                printf("Failed to read value (error code: %i)\n", MmsValue_getDataAccessError(value));
            }

            MmsValue_delete(value);
        }

        value = MmsValue_newVisibleString("libiec61850.com");
        IedConnection_writeObject(con, &error, "simpleIOGenericIO/GGIO1.NamPlt.vendor", IEC61850_FC_DC, value);

        if (error != IED_ERROR_OK)
            printf("failed to write simpleIOGenericIO/GGIO1.NamPlt.vendor! (error code: %i)\n", error);

        MmsValue_delete(value);

        ClientDataSet clientDataSet =
            IedConnection_readDataSetValues(con, &error, "simpleIOGenericIO/LLN0.Events", NULL);

        if (clientDataSet == NULL) {
            printf("failed to read dataset\n");
            goto close_connection;
        }

        ClientReportControlBlock rcb = IedConnection_getRCBValues(con, &error, "simpleIOGenericIO/LLN0.RP.EventsRCB01", NULL);

        if (rcb) {
            bool rptEna = ClientReportControlBlock_getRptEna(rcb);

            printf("RptEna = %i\n", rptEna);

            IedConnection_installReportHandler(con, "simpleIOGenericIO/LLN0.RP.EventsRCB01", 
                                               ClientReportControlBlock_getRptId(rcb), reportCallbackFunction, NULL);

            ClientReportControlBlock_setTrgOps(rcb, TRG_OPT_DATA_UPDATE | TRG_OPT_INTEGRITY | TRG_OPT_GI);
            ClientReportControlBlock_setRptEna(rcb, true);
            ClientReportControlBlock_setIntgPd(rcb, 5000);
            IedConnection_setRCBValues(con, &error, rcb, RCB_ELEMENT_RPT_ENA | RCB_ELEMENT_TRG_OPS | RCB_ELEMENT_INTG_PD, true);

            if (error != IED_ERROR_OK)
                printf("report activation failed (code: %i)\n", error);

            Thread_sleep(1000);

            ClientReportControlBlock_setGI(rcb, true);
            IedConnection_setRCBValues(con, &error, rcb, RCB_ELEMENT_GI, true);

            if (error != IED_ERROR_OK)
                printf("Error triggering a GI report (code: %i)\n", error);

            Thread_sleep(60000);

            ClientReportControlBlock_setRptEna(rcb, false);
            IedConnection_setRCBValues(con, &error, rcb, RCB_ELEMENT_RPT_ENA, true);

            if (error != IED_ERROR_OK)
                printf("disable reporting failed (code: %i)\n", error);

            ClientDataSet_destroy(clientDataSet);
            ClientReportControlBlock_destroy(rcb);
        }

    close_connection:

        IedConnection_close(con);
    } else {
        printf("Failed to connect to %s:%i (TLS error code: %i)\n", hostname, tcpPort, error);
        Thread_sleep(60000);
    }

    IedConnection_destroy(con);
    TLSConfiguration_destroy(tlsConfig);

    return 0;
}