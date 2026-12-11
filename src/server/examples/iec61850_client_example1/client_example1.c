/*
 * client_example1_tls.c
 *
 * TLS-sel kiegészített verzió (mbedTLS 2.28)
 * Eredeti: client_example1 / server_example_basic_io vagy server_example_goose
 *
 * Tanúsítványfájlok (ugyanabba a könyvtárba, ahonnan futtatod):
 *   ca.crt      - CA tanúsítvány
 *   client.crt  - kliens tanúsítvány
 *   client.key  - kliens privát kulcs (titkosítatlan PEM)
 *
 * Generálás:
 *   openssl genrsa -out client.key 2048
 *   openssl req -new -key client.key -out client.csr -subj "/CN=client"
 *   openssl x509 -req -days 3650 -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out client.crt
 *
 * Használat:
 *   ./client_example1_tls [hostname] [port]
 *   ./client_example1_tls localhost 61850
 */

#include "iec61850_client.h"
#include "tls_config.h"
#include <stdio.h>
#include <stdlib.h>
#include "hal_thread.h"

/* TLS tanúsítványfájlok elérési útjai - módosítsd szükség szerint */
#define TLS_CA_CERT_FILE "ca.crt"
#define TLS_CLIENT_CERT_FILE "client.crt"
#define TLS_CLIENT_KEY_FILE "client.key"

void
reportCallbackFunction(void* parameter, ClientReport report)
{
    MmsValue* dataSetValues = ClientReport_getDataSetValues(report);

    printf("received report for %s\n", ClientReport_getRcbReference(report));

    int i;
    for (i = 0; i < 4; i++)
    {
        ReasonForInclusion reason = ClientReport_getReasonForInclusion(report, i);

        if (reason != IEC61850_REASON_NOT_INCLUDED)
        {
            printf("  GGIO1.SPCSO%i.stVal: %i (included for reason %i)\n", i,
                   MmsValue_getBoolean(MmsValue_getElement(dataSetValues, i)), reason);
        }
    }
}

int
main(int argc, char** argv)
{

    char* hostname;
    int tcpPort = 61850; /* TLS alapértelmezett port */

    if (argc > 1)
        hostname = argv[1];
    else
        hostname = "localhost";

    if (argc > 2)
        tcpPort = atoi(argv[2]);

    printf("Connecting to %s:%i (TLS)\n", hostname, tcpPort);

    /* -------------------------------------------------
     * TLS konfiguráció
     * ------------------------------------------------- */
    TLSConfiguration tlsConfig = TLSConfiguration_create();

    if (!TLSConfiguration_addCACertificateFromFile(tlsConfig, TLS_CA_CERT_FILE))
    {
        printf("ERROR: Failed to load CA certificate from '%s'!\n", TLS_CA_CERT_FILE);
        TLSConfiguration_destroy(tlsConfig);
        return -1;
    }

    if (!TLSConfiguration_setOwnCertificateFromFile(tlsConfig, TLS_CLIENT_CERT_FILE))
    {
        printf("ERROR: Failed to load client certificate from '%s'!\n", TLS_CLIENT_CERT_FILE);
        TLSConfiguration_destroy(tlsConfig);
        return -1;
    }

    if (!TLSConfiguration_setOwnKeyFromFile(tlsConfig, TLS_CLIENT_KEY_FILE, NULL))
    {
        printf("ERROR: Failed to load client key from '%s'!\n", TLS_CLIENT_KEY_FILE);
        TLSConfiguration_destroy(tlsConfig);
        return -1;
    }

    /* Szerver tanúsítvány ellenőrzése.
     * Fejlesztéshez false-ra állítható, éles használatnál maradjon true! */
    TLSConfiguration_setChainValidation(tlsConfig, true);

    printf("TLS configuration loaded successfully\n");

    /* -------------------------------------------------
     * Kapcsolat létrehozása TLS-sel
     * ------------------------------------------------- */
    IedClientError error;

    IedConnection con = IedConnection_createWithTlsSupport(tlsConfig);

    IedConnection_connect(con, &error, hostname, tcpPort);

    if (error == IED_ERROR_OK)
    {
        printf("TLS connection established successfully!\n");

        /* read an analog measurement value from server */
        MmsValue* value = IedConnection_readObject(con, &error, "simpleIOGenericIO/GGIO1.AnIn1.mag.f", IEC61850_FC_MX);

        if (value != NULL)
        {
            if (MmsValue_getType(value) == MMS_FLOAT) {
                float fval = MmsValue_toFloat(value);
                printf("read float value: %f\n", fval);
            }
            else if (MmsValue_getType(value) == MMS_DATA_ACCESS_ERROR) {
                printf("Failed to read value (error code: %i)\n", MmsValue_getDataAccessError(value));
            }

            MmsValue_delete(value);
        }

        /* write a variable to the server */
        value = MmsValue_newVisibleString("libiec61850.com");
        IedConnection_writeObject(con, &error, "simpleIOGenericIO/GGIO1.NamPlt.vendor", IEC61850_FC_DC, value);

        if (error != IED_ERROR_OK)
            printf("failed to write simpleIOGenericIO/GGIO1.NamPlt.vendor! (error code: %i)\n", error);

        MmsValue_delete(value);

        /* read data set */
        ClientDataSet clientDataSet =
            IedConnection_readDataSetValues(con, &error, "simpleIOGenericIO/LLN0.Events", NULL);

        if (clientDataSet == NULL)
        {
            printf("failed to read dataset\n");
            goto close_connection;
        }

        /* Read RCB values */
        ClientReportControlBlock rcb =
            IedConnection_getRCBValues(con, &error, "simpleIOGenericIO/LLN0.RP.EventsRCB01", NULL);

        if (rcb)
        {
            bool rptEna = ClientReportControlBlock_getRptEna(rcb);

            printf("RptEna = %i\n", rptEna);

            /* Install handler for reports */
            IedConnection_installReportHandler(con, "simpleIOGenericIO/LLN0.RP.EventsRCB01",
                                               ClientReportControlBlock_getRptId(rcb), reportCallbackFunction, NULL);

            /* Set trigger options and enable report */
            ClientReportControlBlock_setTrgOps(rcb, TRG_OPT_DATA_UPDATE | TRG_OPT_INTEGRITY | TRG_OPT_GI);
            ClientReportControlBlock_setRptEna(rcb, true);
            ClientReportControlBlock_setIntgPd(rcb, 5000);
            IedConnection_setRCBValues(con, &error, rcb,
                                       RCB_ELEMENT_RPT_ENA | RCB_ELEMENT_TRG_OPS | RCB_ELEMENT_INTG_PD, true);

            if (error != IED_ERROR_OK)
                printf("report activation failed (code: %i)\n", error);

            Thread_sleep(1000);

            /* trigger GI report */
            ClientReportControlBlock_setGI(rcb, true);
            IedConnection_setRCBValues(con, &error, rcb, RCB_ELEMENT_GI, true);

            if (error != IED_ERROR_OK)
                printf("Error triggering a GI report (code: %i)\n", error);

            Thread_sleep(60000);

            /* disable reporting */
            ClientReportControlBlock_setRptEna(rcb, false);
            IedConnection_setRCBValues(con, &error, rcb, RCB_ELEMENT_RPT_ENA, true);

            if (error != IED_ERROR_OK)
                printf("disable reporting failed (code: %i)\n", error);

            ClientDataSet_destroy(clientDataSet);

            ClientReportControlBlock_destroy(rcb);
        }

    close_connection:

        IedConnection_close(con);
    }
    else
    {
        printf("Failed to connect to %s:%i (TLS error code: %i)\n", hostname, tcpPort, error);
        Thread_sleep(60000);
    }

    IedConnection_destroy(con);

    /* TLS konfiguráció felszabadítása */
    TLSConfiguration_destroy(tlsConfig);

    return 0;
}