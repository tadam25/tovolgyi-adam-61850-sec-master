LIBIEC_HOME=../..

PROJECT_BINARY_NAME = server_example_access_control
PROJECT_SOURCES  = server_example_access_control.c
PROJECT_SOURCES += static_model.c
PROJECT_SOURCES += rbac_ldap.c

PROJECT_ICD_FILE = simpleIO_direct_control.cid

CONFIG_TLS         = 1
CONFIG_TLS_BACKEND = mbedtls

include $(LIBIEC_HOME)/make/target_system.mk
include $(LIBIEC_HOME)/make/stack_includes.mk

# mbedTLS header-ek elérési útja (a libIEC61850 harmadik fél könyvtárában)
INCLUDES += -I$(LIBIEC_HOME)/third_party/mbedtls/include

all: $(PROJECT_BINARY_NAME)

include $(LIBIEC_HOME)/make/common_targets.mk

# Szükséges könyvtárak: math, LDAP, mbedTLS
LDLIBS += -lm -lldap -llber -lmbedtls -lmbedx509 -lmbedcrypto

CP = cp

model: $(PROJECT_ICD_FILE)
	java -jar $(LIBIEC_HOME)/tools/model_generator/genmodel.jar $(PROJECT_ICD_FILE)

$(PROJECT_BINARY_NAME): $(PROJECT_SOURCES) $(LIB_NAME)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $(PROJECT_BINARY_NAME) \
		$(PROJECT_SOURCES) $(INCLUDES) $(LIB_NAME) $(LDLIBS)
	mkdir -p vmd-filestore
	$(CP) $(PROJECT_BINARY_NAME) vmd-filestore/IEDSERVER.BIN

clean:
	rm -f $(PROJECT_BINARY_NAME)
	rm -f vmd-filestore/IEDSERVER.BIN
