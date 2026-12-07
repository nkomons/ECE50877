# Build the native TLS clients used to generate ClientHellos.
# goclient is a Go crypto/tls client (not BoringSSL); it is optional.
# Each links against its library; set the *_DIR variables to your local installs.
# Link flags may vary by library version.
#
# Usage (from repo root):
#   make -C 1_capture/clients MBEDTLS_DIR=... WOLFSSL_DIR=... BEARSSL_DIR=...

CC          ?= cc
MBEDTLS_DIR ?= /usr/local
WOLFSSL_DIR ?= /usr/local
BEARSSL_DIR ?= /usr/local

all: mbed_cli wolf_cli bear_cli goclient

mbed_cli: mbed_cli.c
	$(CC) $< -o $@ -I$(MBEDTLS_DIR)/include -L$(MBEDTLS_DIR)/lib \
	      -lmbedtls -lmbedx509 -lmbedcrypto

wolf_cli: wolf_cli.c
	$(CC) $< -o $@ -I$(WOLFSSL_DIR)/include -L$(WOLFSSL_DIR)/lib -lwolfssl

bear_cli: bear_cli.c
	$(CC) $< -o $@ -I$(BEARSSL_DIR)/include -L$(BEARSSL_DIR)/lib -lbearssl

goclient: goclient.go
	go build -o goclient goclient.go

clean:
	rm -f mbed_cli wolf_cli bear_cli goclient

.PHONY: all clean
