CC      ?= gcc
CFLAGS  ?= -std=gnu11 -O2 -g -Wall -Wextra -Wpedantic -Wshadow -D_FORTIFY_SOURCE=2 -fstack-protector-strong
LDLIBS  := -lcrypto
PTHREAD := -pthread

ifdef OPENSSL_PREFIX
CFLAGS  += -I$(OPENSSL_PREFIX)/include
LDFLAGS += -L$(OPENSSL_PREFIX)/lib
endif

all: server client

server: src/server.c src/proto.c src/proto.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ src/server.c src/proto.c

client: src/client.c src/proto.c src/crypto.c src/proto.h src/crypto.h
	$(CC) $(CFLAGS) $(PTHREAD) $(LDFLAGS) -o $@ src/client.c src/proto.c src/crypto.c $(LDLIBS)

test_crypto: tests/test_crypto.c src/crypto.c src/crypto.h
	$(CC) $(CFLAGS) $(LDFLAGS) -Isrc -o $@ tests/test_crypto.c src/crypto.c $(LDLIBS)

test_proto: tests/test_proto.c src/proto.c src/proto.h
	$(CC) $(CFLAGS) -Isrc -o $@ tests/test_proto.c src/proto.c

test: test_crypto test_proto
	./test_crypto && ./test_proto

clean:
	rm -f server client test_crypto test_proto

.PHONY: all test clean
