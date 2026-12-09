CC ?= gcc
CFLAGS ?= -std=c11 -O2 -g -Wall -Wextra -Wpedantic
LDFLAGS ?= -lpthread

SRC = src/gwjson.c
OBJS = build/gwjson.o

all: build/libgwjson.a build/libgwjson.so build/bench build/stress build/fuzzcut

build:
	mkdir -p build

build/gwjson.o: $(SRC) src/gwjson.h | build
	$(CC) $(CFLAGS) -c $(SRC) -o $@

build/libgwjson.so: $(SRC) src/gwjson.h | build
	$(CC) $(CFLAGS) -fPIC -shared $(SRC) -o $@

build/libgwjson.a: build/gwjson.o
	ar rcs $@ $^

build/bench: tests/bench.c build/libgwjson.a | build
	$(CC) $(CFLAGS) -Isrc tests/bench.c build/libgwjson.a -o $@ $(LDFLAGS)

build/stress: tests/stress.c build/libgwjson.a | build
	$(CC) $(CFLAGS) -Isrc tests/stress.c build/libgwjson.a -o $@ $(LDFLAGS)

build/fuzzcut: tests/fuzzcut.c build/libgwjson.a | build
	$(CC) $(CFLAGS) -Isrc tests/fuzzcut.c build/libgwjson.a -o $@

clean:
	rm -rf build

check: all
	python3 -I tests/test_gwjson.py
	./build/fuzzcut
	./build/stress

.PHONY: all clean check
