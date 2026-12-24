CC      ?= cc
CFLAGS  ?= -O2 -g
ALL_CFLAGS = -std=c11 -D_GNU_SOURCE -Wall -Wextra -Wshadow -fPIC -pthread -Iinclude $(CFLAGS)
LIBS     = -lpcap -pthread
SRC      = $(wildcard src/*.c)
OBJ      = $(SRC:src/%.c=build/%.o)
HDR      = include/protocap.h src/internal.h
PREFIX  ?= /usr/local

all: build/libprotocap.a build/libprotocap.so build/protocap

build/%.o: src/%.c $(HDR) | build
	$(CC) $(ALL_CFLAGS) -c $< -o $@
build/libprotocap.a: $(OBJ)
	$(AR) rcs $@ $^
build/libprotocap.so: $(OBJ)
	$(CC) -shared $(LDFLAGS) -o $@ $^ $(LIBS)
build/protocap: tools/protocap.c build/libprotocap.a
	$(CC) $(ALL_CFLAGS) $(LDFLAGS) -o $@ $^ $(LIBS)
build:
	mkdir -p $@

# Unit tests and mutation fuzzing under Address/UB sanitizers.
test: | build
	$(CC) $(ALL_CFLAGS) -O1 -fsanitize=address,undefined -fno-sanitize-recover=all \
	    -Isrc -o build/test tests/test.c $(SRC) $(LIBS)
	./build/test 1 & a=$$!; ./build/test 2 & b=$$!; ./build/test 4 & c=$$!; \
	    wait $$a && wait $$b && wait $$c
bench: all
	$(CC) $(ALL_CFLAGS) $(LDFLAGS) -Itests -o build/bench tests/bench.c build/libprotocap.a $(LIBS)
	./build/bench
# Real capture on the loopback interface; needs root.
test-live: all
	python3 tests/live.py build/protocap sip:5060
	python3 tests/live.py build/protocap sip:any
	$(CC) $(ALL_CFLAGS) $(LDFLAGS) -o build/fanout tests/fanout.c build/libprotocap.a $(LIBS)
	./build/fanout

install: all
	install -Dm644 include/protocap.h $(DESTDIR)$(PREFIX)/include/protocap.h
	install -Dm644 build/libprotocap.a $(DESTDIR)$(PREFIX)/lib/libprotocap.a
	install -Dm755 build/libprotocap.so $(DESTDIR)$(PREFIX)/lib/libprotocap.so
	install -Dm755 build/protocap $(DESTDIR)$(PREFIX)/bin/protocap
clean:
	rm -rf build

.PHONY: all test bench test-live install clean
