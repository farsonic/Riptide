# Riptide - host build (Linux) for development and tests.
#   make                  native build (+ tests)
#   make SAN=1            with AddressSanitizer/UBSan
#   make CROSS=m68k-linux-gnu-   big-endian 68020 build, run tests with qemu-m68k;
#                         links the 680x0 assembly routines (vasm; ASM=0: C only)
# The AmigaOS build lives in Makefile.amiga.
CROSS   ?=
CC      := $(CROSS)gcc
AR      := $(CROSS)ar
ifeq ($(CROSS),)
  BUILD := build/host
  ARCHFLAGS :=
  LDFLAGS += -pthread
else
  BUILD := build/$(patsubst %-,%,$(CROSS))
  ARCHFLAGS := -m68020 -mtune=68020-60 -static
  # static binaries: speedtest's POSIX shim takes numeric addresses only
  # (getaddrinfo would need glibc's shared NSS modules at run time)
  ARCHFLAGS += -DST_POSIX_STATIC
  LDFLAGS += -pthread -static
endif
VBCC ?= /opt/vbcc
VASM ?= $(VBCC)/bin/vasmm68k_mot
ifneq ($(findstring m68k,$(CROSS)),)
  ASM ?= 1
endif
ifeq ($(ASM),1)
  ARCHFLAGS += -DRT_ARCH_M68K_ASM
  ASM_OBJ := $(BUILD)/arch/m68k/rt_m68k.o
endif
CFLAGS  ?= -O2 -g
CFLAGS  += -std=gnu99 -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare \
           -Wshadow -Wpointer-arith -Wstrict-prototypes -Iinclude $(ARCHFLAGS)
# rebuild objects when a header they include changes
CFLAGS  += -MMD -MP
ifeq ($(SAN),1)
  CFLAGS  += -fsanitize=address,undefined -fno-omit-frame-pointer
  LDFLAGS += -fsanitize=address,undefined
endif

CORE_SRC := $(wildcard src/core/*.c)
HOST_SRC := $(wildcard src/host/*.c)
LIB_OBJ  := $(patsubst src/%.c,$(BUILD)/%.o,$(CORE_SRC) $(HOST_SRC)) $(ASM_OBJ)
TEST_SRC := $(wildcard tests/*.c)
TEST_BIN := $(patsubst tests/%.c,$(BUILD)/tests/%,$(TEST_SRC))
# speedtest (src/apps/speedtest): portable code + the POSIX shim, for the
# host tests and build/host/speedtest
ST_SRC   := $(wildcard src/apps/speedtest/*.c)
ST_OBJ   := $(patsubst src/%.c,$(BUILD)/%.o,$(filter-out %/st_posix_main.c,$(ST_SRC)))
ST_HDR   := $(wildcard src/apps/speedtest/*.h)
# rtupdate's portable parts (src/apps/update): hashes, Ed25519, LHA
UP_OBJ   := $(patsubst src/%.c,$(BUILD)/%.o,$(wildcard src/apps/update/*.c))
UP_HDR   := $(wildcard src/apps/update/*.h)

all: $(BUILD)/libriptide.a $(BUILD)/libspeedtest.a $(BUILD)/libupdate.a $(BUILD)/speedtest $(TEST_BIN)

$(BUILD)/%.o: src/%.c $(wildcard include/rt/*.h) $(ST_HDR) $(UP_HDR)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

$(BUILD)/arch/m68k/%.o: src/arch/m68k/%.s
	@mkdir -p $(dir $@)
	$(VASM) -quiet -m68020 -Felf -o $@ $<
	$(CROSS)objcopy --add-section .note.GNU-stack=/dev/null --set-section-flags .note.GNU-stack=contents,readonly $@

$(BUILD)/libriptide.a: $(LIB_OBJ)
	@mkdir -p $(dir $@)
	rm -f $@ && $(AR) rcs $@ $^

$(BUILD)/libspeedtest.a: $(ST_OBJ)
	@mkdir -p $(dir $@)
	rm -f $@ && $(AR) rcs $@ $^

$(BUILD)/libupdate.a: $(UP_OBJ)
	@mkdir -p $(dir $@)
	rm -f $@ && $(AR) rcs $@ $^

$(BUILD)/speedtest: $(BUILD)/apps/speedtest/st_posix_main.o $(BUILD)/libspeedtest.a $(BUILD)/libriptide.a
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

# the RiptidePrefs model test includes these sources
$(BUILD)/tests/t_prefs_conf: $(wildcard src/amiga/prefs/conf_edit.* src/amiga/prefs/prefs_fields.*)
$(BUILD)/tests/t_prefs_wiring: $(wildcard src/amiga/prefs/conf_edit.* src/amiga/prefs/prefs_fields.*) src/amiga/stackproc.c
$(BUILD)/tests/prefs_guiplan: $(wildcard src/amiga/prefs/conf_edit.* src/amiga/prefs/prefs_fields.*)
$(BUILD)/tests/t_prefs_status: $(wildcard src/amiga/prefs/prefs_status.* src/amiga/prefs/prefs_counters.*)
$(BUILD)/tests/t_prefs_driver: $(wildcard src/amiga/prefs/prefs_driver.*)
$(BUILD)/tests/%: tests/%.c $(BUILD)/libriptide.a $(BUILD)/libspeedtest.a $(BUILD)/libupdate.a $(ST_HDR) $(UP_HDR) $(wildcard tests/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Isrc/apps/speedtest -Isrc/apps/update -o $@ $< $(BUILD)/libspeedtest.a $(BUILD)/libupdate.a $(BUILD)/libriptide.a $(LDFLAGS) -lm

check: all
	./tests/run_tests.sh $(BUILD)
	python3 tests/test_stackprobe_compare.py
	python3 tests/test_speedcmp_table.py

# IPv6 interop peer (gVisor netstack) for tests/t_ip6_gvisor.c: needs Go
# and downloads gvisor.dev/gvisor, so it is not part of "all". A host
# binary also for the m68k build directory (qemu-m68k execs it natively).
GO ?= go
gvpeer: $(BUILD)/gvpeer
$(BUILD)/gvpeer: $(wildcard tests/interop/gvpeer/*.go) tests/interop/gvpeer/go.mod
	@mkdir -p $(dir $@)
	cd tests/interop/gvpeer && $(GO) build -o $(CURDIR)/$@ .
.PHONY: gvpeer

# Coverage-guided fuzzing: tests/t_fuzz.c's targets under libFuzzer (needs
# clang), the stack built again with its instrumentation. Run it with
#   build/fuzz/riptide_fuzz -max_total_time=3600 build/fuzz/corpus
# (make check runs the same targets without libFuzzer, on a fixed seed)
FUZZ_BUILD := build/fuzz
FUZZ_SAN   := -fsanitize=address,undefined -fno-sanitize-recover=undefined
fuzz:
	CFLAGS="-O1 -g -fsanitize=fuzzer-no-link $(FUZZ_SAN)" $(MAKE) -s CC=clang BUILD=$(FUZZ_BUILD) \
	    $(FUZZ_BUILD)/libriptide.a $(FUZZ_BUILD)/libupdate.a
	clang -O1 -g -fsanitize=fuzzer $(FUZZ_SAN) -std=gnu99 -Iinclude -Isrc/apps/update -DT_FUZZ_LIBFUZZER \
	    -o $(FUZZ_BUILD)/riptide_fuzz tests/t_fuzz.c $(FUZZ_BUILD)/libupdate.a $(FUZZ_BUILD)/libriptide.a -lm
	@mkdir -p $(FUZZ_BUILD)/corpus
.PHONY: fuzz

# The ELK containers for the firewall log (tools/elk): Riptide's Logstash
# and setup images, tagged with Riptide's version. elk-check runs the
# stack on the PC into them and checks every field arrived; run it after
# changing the log format, the pipeline or the dashboard. Needs Docker.
RIPTIDE_VERSION := $(shell sed -n 's/.*RIPTIDE_VERSION_STRING "\(.*\)"/\1/p' include/rt/rt_version.h)
ELK := cd tools/elk && RIPTIDE_VERSION=$(RIPTIDE_VERSION) docker compose
$(BUILD)/elk_feed: tools/elk/feed.c $(BUILD)/libriptide.a
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Wno-unused-variable -Itests -o $@ $< $(BUILD)/libriptide.a $(LDFLAGS) -lm
elk:
	$(ELK) build
	docker tag riptide/logstash:$(RIPTIDE_VERSION) riptide/logstash:latest
	docker tag riptide/elk-setup:$(RIPTIDE_VERSION) riptide/elk-setup:latest
elk-up: elk
	$(ELK) up -d
elk-down:
	$(ELK) down
elk-check: $(BUILD)/elk_feed
	sh tools/elk/check.sh $(BUILD)/elk_feed $(or $(SECS),90)
.PHONY: elk elk-up elk-down elk-check

clean:
	rm -rf build

.PHONY: all check clean

-include $(LIB_OBJ:.o=.d) $(ST_OBJ:.o=.d)
