# Makefile for tls — TLS 1.2/1.3 client and cryptographic primitives
# implemented in pure Free Pascal.
#
# Targets:
#   make            build and run the unit tests (default)
#   make build      build the test runner only
#   make test       run the unit tests
#   make leaktest   build the runner with heap tracing and run the leak checks
#   make example    build the OpenSSL-free HTTPS examples: bin/https_client
#                   and bin/https_server (task 24)
#   make certgen    build the self-signed certificate generator gen_certs.sh calls
#   make fixtures   (re)generate tests/fixtures with OpenSSL, Python 3 and certgen
#   make roots      regenerate src/tlsroots.res from certs/ (FPC fpcres)
#   make check-roots verify that the committed src/tlsroots.res matches certs/
#   make clean      remove build output

FPC      ?= fpc
SRC      := src
TESTS    := tests
BUILD    := build
BIN      := bin
LIB      := $(BUILD)/lib
TESTLIB  := $(BUILD)/testlib
LEAKLIB  := $(BUILD)/leaklib

# Executable suffix: .exe on Windows.
ifeq ($(OS),Windows_NT)
EXEEXT := .exe
endif

TESTAPP := $(BIN)/testrunner$(EXEEXT)
LEAKAPP := $(BIN)/testrunner_leak$(EXEEXT)
EXAMPLEAPP := $(BIN)/https_client$(EXEEXT)
# The HTTPS server example (task 24): a fixed GET answer over TLS 1.3 with a
# TLS 1.2 fallback, driven by src/tls.tlsserversocket.pas. Standalone, like the
# client and $(CERTGEN): never linked into the library or the test runner.
SERVEREXAMPLEAPP := $(BIN)/https_server$(EXEEXT)
# The self-signed certificate generator tests/fixtures/gen_certs.sh calls
# (task 21). A standalone program, like $(ROOTSGEN): never linked into the
# library or the test runner.
CERTGEN := $(BIN)/certgen$(EXEEXT)

# -O2 -gl: optimisation plus debug information; -Fusrc: unit search path.
FPCFLAGS := -O2 -gl -Fusrc
# Heap tracing is opt-in: heaptrc slows every allocation down (the EC and
# RSA suites take minutes instead of seconds), so the normal test run stays
# fast and only `make leaktest` pays for it. The leak checks in the tests
# are compiled in with -dTLS_HEAPTRACE.
LEAKFLAGS := $(FPCFLAGS) -gh -dTLS_HEAPTRACE

# gmkdir is a cross-platform "mkdir -p" shipped with some FPC builds.
# On Unix fall back to the system mkdir when it is missing.
ifeq ($(OS),Windows_NT)
GMKDIR := gmkdir -p
else
GMKDIR := $(shell command -v gmkdir 2>/dev/null)
ifeq ($(GMKDIR),)
GMKDIR := mkdir -p
endif
endif

SOURCES := $(wildcard $(SRC)/*.pas)
TESTUNITS := $(wildcard $(TESTS)/*.pas)

# --- Embedded root certificates (task 19) -----------------------------------
#
# `make roots` turns the committed snapshot in certs/ into the DER table and
# the resource script (both under build/roots/), then compiles the script into
# $(ROOTSRES), which src/tls.roots.pas links in with {$R}. The last step runs
# fpcres, the FPC resource compiler: it is the only external program the
# target needs. Point FPCRES at it when it is not on PATH; on a host without
# fpcres the library can still be built with -dTLS_NO_EMBEDDED_ROOTS.
#
# $(ROOTSRES) itself is committed, because {$R} is resolved by the compiler: a
# program that only puts src/ on its unit path — a consumer on another host, a
# checkout built without make — must find the resource next to the unit, just
# as it finds the .pas file. The build rules below therefore never regenerate
# it implicitly: they check that it is present (check-roots-file) and, in
# `make check-roots`, that it still matches certs/. Rebuild it with
# `make roots` and commit it together with the snapshot and the constants
# pinned in tests/test_roots.pas.
FPCRES   ?= fpcres
ROOTSGEN := $(BIN)/rootsgen$(EXEEXT)
ROOTSTMP := $(BUILD)/roots
ROOTSRES := $(SRC)/tlsroots.res

# Look the resource compiler up once, at parse time, so check-fpcres can stop
# the run before anything is compiled. `command -v` accepts a bare command
# name and an absolute path alike; an empty result means "not there".
FPCRES_FOUND := $(shell command -v $(FPCRES) 2>/dev/null)

# What the generator is built from: its own source and the units it links.
# tls.roots is excluded on purpose — it pulls $(ROOTSRES) in, and the table
# producer must not depend on the table it produces.
ROOTSGEN_DEPS := tools/rootsgen/rootsgen.lpr \
  $(filter-out $(SRC)/tls.roots.pas,$(SOURCES))

# Inputs of the table. distrusted.txt may legitimately be absent (no root is
# distrusted then, which the generator accepts), so it joins the list only
# when it exists and a change to it must trigger a regeneration. The same holds
# for certs/extra/*.pem, the extra root files merged in with --extra: the
# directory may be empty or missing, but every PEM dropped there must make the
# resource look out of date.
ROOTS_EXTRA := $(wildcard certs/extra/*.pem)
ROOTS_INPUTS := certs/roots.pem certs/roots.date \
  $(wildcard certs/distrusted.txt) \
  $(ROOTS_EXTRA)

# One --extra per file above, in the order make lists them (wildcard expands
# in sorted order), so the same certs/ directory always yields the same table.
# Empty when the directory holds no PEM, which leaves the command line intact.
ROOTS_EXTRA_ARGS := $(foreach pem,$(ROOTS_EXTRA),--extra $(pem))

all: test

build: $(TESTAPP)

test: $(TESTAPP)
	$(TESTAPP) --all --format=plain

# Build the OpenSSL-free HTTPS examples: the client and the server (task 24).
# Each example gets its own unit output directory, so building one never leaves
# stale units for the other.
example: $(EXAMPLEAPP) $(SERVEREXAMPLEAPP)

$(EXAMPLEAPP): $(SOURCES)
	@$(GMKDIR) $(BUILD)/example $(BIN)
	$(FPC) $(FPCFLAGS) -FU$(BUILD)/example -FE$(BIN) examples/https_client.pas

$(SERVEREXAMPLEAPP): $(SOURCES)
	@$(GMKDIR) $(BUILD)/example-server $(BIN)
	$(FPC) $(FPCFLAGS) -FU$(BUILD)/example-server -FE$(BIN) examples/https_server.pas

# Fail if any library or example unit pulls in the FPC OpenSSL bindings.
# A uses clause may start on the "uses" line itself or on the following ones,
# so the keyword is matched both with trailing whitespace and at end of line;
# the scan then runs to the closing semicolon.
check-no-openssl:
	@for f in $(SOURCES) examples/*.pas; do \
	  awk '/^[ \t]*uses([ \t]|$$)/{u=1} u{print FILENAME":"FNR":"$$0} u&&/;/{u=0}' "$$f"; \
	done | grep -iE '\b(openssl|opensslsockets|fpopenssl)\b' \
	  && { echo "ERROR: OpenSSL unit referenced in a uses clause"; exit 1; } \
	  || echo "OK: no OpenSSL unit references"
# The runner links tests/test_roots.pas, which pulls in tls.roots and its
# {$R tlsroots.res}. The resource is committed, so no rule builds it here;
# check-roots-file (order-only, so it never forces a rebuild) only stops the
# run with a clear message when the file is missing, instead of letting fpc
# fail with "Can't open resource file".
$(TESTAPP): $(TESTUNITS) $(TESTS)/testrunner.lpr $(SOURCES) | check-roots-file
	@$(GMKDIR) $(TESTLIB) $(BIN)
	$(FPC) $(FPCFLAGS) -Fu$(TESTS) -FU$(TESTLIB) -FE$(BIN) $(TESTS)/testrunner.lpr

# Same runner built with heap tracing, so the leak checks can read heaptrc.
# Kept apart from `make test`: tracing makes the crypto suites very slow.
$(LEAKAPP): $(TESTUNITS) $(TESTS)/testrunner.lpr $(SOURCES) | check-roots-file
	@$(GMKDIR) $(LEAKLIB) $(BIN)
	$(FPC) $(LEAKFLAGS) -Fu$(TESTS) -FU$(LEAKLIB) -FE$(BIN) \
	  -o$(LEAKAPP) $(TESTS)/testrunner.lpr

# Leak checks run suite by suite: consoletestrunner keeps only the last
# "--suite=" value it is given, so each suite gets its own invocation.
# TCertVerifyTests covers the certificate path, TPrivKeyTests the server key
# import paths (PKCS#1, PKCS#8, SEC1, PEM and DER, plus the refusal paths),
# TTLS12ServerTests the TLS 1.2 handshake, record and shutdown paths and
# TTLS13ServerTests the TLS 1.3 handshake, record and TLS 1.2 fallback paths.
# TTLSServerSocketTests covers the layer-4 socket paths (task 24): the listener,
# the accepted-socket transport and TTLSServerSession over a real loopback
# connection, including the refused-handshake and vanished-client error paths
# that must still close the socket and free both cloned keys.
# TServerE2ETests covers the server interop paths of task 25 end to end: the
# openssl s_client rounds, the openssl verify/dgst checks on the certificates and
# signatures the server builds, the 100 kB multi-chunk exchange in both
# directions and the close_notify shutdown, all over a loopback listener with
# throwaway keys in a private temp directory. Its heap-neutral cycle drives
# handshakes, bulk rounds, Shutdown and Close paths and a refused handshake, so
# the whole cycle must leave the allocation count unchanged; the openssl CLI
# rounds skip with an explicit message when the CLI is not installed.
# THTTPCoreTests covers the transport-independent HTTP/1.1 core of task 27
# (parsing, response building and the rejection paths) entirely in memory, and
# THTTPServerTests the layer-4 HTTP server over a real loopback TLS connection:
# every request/response round, the keep-alive cycle and the error paths must
# leave the heap allocation-neutral.
# A failing suite exits non-zero and stops the target.
leaktest: $(LEAKAPP)
	$(LEAKAPP) --suite=TCertVerifyTests --format=plain
	$(LEAKAPP) --suite=TPrivKeyTests --format=plain
	$(LEAKAPP) --suite=TTLS12ServerTests --format=plain
	$(LEAKAPP) --suite=TTLS13ServerTests --format=plain
	$(LEAKAPP) --suite=TTLSServerSocketTests --format=plain
	$(LEAKAPP) --suite=TServerE2ETests --format=plain
	$(LEAKAPP) --suite=THTTPCoreTests --format=plain
	$(LEAKAPP) --suite=THTTPServerTests --format=plain

# Regenerate certificate and DER fixtures. Requires `openssl` and `python3`.
# certgen is built first: gen_certs.sh calls it for the self-signed server
# certificates (task 21) and skips them with a warning when it is missing.
# The key files produced here are git-ignored: they are test data only.
fixtures: $(CERTGEN)
	./$(TESTS)/fixtures/gen_certs.sh

# The certificate generator links tests/e2e_support.pas, whose
# BuildSelfSignedCertificate is the helper both the fixtures script and the e2e
# tests use, so the test unit path goes on the compiler command line. It gets
# its own unit output directory, like the roots generator.
$(CERTGEN): $(TESTS)/tools/certgen.lpr $(TESTS)/e2e_support.pas $(SOURCES)
	@$(GMKDIR) $(BUILD)/certgen $(BIN)
	$(FPC) $(FPCFLAGS) -Fu$(TESTS) -FU$(BUILD)/certgen -o$(CERTGEN) \
	  $(TESTS)/tools/certgen.lpr

certgen: $(CERTGEN)

# --- Embedded roots: rules (task 19) ----------------------------------------

# Fail with instructions instead of a compiler puzzle when the committed
# resource is missing (a deleted file, a copy of src/ taken without it). Phony,
# so it is evaluated on every build; used order-only, so it never forces a
# rebuild.
check-roots-file:
	@if [ ! -f "$(ROOTSRES)" ]; then \
	  echo "ERROR: $(ROOTSRES) is missing, but src/tls.roots.pas links it with"; \
	  echo "       {\$$R}, which FPC resolves at compile time."; \
	  echo "       It is a committed file; restore it with"; \
	  echo "         git checkout -- $(ROOTSRES)"; \
	  echo "       or rebuild it from certs/ with 'make roots' (needs fpcres),"; \
	  echo "       or compile with -dTLS_NO_EMBEDDED_ROOTS to leave it out."; \
	  exit 1; \
	fi

# Regenerate the embedded trust table and the resource the library links.
# Deterministic: the same committed inputs give byte-identical output. Commit
# the new $(ROOTSRES) together with the snapshot and with the constants pinned
# in tests/test_roots.pas.
roots: $(ROOTSRES)

# Check that the committed resource still is what certs/ produces: regenerate
# into $(ROOTSTMP) and compare byte for byte. Needs fpcres, never writes
# $(ROOTSRES).
check-roots: $(ROOTSGEN) $(ROOTS_INPUTS) | check-fpcres
	@$(GMKDIR) $(ROOTSTMP)
	$(ROOTSGEN) --pem certs/roots.pem --date certs/roots.date \
	  --distrusted certs/distrusted.txt $(ROOTS_EXTRA_ARGS) \
	  --out $(ROOTSTMP)/roots.bin --rc $(ROOTSTMP)/tlsroots.check.rc \
	  --res $(ROOTSTMP)/tlsroots.check.res --fpcres "$(FPCRES)"
	@if cmp -s "$(ROOTSRES)" "$(ROOTSTMP)/tlsroots.check.res"; then \
	  echo "OK: $(ROOTSRES) matches certs/"; \
	else \
	  echo "ERROR: $(ROOTSRES) is out of date with certs/."; \
	  echo "       Run 'make roots' and commit the result together with the"; \
	  echo "       constants pinned in tests/test_roots.pas."; \
	  exit 1; \
	fi

# Fail early — before the generator is compiled — with a message that says
# what to do, instead of a puzzle from a program that is not there.
check-fpcres:
	@if [ -z "$(FPCRES_FOUND)" ]; then \
	  echo "ERROR: $(FPCRES) not found: it is FPC's resource compiler and"; \
	  echo "       turns $(ROOTSRES) into a resource the linker accepts."; \
	  echo "       Install FPC (fpcres ships with it), or name the program:"; \
	  echo "         make roots FPCRES=/path/to/fpcres"; \
	  echo "       A host without fpcres can still build the library with"; \
	  echo "         -dTLS_NO_EMBEDDED_ROOTS"; \
	  echo "       the resource tests then report a skip."; \
	  exit 1; \
	fi

# The generator is a standalone program, never linked into the library, so it
# gets its own unit output directory.
$(ROOTSGEN): $(ROOTSGEN_DEPS)
	@$(GMKDIR) $(BUILD)/rootsgen $(BIN)
	$(FPC) $(FPCFLAGS) -FU$(BUILD)/rootsgen -FE$(BIN) tools/rootsgen/rootsgen.lpr

# PEM snapshot -> DER table + .rc -> src/tlsroots.res. check-fpcres is an
# order-only prerequisite: it runs first, but being phony it must not make the
# resource look out of date on every build. The result is a committed file, so
# this rule only runs when someone asks for it or when certs/ was changed by
# hand — and then the new resource belongs in the same commit as the snapshot.
$(ROOTSRES): $(ROOTSGEN) $(ROOTS_INPUTS) | check-fpcres
	@$(GMKDIR) $(ROOTSTMP)
	$(ROOTSGEN) --pem certs/roots.pem --date certs/roots.date \
	  --distrusted certs/distrusted.txt $(ROOTS_EXTRA_ARGS) \
	  --out $(ROOTSTMP)/roots.bin --rc $(ROOTSTMP)/tlsroots.rc \
	  --res $(ROOTSRES) --fpcres "$(FPCRES)"

clean:
	rm -rf $(BUILD) $(BIN)
	rm -f $(SRC)/*.o $(SRC)/*.ppu $(TESTS)/*.o $(TESTS)/*.ppu
	rm -f $(TESTS)/tools/*.o $(TESTS)/tools/*.ppu
# $(ROOTSRES) is deliberately left alone: it is a committed source of the unit,
# not build output. Remove it only to force `make roots`.

.PHONY: all build test leaktest fixtures certgen roots check-roots check-roots-file \
	check-fpcres example check-no-openssl clean
