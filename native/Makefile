OPENSSL ?= $(abspath ../../opt/openssl-3.5)
LIBDIR  := $(firstword $(wildcard $(OPENSSL)/lib64/libssl.so) $(wildcard $(OPENSSL)/lib/libssl.so))
LIBDIR  := $(patsubst %/,%,$(dir $(LIBDIR)))
CXXFLAGS = -std=c++17 -Wall -Wextra -Wshadow -I$(OPENSSL)/include
LDLIBS   = -L$(LIBDIR) -Wl,-rpath,$(LIBDIR) -lssl -lcrypto -pthread

all: build/pqcproxy build/pqcproxy-test

build/pqcproxy: pqcproxy.cpp
	@mkdir -p build
	$(CXX) $(CXXFLAGS) -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong $< -o $@ $(LDLIBS)

# Sanitizers plus the switch that disables peer authentication, for tests only.
build/pqcproxy-test: pqcproxy.cpp
	@mkdir -p build
	$(CXX) $(CXXFLAGS) -O1 -g -fsanitize=address,undefined -DNEGATIVE_CONTROLS $< -o $@ $(LDLIBS)

test: all
	python3 test_native.py

clean:
	rm -f build/pqcproxy build/pqcproxy-test

.PHONY: all test clean
