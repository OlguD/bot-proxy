# Kullanim: make        -> derler
#           make run    -> derler ve calistirir
#           make clean  -> derleme ciktilarini siler

CXX      = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -pthread -Isrc
LDLIBS   = -lssl -lcrypto -lhiredis
SRCS     = src/main.cpp \
           src/core/config.cpp src/core/handler.cpp src/core/network.cpp \
           src/http/http.cpp src/http/responses.cpp \
           src/security/tls.cpp src/security/signing.cpp src/security/goodbot.cpp src/security/botcheck.cpp \
           src/storage/redis_store.cpp \
           src/stats/stats.cpp
HEADERS  = $(shell find src -name '*.hpp')

# Mac (Homebrew): kutuphanelerin yerini brew'a soruyoruz. Linux'ta bos kalir, sistemdekiler kullanilir.
OPENSSL_DIR := $(shell brew --prefix openssl 2>/dev/null)
ifneq ($(OPENSSL_DIR),)
    CXXFLAGS += -I$(OPENSSL_DIR)/include
    LDLIBS   := -L$(OPENSSL_DIR)/lib $(LDLIBS)
endif

HIREDIS_DIR := $(shell brew --prefix hiredis 2>/dev/null)
ifneq ($(HIREDIS_DIR),)
    CXXFLAGS += -I$(HIREDIS_DIR)/include
    LDLIBS   := -L$(HIREDIS_DIR)/lib $(LDLIBS)
endif

TEST_SRCS = $(filter-out src/main.cpp,$(SRCS)) tests/tests.cpp

proxy: $(SRCS) $(HEADERS)
	$(CXX) $(CXXFLAGS) $(SRCS) -o proxy $(LDLIBS)

run: proxy
	./proxy

test: $(TEST_SRCS) $(HEADERS)
	$(CXX) $(CXXFLAGS) $(TEST_SRCS) -o tests/run_tests $(LDLIBS)
	./tests/run_tests

clean:
	rm -f proxy tests/run_tests