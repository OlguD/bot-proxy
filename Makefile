# Kullanim: make        -> derler
#           make run    -> derler ve calistirir
#           make clean  -> derleme ciktilarini siler

CXX      = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -pthread
LDLIBS   = -lssl -lcrypto -lhiredis
SRCS     = main.cpp config.cpp handler.cpp network.cpp http.cpp tls.cpp signing.cpp redis_store.cpp goodbot.cpp botcheck.cpp responses.cpp stats.cpp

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

TEST_SRCS = $(filter-out main.cpp,$(SRCS)) tests/tests.cpp

proxy: $(SRCS) *.hpp
	$(CXX) $(CXXFLAGS) $(SRCS) -o proxy $(LDLIBS)

run: proxy
	./proxy

test: $(TEST_SRCS) *.hpp
	$(CXX) $(CXXFLAGS) $(TEST_SRCS) -o tests/run_tests $(LDLIBS)
	./tests/run_tests

clean:
	rm -f proxy tests/run_tests