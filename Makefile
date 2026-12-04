# Kullanim: make        -> derler
#           make run    -> derler ve calistirir
#           make clean  -> derleme ciktilarini siler

CXX      = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -pthread
LDLIBS   = -lssl -lcrypto
SRCS     = main.cpp handler.cpp network.cpp http.cpp tls.cpp signing.cpp botcheck.cpp responses.cpp stats.cpp

# Mac (Homebrew): OpenSSL'in yerini brew'a soruyoruz. Linux'ta bos kalir, sistemdeki kullanilir.
OPENSSL_DIR := $(shell brew --prefix openssl 2>/dev/null)
ifneq ($(OPENSSL_DIR),)
    CXXFLAGS += -I$(OPENSSL_DIR)/include
    LDLIBS   := -L$(OPENSSL_DIR)/lib $(LDLIBS)
endif

proxy: $(SRCS) *.hpp
	$(CXX) $(CXXFLAGS) $(SRCS) -o proxy $(LDLIBS)

run: proxy
	./proxy

clean:
	rm -f proxy