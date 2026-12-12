# Build the service and demo tools with plain g++ (no cmake needed).
#   make            -> bin/arsvcd, bin/arsdemo, bin/arstest
#   make clean
CXX      ?= g++
CXXFLAGS ?= -std=c++17 -O2 -g -Wall -Wextra
LDLIBS   ?= -lcrypto -lpthread

SRC      := src
OBJDIR   := build
BINDIR   := bin

COMMON   := util json format http http_client store gen

all: $(BINDIR)/arsvcd $(BINDIR)/arsdemo $(BINDIR)/arstest

$(OBJDIR)/%.o: $(SRC)/%.cpp
	@mkdir -p $(OBJDIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BINDIR)/arsvcd: $(addprefix $(OBJDIR)/,$(addsuffix .o,$(COMMON))) $(OBJDIR)/main.o
	@mkdir -p $(BINDIR)
	$(CXX) $(CXXFLAGS) $^ $(LDLIBS) -o $@

$(BINDIR)/arsdemo: $(addprefix $(OBJDIR)/,$(addsuffix .o,$(COMMON))) $(OBJDIR)/demo_main.o
	@mkdir -p $(BINDIR)
	$(CXX) $(CXXFLAGS) $^ $(LDLIBS) -o $@

$(BINDIR)/arstest: $(addprefix $(OBJDIR)/,$(addsuffix .o,$(COMMON))) $(OBJDIR)/test_main.o
	@mkdir -p $(BINDIR)
	$(CXX) $(CXXFLAGS) $^ $(LDLIBS) -o $@

clean:
	rm -rf $(OBJDIR) $(BINDIR)

.PHONY: all clean

demo: all
	$(BINDIR)/arsdemo --bin $(BINDIR)/arsvcd --workdir demo-run

test: all
	$(BINDIR)/arstest all

.PHONY: demo test
