CC      ?= gcc
CFLAGS  ?= -Wall -Wextra -std=c11 -g
TESTDIR = tests

.PHONY: all test clean

all:
	@echo "Use 'make test' to build and run tests"
	@echo "GRUB module build requires GRUB source tree (Phase 6)"

test:
	$(MAKE) -C $(TESTDIR) test

clean:
	$(MAKE) -C $(TESTDIR) clean
