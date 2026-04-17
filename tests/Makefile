CC      ?= gcc
CFLAGS  ?= -Wall -Wextra -std=c11 -g -I../src

SRCS    = test_redoxfs.c ../src/redoxfs.c
TARGET  = test_redoxfs

.PHONY: all test clean

all: $(TARGET)

$(TARGET): $(SRCS) ../src/redoxfs.h
	$(CC) $(CFLAGS) -o $@ $(SRCS)

test: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
