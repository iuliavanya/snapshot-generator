CC = gcc
CFLAGS = -Wall -Wextra -g

all: snapshot

snapshot: main.c
	$(CC) $(CFLAGS) -o snapshot main.c

clean:
	rm -f snapshot *.snap