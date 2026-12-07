CC = gcc
CFLAGS = -Wall -Wextra -pthread
LDFLAGS = -pthread -lcrypt

all: pwcrack generate_hash

pwcrack: pwcrack.c
	$(CC) $(CFLAGS) -o pwcrack pwcrack.c $(LDFLAGS)

generate_hash: generate_hash.c
	$(CC) -Wall -Wextra -o generate_hash generate_hash.c -lcrypt

clean:
	rm -f pwcrack generate_hash