CC = gcc
CFLAGS = -Wall -Wextra -pthread
LDFLAGS = -pthread -lcrypt

pwcrack: pwcrack.c
	$(CC) $(CFLAGS) -o pwcrack pwcrack.c $(LDFLAGS)

clean:
	rm -f pwcrack