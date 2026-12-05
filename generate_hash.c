#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <crypt.h>

int main(int argc, char *argv[])
{
    // Check argument count
    if (argc != 3) {
        fprintf(stderr, "Usage: ./generate_hash <password> <salt>\n");
        return 1;
    }

    const char *password = argv[1];
    const char *salt = argv[2];

    // Define the allowed character set
    const char *charset =
        "qwertyuiopasdfghjklzxcvbnmQWERTYUIOPASDFGHJKLZXCVBNM1234567890";

    // Check that every password character is in the charset
    for (int i = 0; password[i] != '\0'; i++) {
        if (strchr(charset, password[i]) == NULL) {
            fprintf(stderr, "Error: Password contains invalid characters.\n");
            return 1;
        }
    }

    // Validate salt length (SHA-512 crypt allows up to 16 characters)
    if (strlen(salt) == 0 || strlen(salt) > 16) {
        fprintf(stderr, "Error: Salt must contain 1-16 characters.\n");
        return 1;
    }

    // Validate salt characters
    const char *salt_chars =
        "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    for (int i = 0; salt[i] != '\0'; i++) {
        if (strchr(salt_chars, salt[i]) == NULL) {
            fprintf(stderr, "Error: Salt contains invalid characters.\n");
            return 1;
        }
    }

    // Construct SHA-512 crypt setting
    char setting[32];
    snprintf(setting, sizeof(setting), "$6$%s$", salt);

    // Generate hash
    struct crypt_data data = {0};
    char *hash = crypt_r(password, setting, &data);

    if (hash == NULL || hash[0] == '*') {
        fprintf(stderr, "Error: Failed to generate hash.\n");
        return 1;
    }

    printf("%s\n", hash);

    return 0;
}