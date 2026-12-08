//Joey Cappadona and Liam Sittig
//pwcrack uses multithreading to brute force a SHA-512 hashed password
//The user inputs the target hash, the desired number of threads and the expected password length
//The program outputs the total possible password combinations, the number of threads created, the found password, and the execution time

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <crypt.h>
#include <limits.h>
#include <errno.h>
#include <time.h>

struct ThreadData {
    int thread_id;
    long start;
    long end;
    int password_length;
    int charset_size;

    const char *charset;
    const char *target_hash;
    const char *salt;

    struct SharedData *shared;
};

struct SharedData {
    int password_found;
    char found_password[100];
    pthread_mutex_t lock;
};

//validate the hash format
int validate_hash(const char *hash) {
    //must start with $6$ to indicate SHA-512
    if (strncmp(hash, "$6$", 3) != 0) {
        return 1;
    }

    //find the salt/checksum separator
    const char *separator = strchr(hash + 3, '$');

    if (separator == NULL) {
        return 1;
    }

    //salt must contain at least one character
    size_t salt_length = separator - (hash + 3);

    if (salt_length == 0 || salt_length > 16) {
        return 1;
    }

    //SHA-512 crypt checksum must contain exactly 86 characters
    const char *checksum = separator + 1;

    if (strlen(checksum) != 86) {
        return 1;
    }

    //check that salt and checksum use valid crypt characters
    const char *valid_chars =
        "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    for (const char *p = hash + 3; *p != '\0'; p++) {
        if (p == separator) {
            continue;
        }

        if (strchr(valid_chars, *p) == NULL) {
            return 1;
        }
    }

    return 0;
}

//validate args before use
int parse_arguments(int argc, char *argv[], char **hash, int *num_threads, int *password_length){
    char *endptr;
    //check arg count
    if (argc != 4) {
        fprintf(stderr, "Usage: ./pwcrack <hash> <num_threads> <password_length>\n");
        return -1;
    }

    //convert thread count to int and check if valid
    long threads = strtol(argv[2], &endptr, 10);

    if (*endptr != '\0' || threads <= 0) {
        fprintf(stderr, "Error: Invalid thread count.\n");
        return -1;
    }

    //convert password length to int and check if valid
    long length = strtol(argv[3], &endptr, 10);

    if (*endptr != '\0' || length <= 0 || length > 99) {
        fprintf(stderr, "Error: Invalid password length.\n");
        return -1;
    }

    //check if hash input exists and is a valid SHA-512 hash
    if (strlen(argv[1]) == 0 || validate_hash(argv[1]) != 0) {
        fprintf(stderr, "Error: Invalid password hash. Must use SHA-512.\n");
        return -1;
    }

    //store args
    *hash = argv[1];
    *num_threads = (int)threads;
    *password_length = (int)length;

    return 0;
}

//extract the salt from the hash
char *get_salt(const char *hash){
    //find the second $
    const char *second = strchr(hash + 1, '$');

    if (second == NULL) {
        return NULL;
    }

    //find the third $
    const char *third = strchr(second + 1, '$');

    if (third == NULL) {
        return NULL;
    }

    //calculate salt size and allocate mem
    size_t salt_length = third - hash + 1;

    char *salt = malloc(salt_length + 1);

    if (salt == NULL) {
        return NULL;
    }

    //copy salt into mem
    memcpy(salt, hash, salt_length);
    salt[salt_length] = '\0';

    return salt;
}

//calculate the total number of possible passwords
long calculate_search_space(int charset_size, int password_length) {
    long total = 1;

    for (int i = 0; i < password_length; i++)
    {
        if (total > LONG_MAX / charset_size){
                return -1;
            }

        total *= charset_size;
    }

    return total;
}

//generate one possible password based on the index
void generate_password(long index, char *password, int password_length, const char *charset, int charset_size) {
    for (int i = password_length - 1; i >= 0; i--){
        password[i] = charset[index % charset_size];
        index /= charset_size;
    }

    password[password_length] = '\0';
}

//hash each possible password and check against the correct hash
void *crack_password(void *arg){
    struct ThreadData *tdata = arg;

    //access the thread's information
    long start = tdata->start;
    long end = tdata->end;
    int password_length = tdata->password_length;
    int charset_size = tdata->charset_size;
    const char *charset = tdata->charset;
    const char *target_hash = tdata->target_hash;
    const char *salt = tdata->salt;
    struct SharedData *shared = tdata->shared;
    
    char *password = malloc(password_length + 1);

    if (password == NULL) {
        fprintf(stderr, "Error: Memory allocation failed.\n");
        return NULL;
    }
    
    struct crypt_data data = {0};

    //check each password within the range
    for (long i = start; i < end; i++){
        generate_password(i, password, password_length, charset, charset_size);

        //hash password
        char *result = crypt_r(password, salt, &data);

        if (result == NULL || result[0] == '*') {
            fprintf(stderr, "Error: Password hashing failed.\n");
            break;
        }

        //compare generated hash against target hash
        if (strcmp(result, target_hash) == 0) {
            pthread_mutex_lock(&shared->lock);

            if (!shared->password_found) {
                shared->password_found = 1;
                strcpy(shared->found_password, password);
            }

            pthread_mutex_unlock(&shared->lock);

            break;
        }

        //check if another thread has found the password
        pthread_mutex_lock(&shared->lock);
        int found = shared->password_found;
        pthread_mutex_unlock(&shared->lock);

        if (found) {
            break;
        }
    }

    free(password);
    return NULL;
}

int initialize_threads(int num_threads, long search_space, int password_length, const char *charset, int charset_size, const char *target_hash, const char *salt, struct SharedData *shared){
    int created = 0;
    
    //allocate thread arrays
    pthread_t *threads = malloc(num_threads * sizeof(pthread_t));
    struct ThreadData *thread_data = malloc(num_threads * sizeof(struct ThreadData));

    if (threads == NULL || thread_data == NULL) {
        fprintf(stderr, "Error: Memory allocation failed.\n");
        free(threads);
        free(thread_data);
        return -1;
    }

    //divide the search space
    long passwords_per_thread = search_space / num_threads;
    long remainder = search_space % num_threads;
    long start = 0;

    //populate thread data
    for (int i = 0; i < num_threads; i++) {
        long count = passwords_per_thread;

        if (i < remainder) {
            count++;
        }

        thread_data[i].thread_id = i;
        thread_data[i].start = start;
        thread_data[i].end = start + count;
        thread_data[i].password_length = password_length;
        thread_data[i].charset = charset;
        thread_data[i].charset_size = charset_size;
        thread_data[i].target_hash = target_hash;
        thread_data[i].salt = salt;
        thread_data[i].shared = shared;

        start = thread_data[i].end;
    }

    //create threads
    for (int i = 0; i < num_threads; i++) {
        int error = pthread_create(
            &threads[i],
            NULL,
            crack_password,
            &thread_data[i]
        );

        if (error != 0) {
            fprintf(stderr, "Error creating thread: %s\n", strerror(error));
            break;
        }

        created++;
    }

    //wait for threads to finish
    for (int i = 0; i < created; i++) {
        int error = pthread_join(threads[i], NULL);

        if (error != 0) {
            fprintf(stderr, "Error joining thread: %s\n", strerror(error));
        }
    }

    free(threads);
    free(thread_data);
    printf("%d threads created\n", created);

    return (created == num_threads) ? 0 : -1;
}

int main(int argc, char *argv[]) {
    char *target_hash;
    char *salt;
    int num_threads;
    int password_length;
    
    const char *charset = "qwertyuiopasdfghjklzxcvbnmQWERTYUIOPASDFGHJKLZXCVBNM1234567890";
    int charset_size = strlen(charset);

    struct SharedData shared = {0};

    //parse args
    if (parse_arguments(argc, argv, &target_hash,
                        &num_threads, &password_length) != 0) {
        return 1;
    }

    //extract salt
    salt = get_salt(target_hash);

    if (salt == NULL) {
        fprintf(stderr, "Error: Invalid hash format or memory allocation failure.\n");
        return 1;
    }

    //initialize mutex
    if (pthread_mutex_init(&shared.lock, NULL) != 0) {
        fprintf(stderr, "Error initializing mutex.\n");
        free(salt);
        return 1;
    }

    //start timer
    struct timespec start, end;
    clock_gettime(CLOCK_MONOTONIC, &start);

    //search passwords of every length up to the maximum
    for (int length = 1; length <= password_length; length++) {
    
        //calculate the search space
        long search_space = calculate_search_space(charset_size, length);

        if (search_space == -1)
        {
            fprintf(stderr, "Error: Search space is too large.\n");
            return 1;
        }

        printf("Searching passwords of length %d (%ld possibilities)...\n", length, search_space);

        //reset shared result before starting the next search
        shared.password_found = 0;
        shared.found_password[0] = '\0';

        //create threads and search this password length
        if (initialize_threads(num_threads, search_space, length,
                            charset, charset_size, target_hash, salt,
                            &shared) != 0) {
            fprintf(stderr, "Error initializing threads.\n");
        }

        // Stop searching if a password was found
        if (shared.password_found) {
            break;
        }
    }

    //stop timer
    clock_gettime(CLOCK_MONOTONIC, &end);

    //destroy mutex
    pthread_mutex_destroy(&shared.lock);

    free(salt);

    //display result
    if (shared.password_found) {
        printf("Password found: %s\n", shared.found_password);
    } else {
        printf("Password not found.\n");
    }

    //calculate and display time
    double elapsed = (end.tv_sec - start.tv_sec) + (end.tv_nsec - start.tv_nsec) / 1e9;

    printf("Time elapsed: %.6f seconds\n", elapsed);

    return 0;
}