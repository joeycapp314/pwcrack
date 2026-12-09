Joey Cappadona and Liam Sittig

Description

pwcrack is a multithreaded brute-force password cracker written in C. It attempts to recover a password by generating possible password combinations, hashing each candidate using SHA-512 crypt, and comparing the resulting hash against a user-provided target hash.
The program uses POSIX threads (pthreads) to divide the search space among multiple threads. Each thread searches a different range of possible passwords, allowing multiple candidates to be tested concurrently.
The program uses a predefined character set consisting of lowercase letters, uppercase letters, and digits. The user specifies the number of threads and the maximum password length.


Division of work

Joey wrote parse_arguments(), validate_hash() and calculate_search_space()
Liam wrote get_salt() and generate_password()
Both worked together to write crack_password(), initialize_threads(), main(), and generate_hash.c


Compile the program using the provided Makefile:

make

Alternatively, compile manually:

gcc -Wall -Wextra -pthread -o pwcrack pwcrack.c -pthread -lcrypt
gcc -Wall -Wextra -o generate_hash generate_hash.c -lcrypt

To remove the compiled executables:

make clean


Usage

Run generate_hash using the following syntax:
./generate_hash <password> <salt>

Run pwcrack using the following syntax:
./pwcrack <hash> <num_threads> <password_length>

Alternatively, run in one line:
./pwcrack $(./generate_hash <password> <salt>) <num_threads> <password_length>

Arguments:

password: The password that will be hashed. Must use upper/lowercase letters and numbers only.

salt: A valid SHA-512 salt (any string of 16 or fewer letters/numbers is fine).

hash: The target SHA-512 crypt password hash. Use the hash from generate_hash. Enclose hash in '' if typing/pasting manually.

num_threads: The number of threads to use for the search.

password_length: The maximum length of the password.


How It Works

Argument Validation: The program checks that the correct number of arguments was provided and validates the hash format, thread count, and password length.

Search Space Calculation: The total number of possible passwords is calculated by raising the character set size to the specified password length.

Salt Extraction: The salt is extracted from the provided SHA-512 crypt hash and used when hashing password candidates.

Thread Creation: The search space is divided into separate ranges based on the number of requested threads. Each thread receives its own range and independently generates and hashes password candidates. This process is repeated for each password length less than or equal to the maximum length specified by the user.

Password Generation and Hashing: Each thread generates possible passwords and uses crypt_r() to calculate their SHA-512 crypt hashes. The generated hashes are compared against the target hash.

Thread Synchronization: A shared data structure stores whether the password has been found and the recovered password. A mutex protects access to the shared result so multiple threads cannot modify it simultaneously.

Thread Completion: The main thread uses pthread_join() to wait for all worker threads to finish before displaying the result and terminating.


Testing

The program was tested using passwords generated with a separate hash-generation utility. Tests included:

-Different thread counts (1, 2, 4, 8, and 16).

-Different password lengths.

-Passwords that were successfully recovered.

-Invalid arguments and hash formats.

-Execution-time comparisons between different thread counts.

Execution time is measured using clock_gettime() with CLOCK_MONOTONIC.


Limitations

-The program only supports SHA-512 crypt hashes (identified by the $6$ prefix).

-Passwords must use the predefined character set.

-Execution time depends on the size of the search space, the number of available CPU resources, and the number of threads used.