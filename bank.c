#ifdef _WIN32
#define _CRT_RAND_S
#include <windows.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>
#include <errno.h>
#include <time.h>
#include "bank.h"

#define USER_FILE "users.dat"
#define ADMIN_FILE "admins.dat"
#define PENDING_FILE "pending.dat"
#define ACCOUNT_FILE "accounts.dat"
#define TRANSACTION_FILE "transactions.dat"
#define RESET_FILE "resets.dat"     /* users who must choose a new password */
#define ACTIVITY_FILE "activity.dat" /* what staff did */
#define DEPOSIT_FILE "deposits.dat"  /* deposits waiting for staff: id, user, amount, time */
#define DEPOSIT_LINES 4
#define MAX_PENDING_DEPOSITS 5

#define USER_LINES 5    /* username, first, last, age, password hash */
#define ADMIN_LINES 2   /* employee id, password hash */
#define ACCOUNT_LINES 3 /* username, type, balance */

#define LINE_SIZE 160
#define SALT_LEN 16
#define HASH_ROUNDS 20000

static char encryption_key[50];
static const char *FILE_ERROR = "A data file is damaged or could not be written. Nothing was changed";

/* ---------- Random numbers ---------- */

void random_hex(char *out, int bytes)
{
    for (int i = 0; i < bytes; i++)
    {
        unsigned char b = 0;
#ifdef _WIN32
        unsigned int r;
        if (rand_s(&r) != 0)
            exit(1);
        b = (unsigned char)r;
#else
        static FILE *source = NULL;
        if (source == NULL)
            source = fopen("/dev/urandom", "rb");
        if (source == NULL || fread(&b, 1, 1, source) != 1)
            exit(1);
#endif
        sprintf(out + i * 2, "%02x", b);
    }
    out[bytes * 2] = '\0';
}

/* ---------- Password hashing (SHA-256) ---------- */

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256(const unsigned char *data, size_t length, unsigned char digest[32])
{
    static const uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                     0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    unsigned char buffer[256] = {0};

    /* inputs here are always short (salt + password) */
    size_t total = ((length + 8) / 64 + 1) * 64;
    memcpy(buffer, data, length);
    buffer[length] = 0x80;
    uint64_t bits = (uint64_t)length * 8;
    for (int i = 0; i < 8; i++)
        buffer[total - 1 - i] = (unsigned char)(bits >> (8 * i));

    for (size_t block = 0; block < total; block += 64)
    {
        uint32_t w[64], v[8];
        for (int i = 0; i < 16; i++)
            w[i] = (uint32_t)buffer[block + 4 * i] << 24 | (uint32_t)buffer[block + 4 * i + 1] << 16 |
                   (uint32_t)buffer[block + 4 * i + 2] << 8 | (uint32_t)buffer[block + 4 * i + 3];
        for (int i = 16; i < 64; i++)
        {
            uint32_t s0 = ROTR(w[i - 15], 7) ^ ROTR(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = ROTR(w[i - 2], 17) ^ ROTR(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        memcpy(v, h, sizeof(v));
        for (int i = 0; i < 64; i++)
        {
            uint32_t s1 = ROTR(v[4], 6) ^ ROTR(v[4], 11) ^ ROTR(v[4], 25);
            uint32_t t1 = v[7] + s1 + ((v[4] & v[5]) ^ (~v[4] & v[6])) + k[i] + w[i];
            uint32_t s0 = ROTR(v[0], 2) ^ ROTR(v[0], 13) ^ ROTR(v[0], 22);
            uint32_t t2 = s0 + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
            for (int j = 7; j > 0; j--)
                v[j] = v[j - 1];
            v[4] += t1;
            v[0] = t1 + t2;
        }
        for (int i = 0; i < 8; i++)
            h[i] += v[i];
    }
    for (int i = 0; i < 32; i++)
        digest[i] = (unsigned char)(h[i / 4] >> (24 - 8 * (i % 4)));
}

/* Result: "<32 hex salt>$<64 hex hash>" */
static void hash_password(const char *password, const char *salt, char out[100])
{
    unsigned char data[128], digest[32];
    int length = snprintf((char *)data, sizeof(data), "%.32s%.63s", salt, password);
    sha256(data, length, digest);

    for (int round = 1; round < HASH_ROUNDS; round++)
    {
        memcpy(data, digest, 32);
        memcpy(data + 32, salt, 32);
        sha256(data, 64, digest);
    }
    sprintf(out, "%.32s$", salt);
    for (int i = 0; i < 32; i++)
        sprintf(out + 33 + i * 2, "%02x", digest[i]);
}

static void new_password_hash(const char *password, char out[100])
{
    char salt[33];
    random_hex(salt, 16);
    hash_password(password, salt, out);
}

static bool password_matches(const char *password, const char *stored)
{
    if (strlen(stored) != 97 || strlen(password) > 63)
        return false;
    char computed[100];
    hash_password(password, stored, computed);
    return strcmp(computed, stored) == 0;
}

/* ---------- Encrypted files ----------
 * Each line is: salt + text + checksum, shifted by the key, written as hex.
 * The checksum exposes a wrong key or a damaged line.
 * This hides the data from casual reading. It is not strong encryption. */

static uint32_t checksum(const char *text, size_t length)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < length; i++)
        h = (h ^ (unsigned char)text[i]) * 16777619u;
    return h;
}

static void write_file_line(FILE *fptr, const char *text)
{
    char salt[SALT_LEN + 1], plain[SALT_LEN + LINE_SIZE + 9];
    random_hex(salt, SALT_LEN / 2);
    int length = snprintf(plain, sizeof(plain), "%s%s%08x", salt, text,
                          (unsigned)checksum(text, strlen(text)));
    int key_length = strlen(encryption_key);

    for (int i = 0; i < length; i++)
        fprintf(fptr, "%02X", (unsigned char)(plain[i] + encryption_key[i % key_length]));
    fprintf(fptr, "\n");
}

static bool decode_line(const char *hex, char out[LINE_SIZE])
{
    char plain[SALT_LEN + LINE_SIZE + 9];
    size_t digits = strlen(hex);
    size_t total = digits / 2;
    int key_length = strlen(encryption_key);

    if (digits % 2 != 0 || total < SALT_LEN + 8 || total >= sizeof(plain))
        return false;

    for (size_t i = 0; i < total; i++)
    {
        unsigned int value;
        if (!isxdigit((unsigned char)hex[2 * i]) || !isxdigit((unsigned char)hex[2 * i + 1]) ||
            sscanf(hex + 2 * i, "%2x", &value) != 1)
            return false;
        plain[i] = (char)(unsigned char)(value - (unsigned char)encryption_key[i % key_length]);
    }
    plain[total] = '\0';

    size_t length = total - SALT_LEN - 8;
    if (length >= LINE_SIZE)
        return false;

    char expected[9];
    sprintf(expected, "%08x", (unsigned)checksum(plain + SALT_LEN, length));
    if (memcmp(expected, plain + SALT_LEN + length, 8) != 0)
        return false;

    memcpy(out, plain + SALT_LEN, length);
    out[length] = '\0';
    return true;
}

/* A whole file held in memory. */
typedef struct
{
    char (*line)[LINE_SIZE];
    int count, capacity;
} Lines;

static void lines_free(Lines *l)
{
    free(l->line);
    memset(l, 0, sizeof(*l));
}

static void lines_add(Lines *l, const char *text)
{
    if (l->count == l->capacity)
    {
        l->capacity = l->capacity ? l->capacity * 2 : 32;
        l->line = realloc(l->line, (size_t)l->capacity * LINE_SIZE);
        if (l->line == NULL)
            exit(1);
    }
    snprintf(l->line[l->count++], LINE_SIZE, "%s", text);
}

static void lines_remove(Lines *l, int start, int how_many)
{
    memmove(l->line + start, l->line + start + how_many,
            (size_t)(l->count - start - how_many) * LINE_SIZE);
    l->count -= how_many;
}

/* A missing file counts as empty. A damaged file is an error. */
static bool load(const char *filename, int lines_per_record, Lines *l)
{
    memset(l, 0, sizeof(*l));
    FILE *fptr = fopen(filename, "r");
    if (fptr == NULL)
        return errno == ENOENT;

    char hex[600], text[LINE_SIZE];
    bool ok = true;
    while (ok && fgets(hex, sizeof(hex), fptr) != NULL)
    {
        hex[strcspn(hex, "\r\n")] = '\0';
        ok = decode_line(hex, text);
        if (ok)
            lines_add(l, text);
    }
    ok = ok && !ferror(fptr) && l->count % lines_per_record == 0;
    fclose(fptr);
    if (!ok)
        lines_free(l);
    return ok;
}

/* Writes a temporary file first, so the old file survives if anything fails. */
static bool save(const char *filename, const Lines *l)
{
    char temp[64];
    snprintf(temp, sizeof(temp), "%s.tmp", filename);
    FILE *fptr = fopen(temp, "w");
    if (fptr == NULL)
        return false;

    for (int i = 0; i < l->count; i++)
        write_file_line(fptr, l->line[i]);

    bool ok = !ferror(fptr);
    ok = fclose(fptr) == 0 && ok;
    if (ok)
    {
#ifdef _WIN32
        ok = MoveFileExA(temp, filename, MOVEFILE_REPLACE_EXISTING) != 0;
#else
        ok = rename(temp, filename) == 0;
#endif
    }
    if (!ok)
        remove(temp);
    return ok;
}

static int find_record(const Lines *l, int lines_per_record, const char *id)
{
    for (int i = 0; i < l->count; i += lines_per_record)
        if (strcmp(l->line[i], id) == 0)
            return i;
    return -1;
}

static const struct
{
    const char *name;
    int lines;
} FILES[] = {{USER_FILE, USER_LINES}, {ADMIN_FILE, ADMIN_LINES}, {PENDING_FILE, ADMIN_LINES},
             {ACCOUNT_FILE, ACCOUNT_LINES}, {TRANSACTION_FILE, 1},
             {RESET_FILE, 1}, {ACTIVITY_FILE, 1}, {DEPOSIT_FILE, DEPOSIT_LINES}};
#define FILE_COUNT (int)(sizeof(FILES) / sizeof(FILES[0]))

bool bank_has_data(void)
{
    for (int i = 0; i < FILE_COUNT; i++)
    {
        FILE *fptr = fopen(FILES[i].name, "r");
        if (fptr != NULL)
        {
            fclose(fptr);
            return true;
        }
    }
    return false;
}

const char *bank_open(const char *key)
{
    size_t length = strlen(key);
    if (length < 4 || length >= sizeof(encryption_key))
        return "The encryption key must be 4 to 49 characters";
    strcpy(encryption_key, key);

    for (int i = 0; i < FILE_COUNT; i++)
    {
        Lines l;
        if (!load(FILES[i].name, FILES[i].lines, &l))
            return "Wrong key or damaged data file";
        lines_free(&l);
    }
    return NULL;
}

/* ---------- Validation ---------- */

const char *check_username(const char *username)
{
    size_t length = strlen(username);
    if (length < 3 || length > 20)
        return "Use 3 to 20 characters";
    for (size_t i = 0; i < length; i++)
        if (!isalnum((unsigned char)username[i]) && username[i] != '_')
            return "Use only letters, numbers and underscores";
    return NULL;
}

static const char *check_name(const char *name)
{
    size_t length = strlen(name);
    if (length < 1 || length > 40 || name[0] == ' ')
        return "Names must be 1 to 40 characters";
    for (size_t i = 0; i < length; i++)
        if ((unsigned char)name[i] < 32 || name[i] == '|' || name[i] == 127)
            return "Names cannot contain | or control characters";
    return NULL;
}

static const char *check_password(const char *password)
{
    size_t length = strlen(password);
    if (length < 6 || length > 63)
        return "Passwords must be 6 to 63 characters";
    return NULL;
}

static const char *check_age(const char *text, int *age)
{
    char *end;
    long value = strtol(text, &end, 10);
    if (end == text || *end != '\0' || value < 0 || value > 130)
        return "Enter a valid age";
    if (value < 18)
        return "You must be at least 18 to hold an account";
    *age = (int)value;
    return NULL;
}

/* Accepts digits with up to two decimals. Rejects nan, inf, 1e40, negatives. */
static bool parse_paisa(const char *text, long long *out)
{
    long long rupees = 0;
    int paisa = 0, digits = 0;

    while (isdigit((unsigned char)*text))
    {
        if (++digits > 12)
            return false;
        rupees = rupees * 10 + (*text++ - '0');
    }
    if (digits == 0)
        return false;
    if (*text == '.')
    {
        text++;
        if (!isdigit((unsigned char)*text))
            return false;
        paisa = (*text++ - '0') * 10;
        if (isdigit((unsigned char)*text))
            paisa += *text++ - '0';
    }
    if (*text != '\0')
        return false;
    *out = rupees * 100 + paisa;
    return true;
}

static const char *check_amount(const char *text, long long *paisa)
{
    if (!parse_paisa(text, paisa))
        return "Enter an amount such as 500 or 249.50";
    if (*paisa <= 0)
        return "Amount must be greater than 0";
    if (*paisa > MAX_TRANSACTION)
        return "The most you can move at once is Rs. 1,000,000,000";
    return NULL;
}

void format_money(long long paisa, char *out)
{
    sprintf(out, "%lld.%02lld", paisa / 100, paisa % 100);
}

/* ---------- Login attempt limit ---------- */

static struct
{
    char who[24];
    int failures;
    time_t locked_until;
} locks[64];

/* kind is 'u' for users and 'a' for admins */
static const char *verify_password(char kind, const char *id, const char *password)
{
    if (check_username(id) != NULL)
        return "Incorrect username or password";

    char who[24];
    snprintf(who, sizeof(who), "%c:%s", kind, id);

    Lines l;
    int per = kind == 'u' ? USER_LINES : ADMIN_LINES;
    if (!load(kind == 'u' ? USER_FILE : ADMIN_FILE, per, &l))
        return FILE_ERROR;
    int at = find_record(&l, per, id);
    if (at < 0)
    {
        lines_free(&l);
        return "Incorrect username or password";
    }

    int slot = -1, empty = 0;
    for (int i = 0; i < 64; i++)
    {
        if (strcmp(locks[i].who, who) == 0)
            slot = i;
        else if (locks[i].who[0] == '\0')
            empty = i;
    }
    if (slot < 0)
    {
        slot = empty;
        memset(&locks[slot], 0, sizeof(locks[slot]));
        strcpy(locks[slot].who, who);
    }

    if (time(NULL) < locks[slot].locked_until)
    {
        lines_free(&l);
        return "Too many wrong attempts. Wait 30 seconds and try again";
    }

    bool ok = password_matches(password, l.line[at + per - 1]);
    lines_free(&l);

    if (ok)
    {
        locks[slot].failures = 0;
        return NULL;
    }
    if (++locks[slot].failures >= MAX_LOGIN_ATTEMPTS)
    {
        locks[slot].failures = 0;
        locks[slot].locked_until = time(NULL) + LOCK_SECONDS;
        return "Too many wrong attempts. Wait 30 seconds and try again";
    }
    return "Incorrect username or password";
}

const char *user_login(const char *username, const char *password)
{
    return verify_password('u', username, password);
}

const char *admin_login(const char *id, const char *password)
{
    return verify_password('a', id, password);
}

/* ---------- Activity log ---------- */

/* Saved as: time|staff|action|target|detail */
static bool log_activity(const char *staff, const char *action, const char *target, const char *detail)
{
    Lines l;
    if (!load(ACTIVITY_FILE, 1, &l))
        return false;
    char record[LINE_SIZE], when[20];
    time_t now = time(NULL);
    strftime(when, sizeof(when), "%Y-%m-%d %H:%M", localtime(&now));
    snprintf(record, sizeof(record), "%s|%s|%s|%s|%s", when, staff, action, target, detail);
    lines_add(&l, record);
    bool ok = save(ACTIVITY_FILE, &l);
    lines_free(&l);
    return ok;
}

static const char *LOG_ERROR = "Done, but the activity log could not be written";

int get_activity(Activity **out)
{
    Lines l;
    *out = NULL;
    if (!load(ACTIVITY_FILE, 1, &l))
        return -1;
    *out = calloc((size_t)l.count + 1, sizeof(Activity));
    if (*out == NULL)
        exit(1);
    int count = 0;
    for (int i = 0; i < l.count; i++)
    {
        Activity *a = &(*out)[count];
        if (sscanf(l.line[i], "%16[^|]|%20[^|]|%23[^|]|%20[^|]|%31[^\n]",
                   a->when, a->staff, a->action, a->target, a->detail) == 5)
            count++;
    }
    lines_free(&l);
    return count;
}

/* ---------- Forced password changes ---------- */

bool must_change_password(const char *username)
{
    Lines l;
    if (!load(RESET_FILE, 1, &l))
        return true;
    bool found = find_record(&l, 1, username) >= 0;
    lines_free(&l);
    return found;
}

static bool set_must_change(const char *username, bool needed)
{
    Lines l;
    if (!load(RESET_FILE, 1, &l))
        return false;
    int at = find_record(&l, 1, username);
    bool ok = true;
    if (needed != (at >= 0))
    {
        if (needed)
            lines_add(&l, username);
        else
            lines_remove(&l, at, 1);
        ok = save(RESET_FILE, &l);
    }
    lines_free(&l);
    return ok;
}

/* ---------- Transactions ---------- */

/* Saved as: username|type|amount|balance|time|note */
static void add_transaction(Lines *log, const char *username, const char *type,
                            long long amount, long long balance, const char *note)
{
    char record[LINE_SIZE], when[20], a[32], b[32];
    time_t now = time(NULL);
    strftime(when, sizeof(when), "%Y-%m-%d %H:%M", localtime(&now));
    format_money(amount, a);
    format_money(balance, b);
    snprintf(record, sizeof(record), "%s|%s|%s|%s|%s|%s", username, type, a, b, when, note);
    lines_add(log, record);
}

static bool parse_transaction(const char *line, Transaction *t)
{
    char amount[32], balance[32];
    return sscanf(line, "%20[^|]|%12[^|]|%31[^|]|%31[^|]|%16[^|]|%47[^\n]",
                  t->user, t->type, amount, balance, t->when, t->note) == 6 &&
           parse_paisa(amount, &t->amount) && parse_paisa(balance, &t->balance);
}

int get_transactions(const char *username, Transaction **out)
{
    Lines l;
    *out = NULL;
    if (!load(TRANSACTION_FILE, 1, &l))
        return -1;

    *out = malloc(sizeof(Transaction) * (size_t)(l.count + 1));
    if (*out == NULL)
        exit(1);
    int count = 0;
    for (int i = 0; i < l.count; i++)
    {
        Transaction t;
        if (parse_transaction(l.line[i], &t) && (username == NULL || strcmp(t.user, username) == 0))
            (*out)[count++] = t;
    }
    lines_free(&l);
    return count;
}

/* ---------- Registration ---------- */

static bool username_taken(const char *username)
{
    Lines users;
    if (!load(USER_FILE, USER_LINES, &users))
        return true;
    bool taken = find_record(&users, USER_LINES, username) >= 0;
    lines_free(&users);

    /* closed accounts keep their history, so their names are not reused */
    Transaction *t;
    int count = get_transactions(username, &t);
    free(t);
    return taken || count != 0;
}

bool account_exists(const char *username)
{
    User u;
    return get_user(username, &u);
}

const char *register_user(const char *username, const char *first, const char *last,
                          const char *age_text, const char *password, const char *type)
{
    const char *error;
    int age;

    if ((error = check_name(first)) || (error = check_name(last)) ||
        (error = check_age(age_text, &age)) || (error = check_username(username)) ||
        (error = check_password(password)))
        return error;
    if (strcmp(type, "Current") != 0 && strcmp(type, "Savings") != 0)
        return "Choose a Current or Savings account";
    if (username_taken(username))
        return "That username is already taken";

    Lines users, accounts;
    if (!load(USER_FILE, USER_LINES, &users))
        return FILE_ERROR;
    if (!load(ACCOUNT_FILE, ACCOUNT_LINES, &accounts))
    {
        lines_free(&users);
        return FILE_ERROR;
    }

    char text[100];
    lines_add(&users, username);
    lines_add(&users, first);
    lines_add(&users, last);
    sprintf(text, "%d", age);
    lines_add(&users, text);
    new_password_hash(password, text);
    lines_add(&users, text);

    lines_add(&accounts, username);
    lines_add(&accounts, type);
    lines_add(&accounts, "0.00");

    bool ok = save(ACCOUNT_FILE, &accounts) && save(USER_FILE, &users);
    lines_free(&users);
    lines_free(&accounts);
    return ok ? NULL : FILE_ERROR;
}

/* The first admin is approved automatically. Later ones wait for approval. */
const char *register_admin(const char *id, const char *password, bool *pending)
{
    const char *error;
    if ((error = check_username(id)) || (error = check_password(password)))
        return error;

    Lines admins, waiting;
    if (!load(ADMIN_FILE, ADMIN_LINES, &admins))
        return FILE_ERROR;
    if (!load(PENDING_FILE, ADMIN_LINES, &waiting))
    {
        lines_free(&admins);
        return FILE_ERROR;
    }

    if (find_record(&admins, ADMIN_LINES, id) >= 0 || find_record(&waiting, ADMIN_LINES, id) >= 0)
        error = "That employee ID is already registered or waiting for approval";
    else
    {
        char hash[100];
        *pending = admins.count > 0;
        Lines *target = *pending ? &waiting : &admins;
        new_password_hash(password, hash);
        lines_add(target, id);
        lines_add(target, hash);
        if (!save(*pending ? PENDING_FILE : ADMIN_FILE, target))
            error = FILE_ERROR;
    }
    lines_free(&admins);
    lines_free(&waiting);
    return error;
}

/* ---------- Accounts ---------- */

int get_accounts(User **out)
{
    Lines accounts, users;
    *out = NULL;
    if (!load(ACCOUNT_FILE, ACCOUNT_LINES, &accounts))
        return -1;
    if (!load(USER_FILE, USER_LINES, &users))
    {
        lines_free(&accounts);
        return -1;
    }

    int count = 0;
    *out = calloc((size_t)(accounts.count / ACCOUNT_LINES + 1), sizeof(User));
    if (*out == NULL)
        exit(1);
    for (int i = 0; i < accounts.count; i += ACCOUNT_LINES)
    {
        int at = find_record(&users, USER_LINES, accounts.line[i]);
        if (at < 0)
            continue;
        User *u = &(*out)[count++];
        snprintf(u->username, sizeof(u->username), "%s", accounts.line[i]);
        snprintf(u->type, sizeof(u->type), "%s", accounts.line[i + 1]);
        parse_paisa(accounts.line[i + 2], &u->balance);
        snprintf(u->first, sizeof(u->first), "%s", users.line[at + 1]);
        snprintf(u->last, sizeof(u->last), "%s", users.line[at + 2]);
        u->age = atoi(users.line[at + 3]);
    }
    lines_free(&accounts);
    lines_free(&users);
    return count;
}

bool get_user(const char *username, User *out)
{
    User *all;
    int count = get_accounts(&all);
    bool found = false;
    for (int i = 0; i < count && !found; i++)
        if (strcmp(all[i].username, username) == 0)
        {
            *out = all[i];
            found = true;
        }
    free(all);
    return found;
}

/* Moves money. "from" or "to" may be NULL for cash deposits and withdrawals.
 * Both balances are saved in one write, so a transfer cannot half-happen. */
static const char *move_money(const char *from, const char *to, long long amount)
{
    Lines accounts, log;
    const char *error = NULL;
    if (!load(ACCOUNT_FILE, ACCOUNT_LINES, &accounts))
        return FILE_ERROR;
    if (!load(TRANSACTION_FILE, 1, &log))
    {
        lines_free(&accounts);
        return FILE_ERROR;
    }

    int a = from ? find_record(&accounts, ACCOUNT_LINES, from) : -1;
    int b = to ? find_record(&accounts, ACCOUNT_LINES, to) : -1;
    long long from_balance = 0, to_balance = 0;

    if (from && (a < 0 || !parse_paisa(accounts.line[a + 2], &from_balance)))
        error = "Account not found";
    else if (to && (b < 0 || !parse_paisa(accounts.line[b + 2], &to_balance)))
        error = "Recipient account not found";
    else if (from && amount > from_balance)
        error = "Insufficient funds";
    else if (to && to_balance + amount > MAX_BALANCE)
        error = "This would exceed the maximum account balance";
    else
    {
        char note[48];
        if (from)
        {
            from_balance -= amount;
            format_money(from_balance, accounts.line[a + 2]);
            snprintf(note, sizeof(note), to ? "Transfer to %s" : "Cash withdrawal", to);
            add_transaction(&log, from, to ? "TRANSFER_OUT" : "WITHDRAW", amount, from_balance, note);
        }
        if (to)
        {
            to_balance += amount;
            format_money(to_balance, accounts.line[b + 2]);
            snprintf(note, sizeof(note), from ? "Transfer from %s" : "Cash deposit", from);
            add_transaction(&log, to, from ? "TRANSFER_IN" : "DEPOSIT", amount, to_balance, note);
        }
        if (!save(ACCOUNT_FILE, &accounts) || !save(TRANSACTION_FILE, &log))
            error = FILE_ERROR;
    }
    lines_free(&accounts);
    lines_free(&log);
    return error;
}

/* Cash handled at the counter by a staff member. */
static const char *teller(const char *staff, const char *username, const char *amount_text, bool adding)
{
    long long amount;
    const char *error = check_amount(amount_text, &amount);
    if (error)
        return error;
    if (!account_exists(username))
        return "Account not found";
    if ((error = adding ? move_money(NULL, username, amount) : move_money(username, NULL, amount)))
        return error;

    if (staff == NULL) /* a customer withdrawing from their own account */
        return NULL;

    char money[32], detail[40];
    format_money(amount, money);
    snprintf(detail, sizeof(detail), "Rs. %s", money);
    return log_activity(staff, adding ? "Cash deposit" : "Cash withdrawal", username, detail) ? NULL : LOG_ERROR;
}

/* ---------- Deposit requests ---------- */

const char *request_deposit(const char *username, const char *amount_text)
{
    long long amount;
    const char *error = check_amount(amount_text, &amount);
    if (error)
        return error;
    if (!account_exists(username))
        return "Account not found";

    Lines l;
    if (!load(DEPOSIT_FILE, DEPOSIT_LINES, &l))
        return FILE_ERROR;

    int mine = 0;
    for (int i = 0; i < l.count; i += DEPOSIT_LINES)
        if (strcmp(l.line[i + 1], username) == 0)
            mine++;
    if (mine >= MAX_PENDING_DEPOSITS)
        error = "You already have 5 deposits waiting. Cancel one or wait for staff";
    else
    {
        char id[9], money[32], when[20];
        time_t now = time(NULL);
        random_hex(id, 4);
        format_money(amount, money);
        strftime(when, sizeof(when), "%Y-%m-%d %H:%M", localtime(&now));
        lines_add(&l, id);
        lines_add(&l, username);
        lines_add(&l, money);
        lines_add(&l, when);
        if (!save(DEPOSIT_FILE, &l))
            error = FILE_ERROR;
    }
    lines_free(&l);
    return error;
}

const char *cancel_deposit(const char *username, const char *id)
{
    Lines l;
    const char *error = NULL;
    if (!load(DEPOSIT_FILE, DEPOSIT_LINES, &l))
        return FILE_ERROR;
    int at = find_record(&l, DEPOSIT_LINES, id);
    if (at < 0 || strcmp(l.line[at + 1], username) != 0)
        error = "That request no longer exists";
    else
    {
        lines_remove(&l, at, DEPOSIT_LINES);
        if (!save(DEPOSIT_FILE, &l))
            error = FILE_ERROR;
    }
    lines_free(&l);
    return error;
}

int get_deposit_requests(const char *username, DepositRequest **out)
{
    Lines l;
    *out = NULL;
    if (!load(DEPOSIT_FILE, DEPOSIT_LINES, &l))
        return -1;
    *out = calloc((size_t)(l.count / DEPOSIT_LINES) + 1, sizeof(DepositRequest));
    if (*out == NULL)
        exit(1);
    int count = 0;
    for (int i = 0; i < l.count; i += DEPOSIT_LINES)
    {
        if (username != NULL && strcmp(l.line[i + 1], username) != 0)
            continue;
        DepositRequest *r = &(*out)[count];
        snprintf(r->id, sizeof(r->id), "%s", l.line[i]);
        snprintf(r->user, sizeof(r->user), "%s", l.line[i + 1]);
        snprintf(r->when, sizeof(r->when), "%s", l.line[i + 3]);
        if (parse_paisa(l.line[i + 2], &r->amount))
            count++;
    }
    lines_free(&l);
    return count;
}

/* The request is removed before any money moves, so a repeated click can never pay twice.
 * If the money cannot be added, the request is put back. */
const char *review_deposit(const char *staff, const char *id, bool approve)
{
    Lines l;
    if (!load(DEPOSIT_FILE, DEPOSIT_LINES, &l))
        return FILE_ERROR;
    int at = find_record(&l, DEPOSIT_LINES, id);
    if (at < 0)
    {
        lines_free(&l);
        return "That request no longer exists";
    }

    char user[21], amount_text[32], when[20];
    long long amount = 0;
    snprintf(user, sizeof(user), "%s", l.line[at + 1]);
    snprintf(amount_text, sizeof(amount_text), "%s", l.line[at + 2]);
    snprintf(when, sizeof(when), "%s", l.line[at + 3]);
    parse_paisa(amount_text, &amount);

    lines_remove(&l, at, DEPOSIT_LINES);
    bool saved = save(DEPOSIT_FILE, &l);
    lines_free(&l);
    if (!saved)
        return FILE_ERROR;

    const char *error = NULL;
    if (approve)
    {
        if (!account_exists(user))
            error = "That account is closed, so the request was removed";
        else
            error = move_money(NULL, user, amount);

        if (error && account_exists(user))
        {
            Lines back;
            if (load(DEPOSIT_FILE, DEPOSIT_LINES, &back))
            {
                lines_add(&back, id);
                lines_add(&back, user);
                lines_add(&back, amount_text);
                lines_add(&back, when);
                save(DEPOSIT_FILE, &back);
                lines_free(&back);
            }
        }
    }
    if (error)
        return error;

    char detail[48];
    snprintf(detail, sizeof(detail), "Rs. %s", amount_text);
    return log_activity(staff, approve ? "Confirmed deposit" : "Declined deposit", user, detail) ? NULL : LOG_ERROR;
}

const char *deposit(const char *staff, const char *username, const char *amount)
{
    return teller(staff, username, amount, true);
}

const char *withdraw(const char *staff, const char *username, const char *amount)
{
    return teller(staff, username, amount, false);
}

const char *transfer(const char *from, const char *to, const char *amount_text, const char *password)
{
    long long amount;
    const char *error;

    if (strcmp(from, to) == 0)
        return "You cannot transfer money to yourself";
    if (!account_exists(to))
        return "Recipient account not found";
    if ((error = check_amount(amount_text, &amount)))
        return error;
    if ((error = verify_password('u', from, password)))
        return strncmp(error, "Incorrect", 9) == 0 ? "Incorrect password" : error;
    return move_money(from, to, amount);
}

const char *update_profile(const char *username, const char *first, const char *last,
                           const char *age_text)
{
    const char *error;
    int age;
    if ((error = check_name(first)) || (error = check_name(last)) ||
        (error = check_age(age_text, &age)))
        return error;

    Lines users;
    if (!load(USER_FILE, USER_LINES, &users))
        return FILE_ERROR;
    int at = find_record(&users, USER_LINES, username);
    if (at < 0)
        error = "Account not found";
    else
    {
        snprintf(users.line[at + 1], LINE_SIZE, "%s", first);
        snprintf(users.line[at + 2], LINE_SIZE, "%s", last);
        snprintf(users.line[at + 3], LINE_SIZE, "%d", age);
        if (!save(USER_FILE, &users))
            error = FILE_ERROR;
    }
    lines_free(&users);
    return error;
}

const char *change_password(const char *username, const char *old_password, const char *new_password)
{
    const char *error;
    if ((error = verify_password('u', username, old_password)))
        return strncmp(error, "Incorrect", 9) == 0 ? "Your current password is incorrect" : error;
    if ((error = check_password(new_password)))
        return error;
    if (strcmp(old_password, new_password) == 0)
        return "Choose a password different from the current one";

    Lines users;
    if (!load(USER_FILE, USER_LINES, &users))
        return FILE_ERROR;
    int at = find_record(&users, USER_LINES, username);
    if (at < 0)
        error = "Account not found";
    else
    {
        new_password_hash(new_password, users.line[at + 4]);
        if (!save(USER_FILE, &users) || !set_must_change(username, false))
            error = FILE_ERROR;
    }
    lines_free(&users);
    return error;
}

static const char *delete_account(const char *username)
{
    Lines users, accounts, log;
    const char *error = NULL;
    bool ok_u = load(USER_FILE, USER_LINES, &users);
    bool ok_a = load(ACCOUNT_FILE, ACCOUNT_LINES, &accounts);
    bool ok_t = load(TRANSACTION_FILE, 1, &log);

    if (!ok_u || !ok_a || !ok_t)
        error = FILE_ERROR;
    else
    {
        int u = find_record(&users, USER_LINES, username);
        int a = find_record(&accounts, ACCOUNT_LINES, username);
        long long balance = 0;
        if (u < 0 || a < 0)
            error = "Account not found";
        else
        {
            parse_paisa(accounts.line[a + 2], &balance);
            add_transaction(&log, username, "CLOSED", balance, 0, "Account closed");
            lines_remove(&users, u, USER_LINES);
            lines_remove(&accounts, a, ACCOUNT_LINES);
            if (!save(TRANSACTION_FILE, &log) || !save(USER_FILE, &users) ||
                !save(ACCOUNT_FILE, &accounts) || !set_must_change(username, false))
                error = FILE_ERROR;
        }
    }
    lines_free(&users);
    lines_free(&accounts);
    lines_free(&log);
    return error;
}

const char *close_account(const char *username, const char *password)
{
    const char *error = verify_password('u', username, password);
    if (error)
        return strncmp(error, "Incorrect", 9) == 0 ? "Incorrect password" : error;
    return delete_account(username);
}

const char *admin_close_account(const char *staff, const char *username)
{
    User u;
    if (!get_user(username, &u))
        return "Account not found";
    const char *error = delete_account(username);
    if (error)
        return error;

    char money[32], detail[64];
    format_money(u.balance, money);
    snprintf(detail, sizeof(detail), "Paid out Rs. %s", money);
    return log_activity(staff, "Closed account", username, detail) ? NULL : LOG_ERROR;
}

/* Gives a one-time password. The customer must replace it at the next sign-in. */
const char *reset_password(const char *staff, const char *username, char temporary[13])
{
    Lines users;
    const char *error = NULL;
    if (!load(USER_FILE, USER_LINES, &users))
        return FILE_ERROR;
    int at = find_record(&users, USER_LINES, username);
    if (at < 0)
        error = "Account not found";
    else
    {
        random_hex(temporary, 5);
        new_password_hash(temporary, users.line[at + 4]);
        /* flag first: the new password must never work without it */
        if (!set_must_change(username, true) || !save(USER_FILE, &users))
            error = FILE_ERROR;
    }
    lines_free(&users);
    if (error)
        return error;

    /* lift any sign-in lock so the customer can use the new password now */
    char who[24];
    snprintf(who, sizeof(who), "u:%s", username);
    for (int i = 0; i < 64; i++)
        if (strcmp(locks[i].who, who) == 0)
            memset(&locks[i], 0, sizeof(locks[i]));

    return log_activity(staff, "Reset password", username, "Temporary password issued") ? NULL : LOG_ERROR;
}

const char *add_interest(const char *staff, int *count)
{
    Lines accounts, log;
    const char *error = NULL;
    *count = 0;
    if (!load(ACCOUNT_FILE, ACCOUNT_LINES, &accounts))
        return FILE_ERROR;
    if (!load(TRANSACTION_FILE, 1, &log))
    {
        lines_free(&accounts);
        return FILE_ERROR;
    }

    for (int i = 0; i < accounts.count; i += ACCOUNT_LINES)
    {
        long long balance;
        if (strcmp(accounts.line[i + 1], "Savings") != 0 ||
            !parse_paisa(accounts.line[i + 2], &balance))
            continue;
        long long interest = (balance * INTEREST_PERCENT + 50) / 100;
        if (interest <= 0 || balance + interest > MAX_BALANCE)
            continue;
        balance += interest;
        format_money(balance, accounts.line[i + 2]);
        add_transaction(&log, accounts.line[i], "INTEREST", interest, balance, "Savings interest");
        (*count)++;
    }
    if (*count > 0 && (!save(ACCOUNT_FILE, &accounts) || !save(TRANSACTION_FILE, &log)))
        error = FILE_ERROR;
    lines_free(&accounts);
    lines_free(&log);
    if (!error && *count > 0)
    {
        char detail[32];
        snprintf(detail, sizeof(detail), "%d savings account(s)", *count);
        if (!log_activity(staff, "Posted interest", "-", detail))
            error = LOG_ERROR;
    }
    return error;
}

/* ---------- Admin requests ---------- */

int get_pending(char (**out)[21])
{
    Lines l;
    *out = NULL;
    if (!load(PENDING_FILE, ADMIN_LINES, &l))
        return -1;
    int count = l.count / ADMIN_LINES;
    *out = calloc((size_t)count + 1, 21);
    if (*out == NULL)
        exit(1);
    for (int i = 0; i < count; i++)
        snprintf((*out)[i], 21, "%s", l.line[i * ADMIN_LINES]);
    lines_free(&l);
    return count;
}

const char *review_request(const char *staff, const char *id, bool approve)
{
    Lines admins, waiting;
    const char *error = NULL;
    if (!load(ADMIN_FILE, ADMIN_LINES, &admins))
        return FILE_ERROR;
    if (!load(PENDING_FILE, ADMIN_LINES, &waiting))
    {
        lines_free(&admins);
        return FILE_ERROR;
    }

    int at = find_record(&waiting, ADMIN_LINES, id);
    if (at < 0)
        error = "That request no longer exists";
    else
    {
        if (approve)
        {
            lines_add(&admins, waiting.line[at]);
            lines_add(&admins, waiting.line[at + 1]);
            if (!save(ADMIN_FILE, &admins))
                error = FILE_ERROR;
        }
        if (!error)
        {
            lines_remove(&waiting, at, ADMIN_LINES);
            if (!save(PENDING_FILE, &waiting))
                error = FILE_ERROR;
        }
    }
    lines_free(&admins);
    lines_free(&waiting);
    if (!error && !log_activity(staff, approve ? "Approved staff" : "Rejected staff", id, "-"))
        error = LOG_ERROR;
    return error;
}

/* ---------- Importing the original project's data ---------- */

bool parse_money(const char *text, long long *paisa)
{
    return parse_paisa(text, paisa);
}

bool already_imported(void)
{
    Activity *list;
    int count = get_activity(&list);
    bool found = false;
    for (int i = 0; i < count && !found; i++)
        found = strcmp(list[i].action, "Imported data") == 0;
    free(list);
    return found;
}

void note_import(const char *detail)
{
    log_activity("import", "Imported data", "-", detail);
}

/* Old passwords may be shorter than the new rules allow, so they are accepted as they are
 * and the customer must choose a new one at the first sign-in. */
const char *import_user(const char *username, const char *first, const char *last, int age,
                        const char *password, const char *type, long long balance)
{
    const char *error;
    if ((error = check_username(username)) || (error = check_name(first)) || (error = check_name(last)))
        return error;
    if (age < 18 || age > 130)
        return "Age is outside 18 to 130";
    if (strlen(password) < 1 || strlen(password) > 63)
        return "Password cannot be imported";
    if (strcmp(type, "Current") != 0 && strcmp(type, "Savings") != 0)
        return "Unknown account type";
    if (balance < 0 || balance > MAX_BALANCE)
        return "Balance is out of range";
    if (username_taken(username))
        return "That username already exists";

    Lines users, accounts;
    if (!load(USER_FILE, USER_LINES, &users))
        return FILE_ERROR;
    if (!load(ACCOUNT_FILE, ACCOUNT_LINES, &accounts))
    {
        lines_free(&users);
        return FILE_ERROR;
    }

    char text[100];
    lines_add(&users, username);
    lines_add(&users, first);
    lines_add(&users, last);
    sprintf(text, "%d", age);
    lines_add(&users, text);
    new_password_hash(password, text);
    lines_add(&users, text);
    lines_add(&accounts, username);
    lines_add(&accounts, type);
    format_money(balance, text);
    lines_add(&accounts, text);

    bool ok = save(ACCOUNT_FILE, &accounts) && save(USER_FILE, &users) && set_must_change(username, true);
    lines_free(&users);
    lines_free(&accounts);
    return ok ? NULL : FILE_ERROR;
}

const char *import_admin(const char *id, const char *password, bool pending)
{
    const char *error = check_username(id);
    if (error)
        return error;
    if (strlen(password) < 1 || strlen(password) > 63)
        return "Password cannot be imported";

    Lines admins, waiting;
    if (!load(ADMIN_FILE, ADMIN_LINES, &admins))
        return FILE_ERROR;
    if (!load(PENDING_FILE, ADMIN_LINES, &waiting))
    {
        lines_free(&admins);
        return FILE_ERROR;
    }
    if (find_record(&admins, ADMIN_LINES, id) >= 0 || find_record(&waiting, ADMIN_LINES, id) >= 0)
        error = "That employee ID already exists";
    else
    {
        char hash[100];
        Lines *target = pending ? &waiting : &admins;
        new_password_hash(password, hash);
        lines_add(target, id);
        lines_add(target, hash);
        if (!save(pending ? PENDING_FILE : ADMIN_FILE, target))
            error = FILE_ERROR;
    }
    lines_free(&admins);
    lines_free(&waiting);
    return error;
}

int import_transactions(const char *const *lines, int count)
{
    static const char *types[] = {"DEPOSIT", "WITHDRAW", "TRANSFER_OUT", "TRANSFER_IN", "INTEREST", "CLOSED"};
    Lines log;
    if (!load(TRANSACTION_FILE, 1, &log))
        return -1;

    int kept = 0;
    for (int i = 0; i < count; i++)
    {
        Transaction t;
        bool known = false;
        if (!parse_transaction(lines[i], &t) || check_username(t.user) != NULL)
            continue;
        for (size_t k = 0; k < sizeof(types) / sizeof(types[0]); k++)
            known = known || strcmp(t.type, types[k]) == 0;
        if (!known)
            continue;

        char record[200], a[32], b[32];
        format_money(t.amount, a);
        format_money(t.balance, b);
        snprintf(record, sizeof(record), "%s|%s|%s|%s|%s|%s", t.user, t.type, a, b, t.when, t.note);
        lines_add(&log, record);
        kept++;
    }
    bool ok = kept == 0 || save(TRANSACTION_FILE, &log);
    lines_free(&log);
    return ok ? kept : -1;
}
