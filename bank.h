/* Core banking logic shared by the terminal and website versions.
 * Money is stored in paisa (Rs. 1 = 100) so there are no rounding errors.
 * Functions that return "const char *" give NULL on success, or an error message. */
#ifndef BANK_H
#define BANK_H

#include <stdbool.h>

#define MAX_LOGIN_ATTEMPTS 3
#define LOCK_SECONDS 30
#define INTEREST_PERCENT 5
#define MAX_TRANSACTION 100000000000LL /* Rs. 1,000,000,000.00 */
#define MAX_BALANCE 10000000000000LL   /* Rs. 100,000,000,000.00 */

typedef struct
{
    char username[21], first[41], last[41], type[8];
    int age;
    long long balance;
} User;

typedef struct
{
    char user[21], type[13], when[17], note[48];
    long long amount, balance;
} Transaction;

typedef struct
{
    char when[17], staff[21], action[24], target[21], detail[32];
} Activity;

/* A deposit a customer has asked for. It changes no balance until staff confirm it. */
typedef struct
{
    char id[9], user[21], when[17];
    long long amount;
} DepositRequest;

void random_hex(char *out, int bytes); /* out needs bytes * 2 + 1 characters */
void format_money(long long paisa, char *out); /* out needs 32 characters */

bool bank_has_data(void);
const char *bank_open(const char *key);

const char *check_username(const char *username);
const char *register_user(const char *username, const char *first, const char *last,
                          const char *age, const char *password, const char *type);
const char *register_admin(const char *id, const char *password, bool *pending);
const char *user_login(const char *username, const char *password);
const char *admin_login(const char *id, const char *password);

bool get_user(const char *username, User *out);
bool account_exists(const char *username);

/* "staff" is the employee doing the action and is recorded in the activity log.
 * withdraw() may be given NULL when a customer withdraws from their own account. */
const char *deposit(const char *staff, const char *username, const char *amount);
const char *withdraw(const char *staff, const char *username, const char *amount);
const char *request_deposit(const char *username, const char *amount);
const char *cancel_deposit(const char *username, const char *id);
const char *review_deposit(const char *staff, const char *id, bool approve);
int get_deposit_requests(const char *username /* NULL = everyone */, DepositRequest **out);
const char *reset_password(const char *staff, const char *username, char temporary[13]);
bool must_change_password(const char *username);
int get_activity(Activity **out);
const char *transfer(const char *from, const char *to, const char *amount, const char *password);
const char *update_profile(const char *username, const char *first, const char *last, const char *age);
const char *change_password(const char *username, const char *old_password, const char *new_password);
const char *close_account(const char *username, const char *password);
const char *admin_close_account(const char *staff, const char *username);
const char *add_interest(const char *staff, int *count);

/* The list functions allocate *out; free() it afterwards. They return the count, or -1. */
int get_transactions(const char *username /* NULL = everyone */, Transaction **out);
int get_accounts(User **out);
int get_pending(char (**out)[21]);
const char *review_request(const char *staff, const char *id, bool approve);

/* Used only by import_old.c to bring in data from the original project. */
bool parse_money(const char *text, long long *paisa);
const char *import_user(const char *username, const char *first, const char *last, int age,
                        const char *password, const char *type, long long balance);
const char *import_admin(const char *id, const char *password, bool pending);
int import_transactions(const char *const *lines, int count); /* number kept, or -1 */
bool already_imported(void);
void note_import(const char *detail);

#endif
