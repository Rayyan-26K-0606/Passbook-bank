/* One-time import of the records made by the ORIGINAL project.c.
 * Build: gcc import_old.c bank.c -o import_old
 * Run:   ./import_old old_data      (the folder holding the old .txt files)
 * Nothing is written until every old file has been read successfully. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "bank.h"

typedef struct
{
    char (*line)[400];
    int count;
} Old;

/* Reverses the original cipher. Returns the text length, or -1 for a wrong key or damaged line. */
static int decode(const char *hex, const char *key, char *out)
{
    unsigned char b[400];
    size_t digits = strlen(hex);
    int total = (int)(digits / 2), key_length = (int)strlen(key);

    if (digits % 2 != 0 || total < 32 || total > 399)
        return -1;
    for (int i = 0; i < total; i++)
    {
        unsigned int v;
        if (!isxdigit((unsigned char)hex[2 * i]) || !isxdigit((unsigned char)hex[2 * i + 1]) ||
            sscanf(hex + 2 * i, "%2x", &v) != 1)
            return -1;
        b[i] = (unsigned char)v;
    }

    int length = total - 32;
    for (int i = 0; i < 16; i++)
    {
        int end = length + 16 + i;
        int first = (b[i] - (unsigned char)key[i % key_length] + 256) % 256;
        int last = (b[end] - (unsigned char)key[end % key_length] + 256) % 256;
        if (first != last || first < 'a' || first > 'z') /* the original salt is 16 lowercase letters */
            return -1;
    }
    for (int i = 0; i < length; i++)
    {
        int c = (b[16 + i] - (unsigned char)key[(16 + i) % key_length] + 256) % 256;
        if (c < 32 || c == 127)
            return -1;
        out[i] = (char)c;
    }
    out[length] = '\0';
    return length;
}

/* A missing file is fine (nothing was ever saved). An unreadable one stops the import. */
static bool read_old(const char *folder, const char *name, const char *key, Old *old)
{
    char path[512], hex[800], text[400];
    snprintf(path, sizeof(path), "%s/%s", folder, name);
    memset(old, 0, sizeof(*old));

    FILE *fptr = fopen(path, "r");
    if (fptr == NULL)
    {
        printf("  %-20s not found, skipped\n", name);
        return true;
    }
    int capacity = 64;
    old->line = malloc((size_t)capacity * 400);
    while (fgets(hex, sizeof(hex), fptr) != NULL)
    {
        hex[strcspn(hex, "\r\n")] = '\0';
        if (hex[0] == '\0')
            continue;
        if (decode(hex, key, text) < 0)
        {
            printf("  %-20s cannot be read. Wrong old key, or a damaged file\n", name);
            fclose(fptr);
            return false;
        }
        if (old->count == capacity)
        {
            capacity *= 2;
            old->line = realloc(old->line, (size_t)capacity * 400);
        }
        snprintf(old->line[old->count++], 400, "%s", text);
    }
    fclose(fptr);
    printf("  %-20s %d lines read\n", name, old->count);
    return true;
}

static void ask(const char *prompt, char *out, size_t size)
{
    printf("%s", prompt);
    fflush(stdout);
    if (fgets(out, (int)size, stdin) == NULL)
        exit(1);
    out[strcspn(out, "\r\n")] = '\0';
}

int main(int argc, char **argv)
{
    const char *folder = argc > 1 ? argv[1] : "old_data";
    char old_key[64], key[64], again[64];

    printf("Importing from folder: %s\n", folder);
    ask("Enter the OLD encryption key: ", old_key, sizeof(old_key));
    if (old_key[0] == '\0')
    {
        printf("The key cannot be empty\n");
        return 1;
    }
    ask("Enter the NEW encryption key (the website will ask for this): ", key, sizeof(key));
    if (!bank_has_data())
    {
        ask("Type the new key again to confirm: ", again, sizeof(again));
        if (strcmp(key, again) != 0)
        {
            printf("The keys don't match\n");
            return 1;
        }
    }
    const char *error = bank_open(key);
    if (error)
    {
        printf("Error! %s\n", error);
        return 1;
    }
    if (already_imported())
    {
        printf("Old data was already imported here. Importing twice would copy the history twice.\n");
        return 1;
    }

    printf("\nReading old files:\n");
    Old users, admins, waiting, accounts, history;
    if (!read_old(folder, "User_Details.txt", old_key, &users) ||
        !read_old(folder, "Admin_Details.txt", old_key, &admins) ||
        !read_old(folder, "Pending_Admins.txt", old_key, &waiting) ||
        !read_old(folder, "Accounts.txt", old_key, &accounts) ||
        !read_old(folder, "Transactions.txt", old_key, &history))
    {
        printf("\nNothing was imported.\n");
        return 1;
    }

    int customers = 0, staff = 0, requests = 0, skipped = 0;
    printf("\nImporting customers (this takes a moment for each one):\n");
    char (*imported)[21] = calloc((size_t)users.count / 5 + 1, 21);
    char (*seen)[50] = calloc((size_t)users.count / 5 + 1, 50);
    int imported_count = 0, seen_count = 0;

    for (int i = 0; i + 4 < users.count; i += 5)
    {
        const char *name = users.line[i];
        const char *type = "Savings";
        long long balance = 0;
        snprintf(seen[seen_count++], 50, "%s", name);

        for (int a = 0; a + 2 < accounts.count; a += 3)
            if (strcmp(accounts.line[a], name) == 0)
            {
                if (strcmp(accounts.line[a + 1], "Current") == 0)
                    type = "Current";
                if (!parse_money(accounts.line[a + 2], &balance))
                    balance = -1;
            }

        error = import_user(name, users.line[i + 1], users.line[i + 2], atoi(users.line[i + 3]),
                            users.line[i + 4], type, balance);
        if (error)
        {
            printf("  skipped %-20s %s\n", name, error);
            skipped++;
        }
        else
        {
            printf("  imported %s\n", name);
            snprintf(imported[imported_count++], 21, "%s", name);
            customers++;
        }
    }

    printf("\nImporting staff:\n");
    for (int i = 0; i + 1 < admins.count; i += 2)
    {
        error = import_admin(admins.line[i], admins.line[i + 1], false);
        printf("  %s %s %s\n", error ? "skipped " : "imported", admins.line[i], error ? error : "");
        error ? skipped++ : staff++;
    }
    for (int i = 0; i + 1 < waiting.count; i += 2)
    {
        error = import_admin(waiting.line[i], waiting.line[i + 1], true);
        printf("  %s %s (waiting for approval) %s\n", error ? "skipped " : "imported", waiting.line[i],
               error ? error : "");
        error ? skipped++ : requests++;
    }

    /* keep history of imported customers and of accounts closed long ago, but not of skipped customers */
    const char **keep = calloc((size_t)history.count + 1, sizeof(char *));
    int kept = 0;
    for (int i = 0; i < history.count; i++)
    {
        char owner[50];
        snprintf(owner, sizeof(owner), "%.*s", (int)strcspn(history.line[i], "|"), history.line[i]);
        bool was_customer = false, was_imported = false;
        for (int k = 0; k < seen_count; k++)
            was_customer = was_customer || strcmp(seen[k], owner) == 0;
        for (int k = 0; k < imported_count; k++)
            was_imported = was_imported || strcmp(imported[k], owner) == 0;
        if (!was_customer || was_imported)
            keep[kept++] = history.line[i];
    }
    int saved = import_transactions(keep, kept);
    if (saved < 0)
    {
        printf("\nError! Could not save the transaction history.\n");
        return 1;
    }

    char detail[32];
    snprintf(detail, sizeof(detail), "%d customers, %d staff", customers, staff + requests);
    note_import(detail);

    printf("\nDone.\n  Customers imported:     %d\n  Staff imported:         %d (+%d waiting for approval)\n"
           "  Transactions imported:  %d of %d\n  Skipped records:        %d\n",
           customers, staff, requests, saved, history.count, skipped);
    printf("\nCustomers sign in with their OLD password and are asked to choose a new one.\n"
           "Staff keep their old passwords.\n");
    return 0;
}
