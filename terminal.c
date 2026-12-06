/* Terminal version. Build: gcc terminal.c bank.c -o bank_terminal */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bank.h"

/* Reads one whole line, so long input never spills into the next prompt.
 * Exits cleanly at end of input. */
static void ask(const char *prompt, char *out, size_t size)
{
    while (1)
    {
        char line[256];
        printf("%s", prompt);
        fflush(stdout);
        if (fgets(line, sizeof(line), stdin) == NULL)
        {
            printf("\nExited\n");
            exit(0);
        }
        size_t length = strcspn(line, "\r\n");
        if (line[length] == '\0' && !feof(stdin))
        {
            int c;
            while ((c = getchar()) != '\n' && c != EOF)
                ;
            printf("Error! Input too long\n");
            continue;
        }
        line[length] = '\0';
        if (length >= size)
        {
            printf("Error! Input too long\n");
            continue;
        }
        if (length == 0)
            continue;
        strcpy(out, line);
        return;
    }
}

static int ask_choice(const char *menu)
{
    char text[16];
    printf("%s", menu);
    ask("> ", text, sizeof(text));
    char *end;
    long value = strtol(text, &end, 10);
    return *end == '\0' && value > 0 && value < 100 ? (int)value : 0;
}

static bool confirm(const char *question)
{
    char answer[8];
    ask(question, answer, sizeof(answer));
    return strcmp(answer, "y") == 0 || strcmp(answer, "Y") == 0;
}

static bool report(const char *error, const char *success)
{
    if (error)
        printf("Error! %s\n", error);
    else
        printf("%s\n", success);
    return error == NULL;
}

static void print_balance(const char *username)
{
    User u;
    char money[32];
    if (get_user(username, &u))
    {
        format_money(u.balance, money);
        printf("Current balance: Rs. %s\n", money);
    }
}

static void history(const char *username)
{
    Transaction *t;
    int count = get_transactions(username, &t);
    if (count < 0)
        printf("Error! Could not read transactions\n");
    else if (count == 0)
        printf("No transactions yet\n");
    else
        printf("\n%-12s %-13s %-12s %-12s %-17s %s\n", "User", "Type", "Amount", "Balance", "Time", "Details");
    for (int i = 0; i < count; i++)
    {
        char a[32], b[32];
        format_money(t[i].amount, a);
        format_money(t[i].balance, b);
        printf("%-12s %-13s %-12s %-12s %-17s %s\n", t[i].user, t[i].type, a, b, t[i].when, t[i].note);
    }
    free(t);
}

static void user_menu(const char *username)
{
    char a[64], b[64], c[64];
    User u;

    while (must_change_password(username))
    {
        printf("\nYou signed in with a temporary password. Choose a new one.\n");
        ask("Temporary password: ", a, sizeof(a));
        ask("New password: ", b, sizeof(b));
        ask("Confirm new password: ", c, sizeof(c));
        if (strcmp(b, c) != 0)
            printf("Passwords don't match\n");
        else
            report(change_password(username, a, b), "Password changed");
    }

    while (get_user(username, &u))
    {
        printf("\n--- Welcome, %s ---\n", username);
        switch (ask_choice("1.Check Balance\n2.Withdraw\n3.Request Deposit\n4.Transfer Money\n5.Transaction History\n"
                           "6.Account Details\n7.Edit Details\n8.Change Password\n9.Close Account\n10.Logout\n"))
        {
        case 1:
            print_balance(username);
            break;
        case 2:
            ask("Enter amount to withdraw: ", a, sizeof(a));
            if (report(withdraw(NULL, username, a), "Withdrawal successful"))
                print_balance(username);
            break;
        case 3:
            ask("Amount you will hand over to a teller: ", a, sizeof(a));
            report(request_deposit(username, a), "Request sent. It counts once a staff member confirms it");
            break;
        case 4:
            ask("Enter recipient's username: ", a, sizeof(a));
            ask("Enter amount to transfer: ", b, sizeof(b));
            ask("Enter your password to confirm: ", c, sizeof(c));
            if (!confirm("Send this transfer? (y/n): "))
                printf("Transfer cancelled\n");
            else if (report(transfer(username, a, b, c), "Transfer successful"))
                print_balance(username);
            break;
        case 5:
            history(username);
            break;
        case 6:
            printf("Username: %s\nName: %s %s\nAge: %d\nAccount type: %s\n",
                   u.username, u.first, u.last, u.age, u.type);
            print_balance(username);
            break;
        case 7:
            ask("First name: ", a, 41);
            ask("Last name: ", b, 41);
            ask("Age: ", c, sizeof(c));
            report(update_profile(username, a, b, c), "Details updated");
            break;
        case 8:
            ask("Current password: ", a, sizeof(a));
            ask("New password: ", b, sizeof(b));
            ask("Confirm new password: ", c, sizeof(c));
            if (strcmp(b, c) != 0)
                printf("Passwords don't match\n");
            else
                report(change_password(username, a, b), "Password changed");
            break;
        case 9:
            print_balance(username);
            printf("This amount will be paid out in cash.\n");
            ask("Enter your password to confirm: ", a, sizeof(a));
            if (confirm("Close your account permanently? (y/n): ") &&
                report(close_account(username, a), "Account closed. Goodbye"))
                return;
            break;
        case 10:
            printf("Logged out\n");
            return;
        default:
            printf("Error! Invalid Input\n");
        }
    }
}

static void admin_menu(const char *staff)
{
    char a[64], b[64];

    while (1)
    {
        char (*pending)[21];
        int waiting = get_pending(&pending);

        printf("\n--- Admin Menu ---\n");
        if (waiting > 0)
            printf("*** %d admin request(s) waiting ***\n", waiting);
        int choice = ask_choice("1.View All Accounts\n2.View All Transactions\n3.Close an Account\n"
                                "4.Add Savings Interest\n5.Admin Requests\n6.Logout\n"
                                "7.Cash Deposit\n8.Cash Withdrawal\n9.Reset Customer Password\n10.Activity Log\n11.Pending Deposits\n");
        if (choice == 1)
        {
            User *u;
            int count = get_accounts(&u);
            printf("\n%-22s %-10s %s\n", "Username", "Type", "Balance");
            for (int i = 0; i < count; i++)
            {
                char money[32];
                format_money(u[i].balance, money);
                printf("%-22s %-10s Rs. %s\n", u[i].username, u[i].type, money);
            }
            free(u);
        }
        else if (choice == 2)
            history(NULL);
        else if (choice == 3)
        {
            ask("Username of the account to close: ", a, sizeof(a));
            if (confirm("Close it permanently? (y/n): "))
                report(admin_close_account(staff, a), "Account closed");
        }
        else if (choice == 4)
        {
            int count;
            if (report(add_interest(staff, &count), "Interest run complete"))
                printf("Interest added to %d savings account(s)\n", count);
        }
        else if (choice == 5)
        {
            if (waiting <= 0)
                printf("No pending requests\n");
            for (int i = 0; i < waiting; i++)
            {
                printf("\nNew admin request - employee ID: %s\n", pending[i]);
                int answer = ask_choice("1.Approve  2.Reject  3.Skip  4.Back\n");
                if (answer == 1)
                    report(review_request(staff, pending[i], true), "Approved");
                else if (answer == 2)
                    report(review_request(staff, pending[i], false), "Rejected");
                else if (answer == 4)
                    break;
            }
        }
        else if (choice == 6)
        {
            free(pending);
            printf("Logged out\n");
            return;
        }
        else if (choice == 7 || choice == 8)
        {
            ask("Customer username: ", a, sizeof(a));
            ask("Amount: ", b, sizeof(b));
            if (confirm("Record this cash transaction? (y/n): "))
                report(choice == 7 ? deposit(staff, a, b) : withdraw(staff, a, b), "Recorded");
        }
        else if (choice == 9)
        {
            char temporary[13];
            ask("Customer username: ", a, sizeof(a));
            if (confirm("Reset this password? Check their identity first (y/n): ") &&
                report(reset_password(staff, a, temporary), "Password reset"))
                printf("Temporary password: %s\n", temporary);
        }
        else if (choice == 10)
        {
            Activity *list;
            int count = get_activity(&list);
            if (count <= 0)
                printf("No staff activity yet\n");
            for (int i = 0; i < count; i++)
                printf("%s  %-12s %-16s %-12s %s\n", list[i].when, list[i].staff, list[i].action,
                       list[i].target, list[i].detail);
            free(list);
        }
        else if (choice == 11)
        {
            DepositRequest *list;
            int count = get_deposit_requests(NULL, &list);
            if (count <= 0)
                printf("No deposits waiting\n");
            for (int i = 0; i < count; i++)
            {
                char money[32];
                format_money(list[i].amount, money);
                printf("\n%s wants to deposit Rs. %s (asked %s)\n", list[i].user, money, list[i].when);
                int answer = ask_choice("1.Confirm cash received  2.Decline  3.Skip  4.Back\n");
                if (answer == 1)
                    report(review_deposit(staff, list[i].id, true), "Deposit confirmed");
                else if (answer == 2)
                    report(review_deposit(staff, list[i].id, false), "Deposit declined");
                else if (answer == 4)
                    break;
            }
            free(list);
        }
        else
            printf("Error! Invalid Input\n");
        free(pending);
    }
}

int main(void)
{
    char key[50], a[64], b[64], c[64], first[41], last[41], age[8];

    ask("Enter the encryption key: ", key, sizeof(key));
    if (!bank_has_data())
    {
        ask("New data. Type the key again to confirm: ", a, sizeof(a));
        if (strcmp(key, a) != 0)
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

    while (1)
    {
        int choice = ask_choice("\n1.Create User Account\n2.Create Admin Account\n3.User Login\n4.Admin Login\n5.Exit\n");
        if (choice == 1)
        {
            int type = ask_choice("Account type:\n1.Current\n2.Savings\n");
            if (type != 1 && type != 2)
            {
                printf("Error! Invalid Input\n");
                continue;
            }
            ask("First name: ", first, sizeof(first));
            ask("Last name: ", last, sizeof(last));
            ask("Age: ", age, sizeof(age));
            ask("Choose a username: ", a, sizeof(a));
            ask("Create a password: ", b, sizeof(b));
            ask("Confirm your password: ", c, sizeof(c));
            if (strcmp(b, c) != 0)
                printf("Passwords don't match\n");
            else
                report(register_user(a, first, last, age, b, type == 1 ? "Current" : "Savings"),
                       "Account created successfully");
        }
        else if (choice == 2)
        {
            bool pending = false;
            ask("Employee ID: ", a, sizeof(a));
            ask("Create a password: ", b, sizeof(b));
            ask("Confirm your password: ", c, sizeof(c));
            if (strcmp(b, c) != 0)
                printf("Passwords don't match\n");
            else if (!(error = register_admin(a, b, &pending)))
                printf(pending ? "Request sent. An admin must approve it\n" : "Admin account created\n");
            else
                printf("Error! %s\n", error);
        }
        else if (choice == 3 || choice == 4)
        {
            ask(choice == 3 ? "Username: " : "Employee ID: ", a, sizeof(a));
            for (int attempt = 0; attempt < MAX_LOGIN_ATTEMPTS; attempt++)
            {
                ask("Password: ", b, sizeof(b));
                error = choice == 3 ? user_login(a, b) : admin_login(a, b);
                if (report(error, "Login Successful"))
                {
                    if (choice == 3)
                        user_menu(a);
                    else
                        admin_menu(a);
                    break;
                }
            }
        }
        else if (choice == 5)
        {
            printf("Exited\n");
            return 0;
        }
        else
            printf("Error! Invalid Input\n");
    }
}
