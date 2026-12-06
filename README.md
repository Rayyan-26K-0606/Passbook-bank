# Passbook Bank

A banking system written in C, with a website interface and a terminal version.

## Run the website

You need gcc (on Windows, MinGW-w64).

- **Windows:** double-click `run.bat`
- **Linux or macOS:** `./run.sh` (or `sh run.sh`)

Type an encryption key (4 to 49 characters; twice the first time), keep that window
open, and go to <http://localhost:8080>. If the port is busy: `bank_web 8090`.

## Use it from another computer

One computer (the **bank computer**) runs the program and holds all the data. Other computers
only open the website in a browser. They need no installation.

1. On the bank computer, run `run_network.bat` (Windows) or `./run_network.sh` instead of `run.bat`.
2. If Windows asks about the firewall, allow access on **Private networks**.
3. Find the bank computer's address: open Command Prompt, type `ipconfig`, and read
   **IPv4 Address** (for example `192.168.1.20`).
4. On the other computer, on the **same Wi-Fi or router**, open `http://192.168.1.20:8080`
   (use the real address).

Keep the bank computer on and the program window open. Run the program on only one computer.
The connection is not encrypted, so use this only on a network you trust, never over the internet.
If it will not connect, check the firewall and that the Wi-Fi is not a guest network that blocks devices.

## Run the terminal version

    gcc terminal.c bank.c -o bank_terminal

Both versions use the same data files. Run only one of them at a time.

## Bring over records from the original program

Do this once, **before** you first start the website (or on a fresh data folder).

1. Make a folder called `old_data` inside the project folder.
2. Copy your old files into it: `User_Details.txt`, `Admin_Details.txt`, `Pending_Admins.txt`,
   `Accounts.txt` and `Transactions.txt` (any that never existed can be left out).
3. Run `import.bat` (Windows) or `./import.sh` (Linux/macOS).
4. Enter your **old** key, then choose the **new** key (twice). Use that new key for the website from now on.

What happens:
- Customers keep their balances, account types and transaction history.
- Each customer signs in with their old password and must choose a new one straight away.
- Staff and waiting staff requests come across and keep their old passwords.
- Anything that cannot be kept is listed as "skipped". Usernames with characters other than letters,
  numbers and `_` (such as `sam.k`), and names over 40 characters, are skipped; those customers
  can open a new account.
- Nothing is written if an old file cannot be read, and the import refuses to run twice.
- Your old files are never changed. Keep them as a backup.

## First steps for a demo

1. **Staff** tab, **I need staff access**: the first staff account is approved automatically.
2. **Open account**: create two customers, one Savings and one Current.
3. As staff, use **Teller** to deposit cash for a customer.
4. As that customer, press **Deposit**, then confirm it as staff on the **Deposits** page.
5. Withdraw, send money, post interest, and look at the **Activity log**.

Forgotten password: staff choose **Reset password** and hand over the temporary one.
The customer must replace it at the next sign-in.

To sign in as two people at once, use a normal window and a private window.

## Files

| File | What it does |
|---|---|
| `bank.c`, `bank.h` | Banking rules, validation, encrypted file storage |
| `server.c` | Small web server and the requests the website makes |
| `terminal.c` | Menu interface |
| `run_network.bat`, `run_network.sh` | Start the website so other computers can connect |
| `import_old.c` | One-time import of the original program's records |
| `web/` | The website (HTML, CSS, JavaScript, fonts) |

## What changed from the original program

- Amounts such as `nan`, `inf` and `1e40` are rejected. Money is stored as whole paisa.
- A wrong key or damaged file is detected using a checksum on each line.
- End of input exits instead of looping. Long input no longer spills into the next prompt.
- Usernames are limited to letters, numbers and `_`, so `|` cannot break the history.
- Files are rewritten through a temporary file. A transfer saves both balances together.
- Passwords are salted and hashed (SHA-256, repeated), not stored recoverably.
- Passwords must be at least 6 characters. Three wrong tries lock sign-in for 30 seconds.

**Your original `.txt` files do not carry over.** Data from the previous version of this project (`.dat` files) does.

## Staff duties

- Customers withdraw by themselves, instantly.
- A customer **requests** a deposit. Nothing is added until a staff member confirms the cash
  (**Deposits** page). Staff can also record a deposit directly at the **Teller** page.
- Teller work, deposit confirmations, password resets, account closures, interest runs and approvals are logged
  with the employee ID and time.

## Limits (worth knowing for a viva)

- Any staff member can do every staff action; there is no second person approving.
- Run only one program at a time, and post interest only when it is due (nothing stops repeats).

- Withdrawals have no daily limit, and cash is trusted to be counted by the teller.
- It is for learning, not for real money. It runs on one computer, over plain HTTP.
- The file encryption only hides data from casual reading; it is not strong encryption.
- A real bank would use a database, HTTPS and a purpose-built password hash such as Argon2.
- Accounts and transactions are separate files, so a power cut between the two saves
  could leave a balance without its history entry.
