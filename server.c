/* Website version: a small local web server around bank.c.
 * Linux/macOS: gcc server.c bank.c -o bank_web
 * Windows:     gcc server.c bank.c -o bank_web.exe -lws2_32
 * It listens only on this computer (127.0.0.1), unless started with the word "network". */
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET socket_t;
#define close_socket closesocket
#else
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <signal.h>
typedef int socket_t;
#define INVALID_SOCKET (-1)
#define close_socket close
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <ctype.h>
#include <time.h>
#include "bank.h"

#define DEFAULT_PORT 8080
#define MAX_CLIENTS 32
#define REQUEST_SIZE 8192
#define MAX_SESSIONS 32
#define SESSION_SECONDS (15 * 60)

static int port = DEFAULT_PORT;
static bool network_mode = false; /* also accept other computers on the same network */

/* ---------- Growing text buffer, used to build JSON ---------- */

typedef struct
{
    char *data;
    size_t length, capacity;
} Text;

static void add(Text *t, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    int needed = vsnprintf(NULL, 0, format, args);
    va_end(args);

    if (t->length + needed + 1 > t->capacity)
    {
        t->capacity = (t->length + needed + 1) * 2;
        t->data = realloc(t->data, t->capacity);
        if (t->data == NULL)
            exit(1);
    }
    va_start(args, format);
    vsnprintf(t->data + t->length, needed + 1, format, args);
    va_end(args);
    t->length += needed;
}

static void add_string(Text *t, const char *s)
{
    add(t, "\"");
    for (; *s; s++)
    {
        unsigned char c = *s;
        if (c == '"' || c == '\\')
            add(t, "\\%c", c);
        else if (c < 32)
            add(t, "\\u%04x", c);
        else
            add(t, "%c", c);
    }
    add(t, "\"");
}

/* ---------- Responses ---------- */

static void send_all(socket_t client, const char *data, size_t length)
{
    while (length > 0)
    {
        int sent = send(client, data, (int)length, 0);
        if (sent <= 0)
            return;
        data += sent;
        length -= sent;
    }
}

static void respond(socket_t client, const char *status, const char *type,
                    const char *body, size_t length, const char *extra)
{
    char header[700];
    int n = snprintf(header, sizeof(header),
                     "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %lu\r\n"
                     "Connection: close\r\nCache-Control: no-store\r\n"
                     "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n"
                     "Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'\r\n"
                     "%s\r\n",
                     status, type, (unsigned long)length, extra ? extra : "");
    send_all(client, header, n);
    send_all(client, body, length);
}

static void send_json(socket_t client, const char *status, Text *t, const char *extra)
{
    respond(client, status, "application/json; charset=utf-8", t->data, t->length, extra);
}

static void send_result(socket_t client, const char *error)
{
    Text t = {0};
    if (error)
    {
        add(&t, "{\"error\":");
        add_string(&t, error);
        add(&t, "}");
    }
    else
        add(&t, "{\"ok\":true}");
    send_json(client, error ? "400 Bad Request" : "200 OK", &t, NULL);
    free(t.data);
}

static void send_file(socket_t client, const char *path)
{
    static const struct
    {
        const char *url, *file, *type;
    } files[] = {
        {"/", "web/index.html", "text/html; charset=utf-8"},
        {"/styles.css", "web/styles.css", "text/css; charset=utf-8"},
        {"/app.js", "web/app.js", "text/javascript; charset=utf-8"},
        {"/fonts/sans.ttf", "web/fonts/sans.ttf", "font/ttf"},
        {"/fonts/slab.ttf", "web/fonts/slab.ttf", "font/ttf"},
    };

    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++)
    {
        if (strcmp(path, files[i].url) != 0)
            continue;
        FILE *fptr = fopen(files[i].file, "rb");
        if (fptr == NULL)
            break;
        fseek(fptr, 0, SEEK_END);
        long size = ftell(fptr);
        rewind(fptr);
        char *body = malloc(size + 1);
        if (body != NULL && fread(body, 1, size, fptr) == (size_t)size)
            respond(client, "200 OK", files[i].type, body, size, NULL);
        free(body);
        fclose(fptr);
        return;
    }
    respond(client, "404 Not Found", "text/plain", "Not found", 9, NULL);
}

/* ---------- Sessions ---------- */

typedef struct
{
    char token[33], id[21], role; /* role: 'u' user, 'a' admin */
    time_t last_seen;
} Session;

static Session sessions[MAX_SESSIONS];

static Session *find_session(const char *token)
{
    if (strlen(token) != 32)
        return NULL;
    for (int i = 0; i < MAX_SESSIONS; i++)
        if (strcmp(sessions[i].token, token) == 0)
        {
            if (time(NULL) - sessions[i].last_seen > SESSION_SECONDS)
            {
                memset(&sessions[i], 0, sizeof(Session));
                return NULL;
            }
            sessions[i].last_seen = time(NULL);
            return &sessions[i];
        }
    return NULL;
}

static void start_session(socket_t client, char role, const char *id)
{
    int slot = 0;
    for (int i = 1; i < MAX_SESSIONS; i++)
        if (sessions[i].last_seen < sessions[slot].last_seen)
            slot = i;

    Session *s = &sessions[slot];
    random_hex(s->token, 16);
    snprintf(s->id, sizeof(s->id), "%s", id);
    s->role = role;
    s->last_seen = time(NULL);

    char cookie[128];
    snprintf(cookie, sizeof(cookie), "Set-Cookie: sid=%s; HttpOnly; SameSite=Strict; Path=/\r\n", s->token);
    Text t = {0};
    add(&t, "{\"ok\":true}");
    send_json(client, "200 OK", &t, cookie);
    free(t.data);
}

static void end_sessions(char role, const char *id, const Session *keep)
{
    for (int i = 0; i < MAX_SESSIONS; i++)
        if (&sessions[i] != keep && sessions[i].role == role && strcmp(sessions[i].id, id) == 0)
            memset(&sessions[i], 0, sizeof(Session));
}

/* ---------- Form fields ---------- */

static int hex_value(char c)
{
    return isdigit((unsigned char)c) ? c - '0' : tolower((unsigned char)c) - 'a' + 10;
}

/* Reads one field from "a=1&b=2". Too-long values are rejected, never cut short. */
static void field(const char *body, const char *name, char *out, size_t size)
{
    size_t name_length = strlen(name);
    out[0] = '\0';

    while (body && *body)
    {
        if (strncmp(body, name, name_length) == 0 && body[name_length] == '=')
        {
            const char *p = body + name_length + 1;
            size_t n = 0;
            while (*p && *p != '&')
            {
                char c = *p++;
                if (c == '+')
                    c = ' ';
                else if (c == '%' && isxdigit((unsigned char)p[0]) && isxdigit((unsigned char)p[1]))
                {
                    c = (char)(hex_value(p[0]) * 16 + hex_value(p[1]));
                    p += 2;
                }
                if (c == '\0' || n + 1 >= size)
                {
                    out[0] = '\0';
                    return;
                }
                out[n++] = c;
            }
            out[n] = '\0';
            return;
        }
        body = strchr(body, '&');
        if (body)
            body++;
    }
}

/* ---------- API ---------- */

static void add_user_json(Text *t, const User *u)
{
    add(t, "{\"username\":");
    add_string(t, u->username);
    add(t, ",\"first\":");
    add_string(t, u->first);
    add(t, ",\"last\":");
    add_string(t, u->last);
    add(t, ",\"age\":%d,\"type\":\"%s\",\"balance\":%lld}", u->age, u->type, u->balance);
}

static void add_transactions_json(Text *t, const char *username)
{
    Transaction *list;
    int count = get_transactions(username, &list);
    add(t, "[");
    for (int i = 0; i < count; i++)
    {
        add(t, "%s{\"user\":", i ? "," : "");
        add_string(t, list[i].user);
        add(t, ",\"type\":");
        add_string(t, list[i].type);
        add(t, ",\"amount\":%lld,\"balance\":%lld,\"when\":", list[i].amount, list[i].balance);
        add_string(t, list[i].when);
        add(t, ",\"note\":");
        add_string(t, list[i].note);
        add(t, "}");
    }
    add(t, "]");
    free(list);
}

static void add_deposits_json(Text *t, const char *username)
{
    DepositRequest *list;
    int count = get_deposit_requests(username, &list);
    add(t, "[");
    for (int i = 0; i < count; i++)
    {
        add(t, "%s{\"id\":\"%s\",\"user\":", i ? "," : "", list[i].id);
        add_string(t, list[i].user);
        add(t, ",\"amount\":%lld,\"when\":", list[i].amount);
        add_string(t, list[i].when);
        add(t, "}");
    }
    add(t, "]");
    free(list);
}

/* Everything the signed-in person's screen needs, in one reply. */
static void send_state(socket_t client, Session *s)
{
    Text t = {0};
    User u;

    if (s == NULL || (s->role == 'u' && !get_user(s->id, &u)))
    {
        add(&t, "{\"role\":null}");
    }
    else if (s->role == 'u' && must_change_password(s->id))
    {
        add(&t, "{\"role\":\"user\",\"mustChange\":true}");
    }
    else if (s->role == 'u')
    {
        add(&t, "{\"role\":\"user\",\"rate\":%d,\"user\":", INTEREST_PERCENT);
        add_user_json(&t, &u);
        add(&t, ",\"transactions\":");
        add_transactions_json(&t, s->id);
        add(&t, ",\"deposits\":");
        add_deposits_json(&t, s->id);
        add(&t, "}");
    }
    else
    {
        User *accounts;
        char (*pending)[21];
        int count = get_accounts(&accounts);
        int waiting = get_pending(&pending);

        add(&t, "{\"role\":\"admin\",\"rate\":%d,\"id\":", INTEREST_PERCENT);
        add_string(&t, s->id);
        add(&t, ",\"accounts\":[");
        for (int i = 0; i < count; i++)
        {
            add(&t, i ? "," : "");
            add_user_json(&t, &accounts[i]);
        }
        add(&t, "],\"pending\":[");
        for (int i = 0; i < waiting; i++)
        {
            add(&t, i ? "," : "");
            add_string(&t, pending[i]);
        }
        add(&t, "],\"transactions\":");
        add_transactions_json(&t, NULL);
        add(&t, ",\"deposits\":");
        add_deposits_json(&t, NULL);

        Activity *activity;
        int done = get_activity(&activity);
        add(&t, ",\"activity\":[");
        for (int i = 0; i < done; i++)
        {
            add(&t, "%s{\"when\":", i ? "," : "");
            add_string(&t, activity[i].when);
            add(&t, ",\"staff\":");
            add_string(&t, activity[i].staff);
            add(&t, ",\"action\":");
            add_string(&t, activity[i].action);
            add(&t, ",\"target\":");
            add_string(&t, activity[i].target);
            add(&t, ",\"detail\":");
            add_string(&t, activity[i].detail);
            add(&t, "}");
        }
        add(&t, "]}");
        free(activity);
        free(accounts);
        free(pending);
    }
    send_json(client, "200 OK", &t, NULL);
    free(t.data);
}

static void handle_post(socket_t client, const char *path, const char *body,
                        Session *s, const char *token)
{
    char id[64], password[80], other[64], amount[32], first[48], last[48], age[8], type[12];
    const char *error;

    field(body, "username", id, sizeof(id));
    field(body, "password", password, sizeof(password));

    if (strcmp(path, "/api/login") == 0 || strcmp(path, "/api/admin/login") == 0)
    {
        bool admin = strcmp(path, "/api/admin/login") == 0;
        error = admin ? admin_login(id, password) : user_login(id, password);
        if (error)
            send_result(client, error);
        else
            start_session(client, admin ? 'a' : 'u', id);
        return;
    }
    if (strcmp(path, "/api/register") == 0)
    {
        field(body, "first", first, sizeof(first));
        field(body, "last", last, sizeof(last));
        field(body, "age", age, sizeof(age));
        field(body, "type", type, sizeof(type));
        error = register_user(id, first, last, age, password, type);
        if (error)
            send_result(client, error);
        else
            start_session(client, 'u', id);
        return;
    }
    if (strcmp(path, "/api/admin/register") == 0)
    {
        bool pending = false;
        error = register_admin(id, password, &pending);
        if (error)
        {
            send_result(client, error);
            return;
        }
        Text t = {0};
        add(&t, "{\"ok\":true,\"pending\":%s}", pending ? "true" : "false");
        send_json(client, "200 OK", &t, NULL);
        free(t.data);
        return;
    }
    if (strcmp(path, "/api/logout") == 0)
    {
        Session *current = find_session(token);
        if (current)
            memset(current, 0, sizeof(Session));
        send_result(client, NULL);
        return;
    }

    /* everything below needs a signed-in session */
    if (s == NULL)
    {
        Text t = {0};
        add(&t, "{\"error\":\"Your session ended. Sign in again\"}");
        send_json(client, "401 Unauthorized", &t, NULL);
        free(t.data);
        return;
    }

    field(body, "amount", amount, sizeof(amount));

    if (s->role == 'u')
    {
        /* with a temporary password, the only thing allowed is replacing it */
        if (must_change_password(s->id) && strcmp(path, "/api/password") != 0)
            send_result(client, "Choose a new password first");
        else if (strcmp(path, "/api/withdraw") == 0)
            send_result(client, withdraw(NULL, s->id, amount));
        else if (strcmp(path, "/api/deposit-request") == 0)
            send_result(client, request_deposit(s->id, amount));
        else if (strcmp(path, "/api/deposit-cancel") == 0)
        {
            field(body, "request", other, sizeof(other));
            send_result(client, cancel_deposit(s->id, other));
        }
        else if (strcmp(path, "/api/transfer") == 0)
        {
            field(body, "to", other, sizeof(other));
            send_result(client, transfer(s->id, other, amount, password));
        }
        else if (strcmp(path, "/api/recipient") == 0)
        {
            field(body, "to", other, sizeof(other));
            if (strcmp(other, s->id) == 0)
                send_result(client, "You cannot transfer money to yourself");
            else
                send_result(client, account_exists(other) ? NULL : "No account has that username");
        }
        else if (strcmp(path, "/api/profile") == 0)
        {
            field(body, "first", first, sizeof(first));
            field(body, "last", last, sizeof(last));
            field(body, "age", age, sizeof(age));
            send_result(client, update_profile(s->id, first, last, age));
        }
        else if (strcmp(path, "/api/password") == 0)
        {
            char new_password[80];
            field(body, "new", new_password, sizeof(new_password));
            error = change_password(s->id, password, new_password);
            if (!error)
                end_sessions('u', s->id, s);
            send_result(client, error);
        }
        else if (strcmp(path, "/api/close") == 0)
        {
            error = close_account(s->id, password);
            if (!error)
                end_sessions('u', s->id, NULL);
            send_result(client, error);
        }
        else
            send_result(client, "Unknown request");
        return;
    }

    field(body, "target", other, sizeof(other));
    if (strcmp(path, "/api/admin/close") == 0)
    {
        error = admin_close_account(s->id, other);
        if (!error)
            end_sessions('u', other, NULL);
        send_result(client, error);
    }
    else if (strcmp(path, "/api/admin/deposit") == 0)
        send_result(client, deposit(s->id, other, amount));
    else if (strcmp(path, "/api/admin/withdraw") == 0)
        send_result(client, withdraw(s->id, other, amount));
    else if (strcmp(path, "/api/admin/deposit-review") == 0)
    {
        field(body, "action", type, sizeof(type));
        if (strcmp(type, "approve") != 0 && strcmp(type, "reject") != 0)
            send_result(client, "Unknown request");
        else
            send_result(client, review_deposit(s->id, other, strcmp(type, "approve") == 0));
    }
    else if (strcmp(path, "/api/admin/reset") == 0)
    {
        char temporary[13];
        error = reset_password(s->id, other, temporary);
        if (error)
            send_result(client, error);
        else
        {
            end_sessions('u', other, NULL);
            Text t = {0};
            add(&t, "{\"ok\":true,\"password\":\"%s\"}", temporary);
            send_json(client, "200 OK", &t, NULL);
            free(t.data);
        }
    }
    else if (strcmp(path, "/api/admin/review") == 0)
    {
        field(body, "action", type, sizeof(type));
        if (strcmp(type, "approve") != 0 && strcmp(type, "reject") != 0)
            send_result(client, "Unknown request");
        else
            send_result(client, review_request(s->id, other, strcmp(type, "approve") == 0));
    }
    else if (strcmp(path, "/api/admin/interest") == 0)
    {
        int count;
        error = add_interest(s->id, &count);
        if (error)
            send_result(client, error);
        else
        {
            Text t = {0};
            add(&t, "{\"ok\":true,\"count\":%d}", count);
            send_json(client, "200 OK", &t, NULL);
            free(t.data);
        }
    }
    else
        send_result(client, "Unknown request");
}

/* ---------- HTTP ---------- */

/* Case-insensitive header lookup within the header block. */
static bool header_value(const char *request, const char *name, char *out, size_t size)
{
    size_t name_length = strlen(name);
    const char *line = strstr(request, "\r\n");
    out[0] = '\0';

    while (line && strncmp(line, "\r\n\r\n", 4) != 0)
    {
        line += 2;
        size_t i = 0;
        while (i < name_length && tolower((unsigned char)line[i]) == tolower((unsigned char)name[i]))
            i++;
        if (i == name_length && line[i] == ':')
        {
            const char *v = line + i + 1;
            while (*v == ' ')
                v++;
            snprintf(out, size, "%.*s", (int)strcspn(v, "\r\n"), v);
            return true;
        }
        line = strstr(line, "\r\n");
    }
    return false;
}

/* Returns true once the request has been answered. */
static bool handle_request(socket_t client, char *request, size_t length)
{
    char *end = strstr(request, "\r\n\r\n");
    if (end == NULL)
        return false;
    char *body = end + 4;

    char value[512];
    long content_length = 0;
    if (header_value(request, "Content-Length", value, sizeof(value)))
        content_length = strtol(value, NULL, 10);
    if (content_length < 0 || content_length >= REQUEST_SIZE)
    {
        respond(client, "413 Payload Too Large", "text/plain", "Too large", 9, NULL);
        return true;
    }
    if (length - (body - request) < (size_t)content_length)
        return false;
    body[content_length] = '\0';

    char method[8], path[128];
    if (sscanf(request, "%7s %127s", method, path) != 2)
    {
        respond(client, "400 Bad Request", "text/plain", "Bad request", 11, NULL);
        return true;
    }
    path[strcspn(path, "?")] = '\0';

    /* only answer to our own address, so other websites cannot reach the bank */
    char local[32], numeric[32];
    snprintf(local, sizeof(local), "localhost:%d", port);
    snprintf(numeric, sizeof(numeric), "127.0.0.1:%d", port);
    header_value(request, "Host", value, sizeof(value));
    bool allowed = strcmp(value, local) == 0 || strcmp(value, numeric) == 0;
    if (network_mode && !allowed)
    {
        /* in network mode, an address such as 192.168.1.20:8080 is also fine.
         * Names are not accepted, which blocks other websites from tricking a browser into reaching us. */
        char want[16];
        snprintf(want, sizeof(want), ":%d", port);
        size_t host_length = strcspn(value, ":");
        allowed = host_length > 0 && strspn(value, "0123456789.") == host_length &&
                  strcmp(value + host_length, want) == 0;
    }
    if (!allowed)
    {
        respond(client, "403 Forbidden", "text/plain", "Forbidden", 9, NULL);
        return true;
    }

    char token[33] = "";
    if (header_value(request, "Cookie", value, sizeof(value)))
    {
        char *sid = strstr(value, "sid=");
        if (sid)
            sscanf(sid + 4, "%32[0-9a-f]", token);
    }
    Session *s = find_session(token);

    if (strcmp(method, "GET") == 0)
    {
        if (strcmp(path, "/api/state") == 0)
            send_state(client, s);
        else
            send_file(client, path);
    }
    else if (strcmp(method, "POST") == 0)
    {
        /* a custom header that other sites cannot add to a cross-site form */
        if (!header_value(request, "X-Passbook", value, sizeof(value)))
            respond(client, "403 Forbidden", "text/plain", "Forbidden", 9, NULL);
        else
            handle_post(client, path, body, s, token);
    }
    else
        respond(client, "405 Method Not Allowed", "text/plain", "Not allowed", 11, NULL);
    return true;
}

typedef struct
{
    socket_t socket;
    char data[REQUEST_SIZE * 2];
    size_t length;
    time_t started;
} Client;

static Client clients[MAX_CLIENTS];

static void drop(Client *c)
{
    close_socket(c->socket);
    c->socket = INVALID_SOCKET;
}

/* Browsers open spare connections, so we watch many at once with select(). */
static void serve(socket_t server)
{
    for (int i = 0; i < MAX_CLIENTS; i++)
        clients[i].socket = INVALID_SOCKET;

    while (1)
    {
        fd_set ready;
        FD_ZERO(&ready);
        FD_SET(server, &ready);
        socket_t highest = server;
        for (int i = 0; i < MAX_CLIENTS; i++)
            if (clients[i].socket != INVALID_SOCKET)
            {
                FD_SET(clients[i].socket, &ready);
                if (clients[i].socket > highest)
                    highest = clients[i].socket;
            }

        struct timeval wait = {1, 0};
        if (select((int)highest + 1, &ready, NULL, NULL, &wait) < 0)
            continue;

        if (FD_ISSET(server, &ready))
        {
            socket_t incoming = accept(server, NULL, NULL);
            if (incoming != INVALID_SOCKET)
            {
                int slot = 0;
                for (int i = 0; i < MAX_CLIENTS; i++)
                {
                    if (clients[i].socket == INVALID_SOCKET)
                    {
                        slot = i;
                        break;
                    }
                    if (clients[i].started < clients[slot].started)
                        slot = i;
                }
                if (clients[slot].socket != INVALID_SOCKET)
                    drop(&clients[slot]);
#ifndef _WIN32
                if (incoming >= FD_SETSIZE)
                {
                    close_socket(incoming);
                    continue;
                }
#endif
                clients[slot].socket = incoming;
                clients[slot].length = 0;
                clients[slot].started = time(NULL);
            }
        }

        for (int i = 0; i < MAX_CLIENTS; i++)
        {
            Client *c = &clients[i];
            if (c->socket == INVALID_SOCKET)
                continue;
            if (FD_ISSET(c->socket, &ready))
            {
                int space = (int)(sizeof(c->data) - 1 - c->length);
                int got = space > 0 ? recv(c->socket, c->data + c->length, space, 0) : 0;
                if (got <= 0)
                {
                    drop(c);
                    continue;
                }
                c->length += got;
                c->data[c->length] = '\0';
                if (handle_request(c->socket, c->data, c->length))
                    drop(c);
            }
            else if (time(NULL) - c->started > 10)
                drop(c);
        }
    }
}

static bool read_line(const char *prompt, char *out, int size)
{
    printf("%s", prompt);
    fflush(stdout);
    if (fgets(out, size, stdin) == NULL)
        return false;
    out[strcspn(out, "\r\n")] = '\0';
    return true;
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++)
    {
        if (strcmp(argv[i], "network") == 0)
            network_mode = true;
        else
            port = atoi(argv[i]);
    }
    if (port < 1 || port > 65535)
    {
        printf("Invalid port\n");
        return 1;
    }

    FILE *page = fopen("web/index.html", "r");
    if (page == NULL)
    {
        printf("Cannot find web/index.html. Run this program from the project folder.\n");
        return 1;
    }
    fclose(page);

    char key[64], again[64];
    if (!read_line("Enter the encryption key: ", key, sizeof(key)))
        return 1;
    if (!bank_has_data())
    {
        if (!read_line("New data. Type the key again to confirm: ", again, sizeof(again)) ||
            strcmp(key, again) != 0)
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

#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return 1;
#else
    signal(SIGPIPE, SIG_IGN);
#endif

    socket_t server = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(network_mode ? INADDR_ANY : INADDR_LOOPBACK);
    address.sin_port = htons((unsigned short)port);
#ifndef _WIN32
    int yes = 1;
    setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
#endif

    if (server == INVALID_SOCKET ||
        bind(server, (struct sockaddr *)&address, sizeof(address)) != 0 ||
        listen(server, 16) != 0)
    {
        printf("Could not start on port %d. Try another: bank_web 8090\n", port);
        return 1;
    }

    printf("\nPassbook is running. Open http://localhost:%d in your browser.\n", port);
    if (network_mode)
        printf("Network mode is ON. Other computers on this network can open http://<this PC's address>:%d\n"
               "The connection is not encrypted, so use it only on a network you trust.\n", port);
    printf("Press Ctrl+C to stop.\n");
    fflush(stdout);
    serve(server);
    return 0;
}
