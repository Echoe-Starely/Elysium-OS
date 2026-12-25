/* Disposable OpenWrt service. Every health request exercises libnl-tiny. */
#include <arpa/inet.h>
#include <errno.h>
#include <netlink/netlink.h>
#include <netlink/socket.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int netlink_ready(void)
{
    struct nl_sock *socket = nl_socket_alloc();
    if (socket == NULL)
        return 0;
    int ready = nl_connect(socket, NETLINK_ROUTE) == 0 && nl_socket_get_fd(socket) >= 0;
    nl_socket_free(socket);
    return ready;
}

static int read_counter(const char *path, unsigned long *counter)
{
    FILE *file = fopen(path, "r");
    if (file == NULL)
        return 0;
    int valid = fscanf(file, "%lu", counter) == 1 && *counter < 1000000;
    fclose(file);
    return valid;
}

static int write_counter(const char *path, unsigned long counter)
{
    FILE *file = fopen(path, "w");
    if (file == NULL)
        return 0;
    int written = fprintf(file, "%lu\n", counter) > 0;
    return fclose(file) == 0 && written;
}

static void respond(int client, const char *state, int fail)
{
    struct timeval timeout = {.tv_sec = 1};
    if (setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)))
        return;
    char request[4096];
    size_t total = 0;
    request[0] = '\0';
    while (strstr(request, "\r\n\r\n") == NULL) {
        if (total == sizeof(request) - 1)
            return;
        ssize_t count = recv(client, request + total, sizeof(request) - 1 - total, 0);
        if (count <= 0)
            return;
        total += (size_t)count;
        request[total] = '\0';
    }
    int advance = strncmp(request, "GET /advance HTTP/1.", sizeof("GET /advance HTTP/1.") - 1) == 0;
    int route = advance || strncmp(request, "GET /health HTTP/1.", sizeof("GET /health HTTP/1.") - 1) == 0;
    unsigned long counter = 0;
    int linked = netlink_ready();
    int ready = route && linked && read_counter(state, &counter);
    if (ready && advance) {
        ready = counter == 41 || counter == 42;
        counter = 42;
        ready = ready && write_counter(state, counter);
    }
    int healthy = ready && !fail;
    char body[160];
    int body_size = snprintf(body, sizeof(body),
        "{\"healthy\":%s,\"netlink\":%s,\"counter\":%lu}\n",
        healthy ? "true" : "false", linked ? "true" : "false", counter);
    if (body_size < 0 || body_size >= (int)sizeof(body))
        return;
    char response[512];
    int size = snprintf(response, sizeof(response),
        "HTTP/1.1 %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
        healthy ? "200 OK" : "500 Internal Server Error", body_size, body);
    if (size <= 0 || size >= (int)sizeof(response))
        return;
    ssize_t offset = 0;
    while (offset < size) {
        ssize_t written = send(client, response + offset, (size_t)(size - offset), MSG_NOSIGNAL);
        if (written <= 0)
            return;
        offset += written;
    }
}

int main(int argc, char **argv)
{
    if (argc != 4)
        return 2;
    char *end = NULL;
    unsigned long port = strtoul(argv[1], &end, 10);
    if (*argv[1] == '\0' || *end != '\0' || port < 1024 || port > 65535 ||
        (strcmp(argv[3], "0") != 0 && strcmp(argv[3], "1") != 0))
        return 2;
    signal(SIGPIPE, SIG_IGN);
    int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listener < 0)
        return 3;
    int reuse = 1;
    if (setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse))) {
        close(listener);
        return 3;
    }
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons((unsigned short)port)};
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, (struct sockaddr *)&address, sizeof(address)) || listen(listener, 4)) {
        close(listener);
        return 3;
    }
    for (;;) {
        int client = accept(listener, NULL, NULL);
        if (client < 0) {
            if (errno == EINTR)
                continue;
            close(listener);
            return 4;
        }
        respond(client, argv[2], strcmp(argv[3], "1") == 0);
        close(client);
    }
}
