/* Two engines share loopback traffic: every packet must be seen exactly once. */
#include "protocap.h"
#include <arpa/inet.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void *worker(void *e) { pc_run(e, 0); return NULL; }

int main(void)
{
    pc_config c = { .fanout_group = (uint16_t)(getpid() | 1) };
    pc_engine *e[2];
    pthread_t t[2];
    pc_stats s[2];
    for (int i = 0; i < 2; i++) {
        e[i] = pc_new(&c);
        if (pc_enable(e[i], "sip", (uint16_t[]){ 5070 }, 1) || pc_open_live(e[i], "lo")) {
            printf("FAIL: %s\n", pc_error(e[i]));
            return 1;
        }
    }
    for (int i = 0; i < 2; i++) pthread_create(&t[i], NULL, worker, e[i]);
    static const char m[] = "OPTIONS sip:a SIP/2.0\r\nCall-ID: 1\r\n\r\n";
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(5070) };
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    for (int i = 0; i < 200; i++) { /* a new source port, so a new flow, each time */
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        for (int k = 0; k < 5; k++) sendto(fd, m, sizeof m - 1, 0, (struct sockaddr *)&to, sizeof to);
        close(fd);
    }
    usleep(500000);
    for (int i = 0; i < 2; i++) { pc_stop(e[i]); pthread_join(t[i], NULL); pc_get_stats(e[i], &s[i]); pc_free(e[i]); }
    unsigned a = (unsigned)s[0].matched, b = (unsigned)s[1].matched;
    printf("fanout: engine 0 got %u, engine 1 got %u of 1000\n", a, b);
    if (a + b != 1000 || !a || !b) { puts("FAIL"); return 1; }
    puts("fanout test passed");
    return 0;
}
