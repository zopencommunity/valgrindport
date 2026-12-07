/* Regression test for z/OS Memcheck granularity improvements:
   1. 16-byte leading heap redzone (p[-1] .. p[-16] underflow detection)
   2. Stack-return UNDEFINED poisoning (uninitialized stack-slot reuse)
   3. Exact pre/post tracking for BPX4 stat/lstat/fstat, poll, select,
      getsockopt/setsockopt, accept/getsockname/getpeername, recvmsg/sendmsg.

   Usage:
     ./granularity            clean run (0 errors, verifies zero-over-uninit)
     ./granularity underflow  reads p[-1] and p[-16] (2 Invalid reads)
     ./granularity stack      reuses dirty popped stack slot without init (1 error)
     ./granularity syscall    passes uninit buffers to setsockopt + sendmsg (2 errors)
*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static volatile int sink;

__attribute__((noinline))
static void dirty_stack(void)
{
    volatile unsigned char buf[256];
    for (int i = 0; i < 256; i++)
        buf[i] = 0x5A;
    sink = buf[128];
}

__attribute__((noinline))
static int reuse_uninit_stack(void)
{
    unsigned char buf[256];
    /* Prevent compiler from proving buf is dead before branching */
    unsigned char *volatile vp = buf;
    if (vp[128] == 0x5A)
        return 1;
    return 0;
}

static int run_clean(void)
{
    int ok = 1;

    /* 1. stat / lstat / fstat on an empty temp file (st_size == 0 over uninit) */
    char path[] = "/tmp/vg_gran_XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) { perror("mkstemp"); return 1; }
    struct stat *st1 = malloc(sizeof(*st1));
    struct stat *st2 = malloc(sizeof(*st2));
    struct stat *st3 = malloc(sizeof(*st3));
    if (stat(path, st1) != 0 || st1->st_size != 0) ok = 0;
    if (lstat(path, st2) != 0 || st2->st_size != 0) ok = 0;
    if (fstat(fd, st3) != 0 || st3->st_size != 0) ok = 0;
    free(st1); free(st2); free(st3);
    close(fd);
    unlink(path);

    /* 2. poll & select on a non-ready pipe (revents == 0, fd_set bit cleared) */
    int pfd_pipe[2];
    if (pipe(pfd_pipe) != 0) { perror("pipe"); return 1; }
    struct pollfd *pf = malloc(sizeof(*pf));
    pf->fd = pfd_pipe[0];
    pf->events = POLLIN;
    /* Leave pf->revents uninitialized! poll() must mark it defined even when 0 */
    int pr = poll(pf, 1, 0);
    if (pr != 0 || pf->revents != 0) ok = 0;
    free(pf);

    fd_set *rfds = malloc(sizeof(*rfds));
    FD_ZERO(rfds);
    FD_SET(pfd_pipe[0], rfds);
    struct timeval tv = { 0, 0 };
    int sr = select(pfd_pipe[0] + 1, rfds, NULL, NULL, &tv);
    if (sr != 0 || FD_ISSET(pfd_pipe[0], rfds)) ok = 0;
    free(rfds);
    close(pfd_pipe[0]);
    close(pfd_pipe[1]);

    /* 3. setsockopt, getsockopt (SO_ERROR == 0), accept, getsockname, getpeername */
    int lsn = socket(AF_INET, SOCK_STREAM, 0);
    if (lsn < 0) { perror("socket"); return 1; }
    int one = 1;
    if (setsockopt(lsn, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0) ok = 0;
    int *soerr = malloc(sizeof(int));
    socklen_t elen = sizeof(int);
    if (getsockopt(lsn, SOL_SOCKET, SO_ERROR, soerr, &elen) != 0 || *soerr != 0) ok = 0;
    free(soerr);

    struct sockaddr_in bind_sa;
    memset(&bind_sa, 0, sizeof(bind_sa));
    bind_sa.sin_family = AF_INET;
    bind_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind_sa.sin_port = 0;
    if (bind(lsn, (struct sockaddr *)&bind_sa, sizeof(bind_sa)) != 0) {
        perror("bind"); close(lsn); return 1;
    }
    if (listen(lsn, 2) != 0) { perror("listen"); close(lsn); return 1; }

    struct sockaddr_in *sn = malloc(sizeof(*sn));
    socklen_t snlen = sizeof(*sn);
    if (getsockname(lsn, (struct sockaddr *)sn, &snlen) != 0) ok = 0;
    if (sn->sin_family != AF_INET || sn->sin_zero[0] != 0) ok = 0;

    int cli = socket(AF_INET, SOCK_STREAM, 0);
    if (cli < 0 || connect(cli, (struct sockaddr *)sn, sizeof(*sn)) != 0) {
        perror("connect"); ok = 0;
    }
    struct sockaddr_in *acsa = malloc(sizeof(*acsa));
    socklen_t aclen = sizeof(*acsa);
    int srv = accept(lsn, (struct sockaddr *)acsa, &aclen);
    if (srv < 0 || acsa->sin_family != AF_INET || acsa->sin_zero[0] != 0) ok = 0;

    struct sockaddr_in *pn = malloc(sizeof(*pn));
    socklen_t pnlen = sizeof(*pn);
    if (getpeername(srv, (struct sockaddr *)pn, &pnlen) != 0) ok = 0;
    if (pn->sin_family != AF_INET || pn->sin_zero[0] != 0) ok = 0;
    free(sn); free(acsa); free(pn);

    /* 4. sendmsg / recvmsg with 2 scatter buffers carrying zero bytes */
    char sbuf1[4] = { 0, 1, 0, 2 };
    char sbuf2[4] = { 0, 0, 3, 0 };
    struct iovec siov[2] = { { sbuf1, 4 }, { sbuf2, 4 } };
    struct msghdr smsg;
    memset(&smsg, 0, sizeof(smsg));
    smsg.msg_iov = siov;
    smsg.msg_iovlen = 2;
    if (sendmsg(cli, &smsg, 0) != 8) ok = 0;

    char *rbuf1 = malloc(4);
    char *rbuf2 = malloc(4);
    struct iovec riov[2] = { { rbuf1, 4 }, { rbuf2, 4 } };
    struct msghdr rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    rmsg.msg_iov = riov;
    rmsg.msg_iovlen = 2;
    ssize_t got = recvmsg(srv, &rmsg, 0);
    if (got != 8 || rbuf1[0] != 0 || rbuf1[1] != 1 || rbuf2[0] != 0 || rbuf2[2] != 3)
        ok = 0;
    free(rbuf1); free(rbuf2);
    close(srv); close(cli); close(lsn);

    /* 5. Ensure dirty_stack followed by initialized stack frame stays clean */
    dirty_stack();

    printf("granularity: clean ok=%d\n", ok);
    return ok ? 0 : 1;
}

static int run_underflow(void)
{
    volatile unsigned char *p = malloc(32);
    memset((void *)p, 0x11, 32);
    /* Read 1 byte and 16 bytes before p (inside LE's 16-byte header redzone) */
    sink = p[-1];
    sink += p[-16];
    free((void *)p);
    printf("granularity: underflow done\n");
    return 0;
}

static int run_stack(void)
{
    dirty_stack();
    int r = reuse_uninit_stack();
    printf("granularity: stack r=%d\n", r);
    return 0;
}

static int run_syscall_bugs(void)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        perror("socketpair");
        return 1;
    }
    int *uopt = malloc(sizeof(int));
    /* Uninitialized optval passed to setsockopt */
    (void)setsockopt(sv[0], SOL_SOCKET, SO_REUSEADDR, uopt, sizeof(int));
    free(uopt);

    char *ubuf = malloc(8);
    struct iovec iov = { ubuf, 8 };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    /* Uninitialized payload passed to sendmsg */
    (void)sendmsg(sv[0], &msg, 0);
    free(ubuf);
    close(sv[0]); close(sv[1]);
    printf("granularity: syscall bugs done\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "underflow") == 0)
        return run_underflow();
    if (argc > 1 && strcmp(argv[1], "stack") == 0)
        return run_stack();
    if (argc > 1 && strcmp(argv[1], "syscall") == 0)
        return run_syscall_bugs();
    return run_clean();
}
