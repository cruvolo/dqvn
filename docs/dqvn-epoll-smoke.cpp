// Does this kernel let us create an epoll instance and register a pipe with it?
#include <sys/epoll.h>
#include <unistd.h>
#include <cstdio>
#include <cstring>
#include <cerrno>
int main()
{
    int ep = ::epoll_create1(0);
    if (ep < 0) { std::printf("epoll_create1 FAILED: %s\n", std::strerror(errno)); return 1; }
    int p[2];
    if (::pipe(p) != 0) { std::printf("pipe FAILED: %s\n", std::strerror(errno)); return 1; }
    struct epoll_event ev{}; ev.events = EPOLLIN; ev.data.fd = p[0];
    int r = ::epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev);
    std::printf("epoll_ctl ADD pipe read end: r=%d errno=%s\n", r, r ? std::strerror(errno) : "ok");
    ::close(p[0]); ::close(p[1]); ::close(ep);
    return r ? 1 : 0;
}
