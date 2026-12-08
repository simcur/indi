/*******************************************************************************
  Copyright(c) 2011 Jasem Mutlaq. All rights reserved.

 This library is free software; you can redistribute it and/or
 modify it under the terms of the GNU Library General Public
 License version 2 as published by the Free Software Foundation.

 This library is distributed in the hope that it will be useful,
 but WITHOUT ANY WARRANTY; without even the implied warranty of
 MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 Library General Public License for more details.

 You should have received a copy of the GNU Library General Public License
 along with this library; see the file COPYING.LIB.  If not, write to
 the Free Software Foundation, Inc., 51 Franklin Street, Fifth Floor,
 Boston, MA 02110-1301, USA.
*******************************************************************************/

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN

#include "baseclient.h"

#include "indistandardproperty.h"
#include "base64.h"
#include "basedevice.h"
#include "locale_compat.h"

#include <cerrno>
#include <fcntl.h>
#include <cstdlib>
#include <stdarg.h>
#include <cstring>
#include <algorithm>
#include <chrono>
#include <functional>
#include <atomic>
#include <condition_variable>
#include <memory>
#include <thread>
#include <assert.h>

#include "indiuserio.h"

#ifdef _WINDOWS
#include <ws2tcpip.h>
#include <windows.h>

#define net_read(x,y,z) recv(x,y,z,0)
#define net_write(x,y,z) send(x,(const char *)(y),z,0)
#define net_close closesocket

#pragma comment(lib, "Ws2_32.lib")
#else
#include <netdb.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#define net_read read
// A write to a server that has gone must fail with EPIPE, not raise SIGPIPE, whose default action
// ends the process (SN-156 D11). Apple sockets also get SO_NOSIGPIPE at connect.
#ifdef MSG_NOSIGNAL
#define net_write(x,y,z) send(x,(const char *)(y),z,MSG_NOSIGNAL)
#else
#define net_write write
#endif
#define net_close close
#endif

#ifdef _MSC_VER
# if _MSC_VER < 1900	/* _snprintf does not terminate a truncated result (SN-156, as D21) */
#  define snprintf _snprintf
# endif
#endif

#define MAXINDIBUF 49152
#define DISCONNECTION_DELAY_US 500000

static userio io;

#include "baseclient_p.h"

namespace INDI
{

BaseClientPrivate::BaseClientPrivate(BaseClient *parent)
    : parent(parent)
    , cServer("localhost")
    , cPort(7624)
    , sConnected(false)
    , verbose(false)
    , timeout_sec(3)
    , timeout_us(0)
{
    io.write = [](void *user, const void * ptr, size_t count) -> size_t
    {
        auto self = static_cast<BaseClientPrivate *>(user);
        return self->sendData(ptr, count);
    };

    io.vprintf = [](void *user, const char * format, va_list ap) -> int
    {
        auto self = static_cast<BaseClientPrivate *>(user);
        char message[MAXRBUF];
        vsnprintf(message, MAXRBUF, format, ap);
        return self->sendData(message, strlen(message));
    };
}

BaseClientPrivate::~BaseClientPrivate()
{
    if (sConnected)
        disconnect(0);

    std::unique_lock<std::mutex> locker(sSocketBusy);
    if (!sSocketChanged.wait_for(locker, std::chrono::milliseconds(500), [this] { return sConnected == false; }))
    {
        IDLog("BaseClient::~BaseClient: Probability of detecting a deadlock.\n");
        /* #PS:
         * KStars bug - suspicion
         *   The function thread 'BaseClient::listenINDI' could not be terminated
         *   because the 'dispatchCommand' function is in progress.
         *
         *   The function 'dispatchCommand' cannot be completed
         *   because it is related to the function call 'ClientManager::newProperty'.
         *
         *   There is a call that uses BlockingQueuedConnection to the thread that is currently busy
         *   destroying the BaseClient object.
         *
         */
    }
    locker.unlock();

    // The listener calls back and clears listenerRunning after the socket has closed; freeing
    // this before then would pull its state out from under it (SN-156 3.2b, Codex r3). The
    // derived client's callbacks must still not outlive the derived object: delete a client only
    // once isListenerRunning() is false.
    auto listenerEnd = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
    while (listenerRunning && std::chrono::steady_clock::now() < listenerEnd)
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    if (listenerRunning)
        IDLog("BaseClient::~BaseClient: the listener has not finished.\n");
}

void BaseClientPrivate::clear()
{
    while (!cDevices.empty())
    {
        delete cDevices.back();
        cDevices.pop_back();
    }
    cDevices.clear();
    blobModes.clear();
    // cDeviceNames.clear(); // #PS: missing?
}

// SN-156: the caller's thread may give up on a send the server is not reading, or on a connect
// (setThreadSendStop)
static thread_local std::function<bool()> tSendShouldStop;

static bool threadShouldStop()
{
    return tSendShouldStop && tSendShouldStop();
}

// The host-name lookup tests put in place of the system's (setResolverForTests)
static std::mutex sTestResolverMutex;

// Lookups still running, including those their callers gave up on. A resolver that stalls would
// otherwise gather one thread per attempt; past this many, a new lookup fails at once.
static std::atomic<int> sLookupsRunning { 0 };
static const int kMaxLookupsRunning = 8;
static std::function<bool(const std::string &, uint32_t *)> sTestResolver;

namespace
{
// What a lookup thread hands back. Shared, because a caller that gives up leaves the thread to
// finish alone.
struct HostLookup
{
    std::mutex mutex;
    std::condition_variable finished;
    bool done = false;
    bool found = false;
    uint32_t address = 0;    // IPv4, network order
};
}

// Finds the IPv4 address of host, in network order. A system lookup cannot be cancelled, and
// gethostbyname, used before SN-156 3.2, blocked the connect for as long as the resolver took; so
// the lookup runs on a thread of its own, and this waits for it in slices, giving up at deadline
// or when the calling thread's stop asks. A thread given up on finishes later and frees itself.
static bool resolveIPv4(const std::string &host, std::chrono::steady_clock::time_point deadline, uint32_t *address)
{
    struct in_addr literal;
    if (inet_pton(AF_INET, host.c_str(), &literal) == 1)
    {
        *address = literal.s_addr;
        return true;
    }

    // An expired timeout fails a lookup by name whatever the scheduling (Codex 3.2a, 4)
    if (std::chrono::steady_clock::now() >= deadline || threadShouldStop())
        return false;
    if (sLookupsRunning.fetch_add(1) >= kMaxLookupsRunning)
    {
        sLookupsRunning.fetch_sub(1);
        IDLog("INDI::BaseClient::connectServer: too many host-name lookups still running\n");
        return false;
    }

    std::function<bool(const std::string &, uint32_t *)> testResolver;
    {
        std::lock_guard<std::mutex> locker(sTestResolverMutex);
        testResolver = sTestResolver;
    }

    auto lookup = std::make_shared<HostLookup>();
    std::thread([lookup, host, testResolver]()
    {
        uint32_t found = 0;
        bool ok = false;
        if (testResolver)
            ok = testResolver(host, &found);
        else
        {
#ifdef _WINDOWS
            // The caller's WSAStartup may be released before this finishes, so hold one of its own
            WSADATA wsaData;
            bool started = (WSAStartup(MAKEWORD(2, 2), &wsaData) == NO_ERROR);
#endif
            struct addrinfo hints;
            memset(&hints, 0, sizeof(hints));
            hints.ai_family   = AF_INET;
            hints.ai_socktype = SOCK_STREAM;
            struct addrinfo *results = nullptr;
            if (getaddrinfo(host.c_str(), nullptr, &hints, &results) == 0 && results != nullptr)
            {
                found = ((struct sockaddr_in *)results->ai_addr)->sin_addr.s_addr;
                ok    = true;
            }
            if (results != nullptr)
                freeaddrinfo(results);
#ifdef _WINDOWS
            if (started)
                WSACleanup();
#endif
        }
        {
            std::lock_guard<std::mutex> locker(lookup->mutex);
            lookup->found   = ok;
            lookup->address = found;
            lookup->done    = true;
            lookup->finished.notify_all();
        }
        sLookupsRunning.fetch_sub(1);
    }).detach();

    std::unique_lock<std::mutex> locker(lookup->mutex);
    while (!lookup->done)
    {
        if (threadShouldStop())
            return false;
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline)
            return false;
        lookup->finished.wait_until(locker, std::min(deadline, now + std::chrono::milliseconds(20)));
    }
    // A stop that came as the lookup finished still wins (Codex 3.2a, 1)
    if (threadShouldStop() || !lookup->found)
        return false;
    *address = lookup->address;
    return true;
}

bool BaseClientPrivate::connect()
{
    return connect(std::chrono::seconds(timeout_sec) + std::chrono::microseconds(timeout_us));
}

bool BaseClientPrivate::connect(std::chrono::microseconds timeout)
{
    // The timeout covers the wait for the socket, the lookup and the connect together, and the
    // calling thread's stop ends any of them (SN-156 3.2)
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    {
        // Another thread may be connecting this client (clients are shared per server): wait for
        // it in slices, rather than deaf to the stop until its connect ends (Codex 3.2a r3)
        std::unique_lock<std::mutex> locker(sSocketBusy, std::defer_lock);
        for (;;)
        {
            while (!locker.try_lock())
            {
                if (threadShouldStop() || std::chrono::steady_clock::now() >= deadline)
                    return false;
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
            // The wait may have slept past the deadline, or been stopped, as the lock came free
            // (Codex 3.2a r4)
            if (threadShouldStop() || std::chrono::steady_clock::now() >= deadline)
                return false;
            // The last connection's listener has closed the socket but not yet finished: its
            // serverDisconnected() would reach the new connection, and its end would clear
            // listenerRunning under the new listener. Wait for it (Codex 3.2b r2).
            if (!sConnected && listenerRunning)
            {
                locker.unlock();
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
                continue;
            }
            break;
        }
        if (sConnected == true)
        {
            IDLog("INDI::BaseClient::connectServer: Already connected.\n");
            return false;
        }

        IDLog("INDI::BaseClient::connectServer: creating new connection...\n");

#ifdef _WINDOWS
        WSADATA wsaData;
        int iResult = WSAStartup(MAKEWORD(2, 2), &wsaData);
        if (iResult != NO_ERROR)
        {
            IDLog("Error at WSAStartup()\n");
            return false;
        }
#endif

        struct sockaddr_in serv_addr;
        int ret = 0;

        /* lookup host address */
        uint32_t hostAddress = 0;
        if (!resolveIPv4(cServer, deadline, &hostAddress))
        {
            IDLog("INDI::BaseClient::connectServer: could not resolve %s\n", cServer.c_str());
#ifdef _WINDOWS
            WSACleanup();
#endif
            return false;
        }

        /* create a socket to the INDI server */
        (void)memset((char *)&serv_addr, 0, sizeof(serv_addr));
        serv_addr.sin_family      = AF_INET;
        serv_addr.sin_addr.s_addr = hostAddress;
        serv_addr.sin_port        = htons(cPort);
#ifdef _WINDOWS
        if ((sockfd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)) == INVALID_SOCKET)
        {
            IDLog("Socket error: %d\n", WSAGetLastError());
            WSACleanup();
            return false;
        }
#else
        if ((sockfd = socket(AF_INET, SOCK_STREAM, 0)) < 0)
        {
            perror("socket");
            return false;
        }
#ifdef SO_NOSIGPIPE
        int noSigPipe = 1;
        setsockopt(sockfd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, sizeof(noSigPipe));
#endif
#endif

        // Every failure from here on must close the socket, or each failed connect leaks one,
        // and on Windows release the WSAStartup above (SN-156 D23)
        auto failClosed = [this]()
        {
            net_close(sockfd);
#ifdef _WINDOWS
            WSACleanup();
#endif
            return false;
        };

        /* set the socket in non-blocking */
        //set socket nonblocking flag
#ifdef _WINDOWS
        // 1 is non-blocking. This was 0, so on Windows the connect had no timeout and a send to a
        // server that stopped reading blocked for good, deaf to setThreadSendStop (SN-156 2a)
        u_long iMode = 1;
        iResult = ioctlsocket(sockfd, FIONBIO, &iMode);
        if (iResult != NO_ERROR)
        {
            IDLog("ioctlsocket failed with error: %ld\n", iResult);
            return failClosed();
        }
#else
        int flags = 0;
        if ((flags = fcntl(sockfd, F_GETFL, 0)) < 0)
            return failClosed();

        if (fcntl(sockfd, F_SETFL, flags | O_NONBLOCK) < 0)
            return failClosed();
#endif

        //clear out descriptor sets for select
        //add socket to the descriptor sets
        fd_set rset, wset, eset;
        FD_ZERO(&rset);
        FD_SET(sockfd, &rset);
        wset = rset; //structure assignment okok
        eset = rset; // Windows reports a refused connect here, and in neither of the others

        /* connect */
        if ((ret = ::connect(sockfd, (struct sockaddr *)&serv_addr, sizeof(serv_addr))) < 0)
        {
#ifdef _WINDOWS
            if (WSAGetLastError() != WSAEWOULDBLOCK)    // Winsock leaves errno alone (SN-156 2a)
#else
            if (errno != EINPROGRESS)
#endif
            {
                perror("connect");
                return failClosed();
            }
        }

        /* If it is connected, continue, otherwise wait */
        if (ret != 0)
        {
            // Wait for the connect in slices of at most 50 ms, so the calling thread's stop can end
            // it; before SN-156 3.2 one select() waited out the whole timeout
            for (;;)
            {
                if (threadShouldStop())
                {
                    IDLog("INDI::BaseClient::connectServer: stopped\n");
                    return failClosed();
                }
                auto now = std::chrono::steady_clock::now();
                if (now >= deadline)
                {
                    IDLog("INDI::BaseClient::connectServer: timed out\n");
                    return failClosed();
                }
                long long left = std::chrono::duration_cast<std::chrono::microseconds>(deadline - now).count();
                struct timeval ts;
                ts.tv_sec  = 0;
                ts.tv_usec = (long)std::min<long long>(left, 50000);

                // select() leaves only the ready descriptors in the sets, so rebuild them each pass
                FD_ZERO(&rset);
                FD_SET(sockfd, &rset);
                wset = rset;
                eset = rset;
#ifdef _WINDOWS
                ret = select(0, &rset, &wset, &eset, &ts);
#else
                ret = select(sockfd + 1, &rset, &wset, nullptr, &ts);
                if (ret < 0 && errno == EINTR)
                    continue;
#endif
                if (ret < 0)
                    return failClosed();
                if (ret > 0)
                    break;
            }
        }

        // A stop that came as the connect finished still wins (Codex 3.2a, 1)
        if (threadShouldStop())
            return failClosed();

        /* we had a positivite return so a descriptor is ready */
        int error     = 0;
        socklen_t len = sizeof(error);
#ifdef _WINDOWS
        // Before SN-156 2a nothing was checked here on Windows, so a refused connect counted as
        // connected once the (blocking) connect had failed
        if (ret != 0 && FD_ISSET(sockfd, &eset))
            return failClosed();
        if (ret == 0 || FD_ISSET(sockfd, &rset) || FD_ISSET(sockfd, &wset))
        {
            if (getsockopt(sockfd, SOL_SOCKET, SO_ERROR, (char *)&error, &len) < 0)
#else
        if (FD_ISSET(sockfd, &rset) || FD_ISSET(sockfd, &wset))
        {
            if (getsockopt(sockfd, SOL_SOCKET, SO_ERROR, &error, &len) < 0)
#endif
            {
                perror("getsockopt");
                return failClosed();
            }
        }
        else
            return failClosed();

        /* check if we had a socket error */
        if (error)
        {
#ifdef _WINDOWS
            IDLog("Socket error: %d\n", error);
#else
            errno = error;
            perror("socket");
#endif
            return failClosed();
        }

#ifndef _WINDOWS
        int pipefd[2];
        ret = socketpair(PF_UNIX, SOCK_STREAM, 0, pipefd);

        if (ret < 0)
        {
            IDLog("notify pipe: %s\n", strerror(errno));
            return failClosed();
        }

        receiveFd = pipefd[0];
        sendFd    = pipefd[1];
#endif

        sConnected = true;
        sAboutToClose = false;
        sSocketChanged.notify_all();
    }
    // serverConnected() runs before the listener starts, so the listener's callbacks, the
    // definitions and serverDisconnected(), cannot run before it (SN-156 3.2b). A disconnect in
    // between is seen by the listener, which then tears the connection down at once.
    parent->serverConnected();
    listenerRunning = true;
    std::thread(std::bind(&BaseClientPrivate::listenINDIThenFinish, this)).detach();

    return true;
}

// The listener's thread. Once listenerRunning is false the thread touches nothing of this client,
// so the client may be deleted (SN-156 3.2b, isListenerRunning)
void BaseClientPrivate::listenINDIThenFinish()
{
    listenINDI();
    listenerRunning = false;
}

bool BaseClientPrivate::disconnect(int exit_code)
{
    //IDLog("Server disconnected called\n");
    std::lock_guard<std::mutex> locker(sSocketBusy);
    if (sConnected == false)
    {
        IDLog("INDI::BaseClient::disconnectServer: Already disconnected.\n");
        return false;
    }
    sAboutToClose = true;
    sSocketChanged.notify_all();
#ifdef _WINDOWS
    net_close(sockfd); // close and wakeup 'select' function
    WSACleanup();
    sockfd = INVALID_SOCKET;
#else
    shutdown(sockfd, SHUT_RDWR); // no needed
    size_t c = 1;
    // wakeup 'select' function
    ssize_t ret = write(sendFd, &c, sizeof(c));
    if (ret != sizeof(c))
    {
        IDLog("INDI::BaseClient::disconnectServer: Error. The socket cannot be woken up.\n");
    }
#endif
    sExitCode = exit_code;
    return true;
}

void BaseClientPrivate::listenINDI()
{
    char buffer[MAXINDIBUF];
    char msg[MAXRBUF];
#ifdef _WINDOWS
    SOCKET maxfd = 0;
#else
    int maxfd = 0;
#endif
    fd_set rs;
    XMLEle **nodes = nullptr;
    XMLEle *root = nullptr;
    int inode = 0;

    // Upstream called connect() here, which only ever found this connection already made
    // (SN-156 3.2b: removed, since connect() now waits for a finishing listener)

    if (cDeviceNames.empty())
    {
        IUUserIOGetProperties(&io, this, nullptr, nullptr);
        if (verbose)
            IUUserIOGetProperties(userio_file(), stderr, nullptr, nullptr);
    }
    else
    {
        for (const auto &oneDevice : cDeviceNames)
        {
            // If there are no specific properties to watch, we watch the complete device
            if (cWatchProperties.find(oneDevice) == cWatchProperties.end())
            {
                IUUserIOGetProperties(&io, this, oneDevice.c_str(), nullptr);
                if (verbose)
                    IUUserIOGetProperties(userio_file(), stderr, oneDevice.c_str(), nullptr);
            }
            else
            {
                for (const auto &oneProperty : cWatchProperties[oneDevice])
                {
                    IUUserIOGetProperties(&io, this, oneDevice.c_str(), oneProperty.c_str());
                    if (verbose)
                        IUUserIOGetProperties(userio_file(), stderr, oneDevice.c_str(), oneProperty.c_str());
                }
            }
        }
    }

    maxfd = std::max(maxfd, sockfd);
#ifndef _WINDOWS
    maxfd = std::max(maxfd, receiveFd);
#endif

    {
        std::lock_guard<std::recursive_mutex> devicesLocker(devicesMutex);
        clear();
    }
    LilXML *lillp = newLilXML();

    /* read from server, exit if find all requested properties */
    while (!sAboutToClose)
    {
        // select() leaves only the ready descriptors in the set, so rebuild it every pass; set
        // once, the wake-up pipe was watched only until the socket first had data (SN-156 D23)
        FD_ZERO(&rs);
        FD_SET(sockfd, &rs);
#ifndef _WINDOWS
        FD_SET(receiveFd, &rs);
#endif

        int n = select(maxfd + 1, &rs, nullptr, nullptr, nullptr);

        // Woken up by disconnectServer function.
        if (sAboutToClose == true)
        {
            break;
        }

        if (n < 0)
        {
            IDLog("INDI server %s/%d disconnected.\n", cServer.c_str(), cPort);
            break;
        }

        if (n == 0)
        {
            continue;
        }

        if (FD_ISSET(sockfd, &rs))
        {
#ifdef _WINDOWS
            n = recv(sockfd, buffer, MAXINDIBUF, 0);
#else
            n = recv(sockfd, buffer, MAXINDIBUF, MSG_DONTWAIT);
#endif
            if (n < 0)
            {
                continue;
            }

            if (n == 0)
            {
                IDLog("INDI server %s/%d disconnected.\n", cServer.c_str(), cPort);
                break;
            }

            nodes = parseXMLChunk(lillp, buffer, n, msg);

            if (!nodes)
            {
                if (msg[0])
                {
                    IDLog("Bad XML from %s/%d: %s\n%s\n", cServer.c_str(), cPort, msg, buffer);
                }
                break;
            }
            root = nodes[inode];
            while (root)
            {
                if (verbose)
                    prXMLEle(stderr, root, 0);

                int err_code;
                {
                    // Devices are created, edited and deleted here (SN-156 D19)
                    std::lock_guard<std::recursive_mutex> devicesLocker(devicesMutex);
                    err_code = dispatchCommand(root, msg);
                }

                if (err_code < 0)
                {
                    // Silenty ignore property duplication errors
                    if (err_code != INDI_PROPERTY_DUPLICATED)
                    {
                        IDLog("Dispatch command error(%d): %s\n", err_code, msg);
                        prXMLEle(stderr, root, 0);
                    }
                }

                delXMLEle(root); // not yet, delete and continue
                inode++;
                root = nodes[inode];
            }
            free(nodes);
            inode = 0;
        }
    }

    delLilXML(lillp);

    int exit_code;

    // Delete the devices before taking sSocketBusy, and before sConnected goes false so that a
    // new connection cannot start a listener whose devices this would delete (SN-156 D19)
    {
        std::lock_guard<std::recursive_mutex> devicesLocker(devicesMutex);
        clear();
    }

    {
        std::lock_guard<std::mutex> locker(sSocketBusy);
#ifdef _WINDOWS
        if (sockfd != INVALID_SOCKET)
        {
            net_close(sockfd);
            WSACleanup();
            sockfd = INVALID_SOCKET;
        }
#else
        close(sockfd);
        close(receiveFd);
        close(sendFd);
#endif

        exit_code = sAboutToClose ? sExitCode : -1;
        sConnected = false;

        cDeviceNames.clear();
        sSocketChanged.notify_all();
    }
    parent->serverDisconnected(exit_code);
}

void INDI::BaseClient::setThreadSendStop(std::function<bool()> shouldStop)
{
    tSendShouldStop = std::move(shouldStop);
}

// Writes the whole message. The socket is non-blocking: when its buffer is full this waits in 10 ms
// slices, without sSocketBusy, which the listener needs to tear down. Before SN-156 it retried at
// once, forever, with the caller holding the devices lock the listener needs, and a short write
// sent half a message.
//
// A message reaches here in fragments (userio_prints per piece), and the callers do not check what
// a fragment sent. So a send that gives up disconnects even when this fragment sent nothing: an
// earlier fragment of the message may have gone, and a later one must not follow it (Codex
// re-review 2, 2). Once disconnecting, nothing more is sent (sAboutToClose).
size_t BaseClientPrivate::sendData(const void *data, size_t size)
{
    const char *bytes = static_cast<const char *>(data);
    size_t sent = 0;
    auto lastProgress = std::chrono::steady_clock::now();

    while (sent < size)
    {
        int ret, error;
        {
            std::lock_guard<std::mutex> locker(sSocketBusy);
            if (sConnected == false || sAboutToClose)
                return sent;
            ret = net_write(sockfd, bytes + sent, size - sent);
#ifdef _WINDOWS
            // Winsock reports through WSAGetLastError(), not errno (SN-156 2a)
            int wsaError = WSAGetLastError();
            error = wsaError == WSAEWOULDBLOCK ? EWOULDBLOCK : wsaError == WSAEINTR ? EINTR : wsaError;
#else
            error = errno;
#endif
        }

        if (ret > 0)
        {
            sent += ret;
            lastProgress = std::chrono::steady_clock::now();
            continue;
        }
        if (ret == -1 && error == EINTR)
            continue;
        if (ret == -1 && (error == EAGAIN || error == EWOULDBLOCK))
        {
            bool stop = tSendShouldStop && tSendShouldStop();
            bool stalled = std::chrono::steady_clock::now() - lastProgress > std::chrono::seconds(10);
            if (stop || stalled)
            {
                disconnect(-1);
                return sent;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            continue;
        }

        disconnect(-1);
        return sent;
    }

    return sent;
}

void BaseClientPrivate::sendString(const char *fmt, ...)
{
    char message[MAXRBUF];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(message, MAXRBUF, fmt, ap);
    va_end(ap);
    sendData(message, strlen(message));
}

int BaseClientPrivate::dispatchCommand(XMLEle *root, char *errmsg)
{
    const char *tag = tagXMLEle(root);

    if (!strcmp(tag, "message"))
        return messageCmd(root, errmsg);
    else if (!strcmp(tag, "delProperty"))
        return delPropertyCmd(root, errmsg);
    // Just ignore any getProperties we might get
    else if (!strcmp(tag, "getProperties"))
        return INDI_PROPERTY_DUPLICATED;

    /* Get the device, if not available, create it */
    INDI::BaseDevice *dp = findDev(root, 1, errmsg);
    if (dp == nullptr)
    {
        strcpy(errmsg, "No device available and none was created");
        return INDI_DEVICE_NOT_FOUND;
    }

    // Ignore echoed newXXX
    if (strstr(tag, "new"))
        return 0;

    // If device is set to BLOB_ONLY, we ignore everything else
    // not related to blobs
    if (parent->getBLOBMode(dp->getDeviceName()) == B_ONLY)
    {
        if (!strcmp(tag, "defBLOBVector"))
            return dp->buildProp(root, errmsg);
        else if (!strcmp(tag, "setBLOBVector"))
            return dp->setValue(root, errmsg);

        // Ignore everything else
        return 0;
    }

    // If we are asked to watch for specific properties only, we ignore everything else
    if (cWatchProperties.size() > 0)
    {
        const char *device = findXMLAttValu(root, "device");
        const char *name = findXMLAttValu(root, "name");
        if (device && name)
        {
            if (cWatchProperties.find(device) == cWatchProperties.end() ||
                    cWatchProperties[device].find(name) == cWatchProperties[device].end())
                return 0;
        }
    }

    if ((!strcmp(tag, "defTextVector")) || (!strcmp(tag, "defNumberVector")) ||
            (!strcmp(tag, "defSwitchVector")) || (!strcmp(tag, "defLightVector")) ||
            (!strcmp(tag, "defBLOBVector")))
        return dp->buildProp(root, errmsg);
    else if (!strcmp(tag, "setTextVector") || !strcmp(tag, "setNumberVector") ||
             !strcmp(tag, "setSwitchVector") || !strcmp(tag, "setLightVector") ||
             !strcmp(tag, "setBLOBVector"))
        return dp->setValue(root, errmsg);

    return INDI_DISPATCH_ERROR;
}


int BaseClientPrivate::deleteDevice(const char *devName, char *errmsg)
{
    for (auto devicei = cDevices.begin(); devicei != cDevices.end();)
    {
        if ((*devicei)->isDeviceNameMatch(devName))
        {
            parent->removeDevice(*devicei);
            delete *devicei;
            devicei = cDevices.erase(devicei);
            return 0;
        }
        else
            ++devicei;
    }

    snprintf(errmsg, MAXRBUF, "Device %s not found", devName);
    return INDI_DEVICE_NOT_FOUND;
}


/* delete the property in the given device, including widgets and data structs.
 * when last property is deleted, delete the device too.
 * if no property name attribute at all, delete the whole device regardless.
 * return 0 if ok, else -1 with reason in errmsg[].
 */
int BaseClientPrivate::delPropertyCmd(XMLEle *root, char *errmsg)
{
    XMLAtt *ap;
    INDI::BaseDevice *dp;

    /* dig out device and optional property name */
    dp = findDev(root, 0, errmsg);
    if (!dp)
        return INDI_DEVICE_NOT_FOUND;

    dp->checkMessage(root);

    ap = findXMLAtt(root, "name");

    /* Delete property if it exists, otherwise, delete the whole device */
    if (ap)
    {
        INDI::Property *rProp = dp->getProperty(valuXMLAtt(ap));
        if (rProp == nullptr)
        {
            // Silently ignore B_ONLY clients.
            if (blobModes.empty() || blobModes.front().blobMode == B_ONLY)
                return 0;

            snprintf(errmsg, MAXRBUF, "Cannot delete property %s as it is not defined yet. Check driver.", valuXMLAtt(ap));
            return -1;
        }
        if (sConnected)
            parent->removeProperty(rProp);
        int errCode = dp->removeProperty(valuXMLAtt(ap), errmsg);

        return errCode;
    }
    // delete the whole device
    else
        return deleteDevice(dp->getDeviceName(), errmsg);
}


INDI::BaseDevice *BaseClientPrivate::findDev(const char *devName, char *errmsg)
{
    auto pos = std::find_if(cDevices.begin(), cDevices.end(), [devName](INDI::BaseDevice * oneDevice)
    {
        return oneDevice->isDeviceNameMatch(devName);
    });

    if (pos != cDevices.end())
        return *pos;

    snprintf(errmsg, MAXRBUF, "Device %s not found", devName);
    return nullptr;
}

/* add new device */
INDI::BaseDevice *BaseClientPrivate::addDevice(XMLEle *dep, char *errmsg)
{
    char *device_name;

    /* allocate new INDI::BaseDriver */
    XMLAtt *ap = findXMLAtt(dep, "device");
    if (!ap)
    {
        strncpy(errmsg, "Unable to find device attribute in XML element. Cannot add device.", MAXRBUF);
        return nullptr;
    }

    INDI::BaseDevice *dp = new INDI::BaseDevice();

    device_name = valuXMLAtt(ap);

    dp->setMediator(parent);
    dp->setDeviceName(device_name);

    cDevices.push_back(dp);

    parent->newDevice(dp);

    /* ok */
    return dp;
}

INDI::BaseDevice *BaseClientPrivate::findDev(XMLEle *root, int create, char *errmsg)
{
    XMLAtt *ap;
    INDI::BaseDevice *dp;
    char *dn;

    /* get device name */
    ap = findXMLAtt(root, "device");
    if (!ap)
    {
        snprintf(errmsg, MAXRBUF, "No device attribute found in element %s", tagXMLEle(root));
        return (nullptr);
    }

    dn = valuXMLAtt(ap);

    if (*dn == '\0')
    {
        snprintf(errmsg, MAXRBUF, "Device name is empty! %s", tagXMLEle(root));
        return (nullptr);
    }

    dp = findDev(dn, errmsg);

    if (dp)
        return dp;

    /* not found, create if ok */
    if (create)
        return (addDevice(root, errmsg));

    snprintf(errmsg, MAXRBUF, "INDI: <%s> no such device %s", tagXMLEle(root), dn);
    return nullptr;
}

/* a general message command received from the device.
 * return 0 if ok, else -1 with reason in errmsg[].
 */
int BaseClientPrivate::messageCmd(XMLEle *root, char *errmsg)
{
    INDI::BaseDevice *dp = findDev(root, 0, errmsg);

    if (dp)
        dp->checkMessage(root);
    else
    {
        XMLAtt *message;
        XMLAtt *time_stamp;

        char msgBuffer[MAXRBUF];

        /* prefix our timestamp if not with msg */
        time_stamp = findXMLAtt(root, "timestamp");

        /* finally! the msg */
        message = findXMLAtt(root, "message");
        if (!message)
        {
            strncpy(errmsg, "No message content found.", MAXRBUF);
            return -1;
        }

        if (time_stamp)
            snprintf(msgBuffer, MAXRBUF, "%s: %s", valuXMLAtt(time_stamp), valuXMLAtt(message));
        else
        {
            char ts[32];
            struct tm *tp;
            time_t t;
            time(&t);
            tp = gmtime(&t);
            strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", tp);
            snprintf(msgBuffer, MAXRBUF, "%s: %s", ts, valuXMLAtt(message));
        }

        parent->newUniversalMessage(msgBuffer);
    }

    return (0);
}


BLOBMode *INDI::BaseClientPrivate::findBLOBMode(const std::string &device, const std::string &property)
{
    for (auto &blob : blobModes)
    {
        if (blob.device == device && (property.empty() || blob.property == property))
            return &blob;
    }

    return nullptr;
}

void BaseClientPrivate::setDriverConnection(bool status, const char *deviceName)
{
    std::lock_guard<std::recursive_mutex> devicesLocker(devicesMutex);
    INDI::BaseDevice *drv = parent->getDevice(deviceName);

    if (!drv)
    {
        IDLog("INDI::BaseClient: Error. Unable to find driver %s\n", deviceName);
        return;
    }

    auto drv_connection = drv->getSwitch(INDI::SP::CONNECTION);

    if (!drv_connection)
        return;

    // If we need to connect
    if (status)
    {
        // If there is no need to do anything, i.e. already connected.
        if (drv_connection->at(0)->getState() == ISS_ON)
            return;

        drv_connection->reset();
        drv_connection->setState(IPS_BUSY);
        drv_connection->at(0)->setState(ISS_ON);
        drv_connection->at(1)->setState(ISS_OFF);

        parent->sendNewSwitch(drv_connection);
    }
    else
    {
        // If there is no need to do anything, i.e. already disconnected.
        if (drv_connection->at(1)->getState() == ISS_ON)
            return;

        drv_connection->reset();
        drv_connection->setState(IPS_BUSY);
        drv_connection->at(0)->setState(ISS_OFF);
        drv_connection->at(1)->setState(ISS_ON);

        parent->sendNewSwitch(drv_connection);
    }
}

}

INDI::BaseClient::BaseClient()
    : d_ptr(new BaseClientPrivate(this))
{ }

INDI::BaseClient::~BaseClient()
{

}

void INDI::BaseClient::setVerbose(bool enable)
{
    D_PTR(BaseClient);
    d->verbose = enable;
}

bool INDI::BaseClient::isVerbose() const
{
    D_PTR(const BaseClient);
    return d->verbose;
}

void INDI::BaseClient::setConnectionTimeout(uint32_t seconds, uint32_t microseconds)
{
    D_PTR(BaseClient);
    d->timeout_sec = seconds;
    d->timeout_us  = microseconds;
}

void INDI::BaseClient::setServer(const char *hostname, unsigned int port)
{
    D_PTR(BaseClient);
    d->cServer = hostname;
    d->cPort   = port;
}

void INDI::BaseClient::watchDevice(const char *deviceName)
{
    D_PTR(BaseClient);
    d->cDeviceNames.insert(deviceName);
}

void INDI::BaseClient::watchProperty(const char *deviceName, const char *propertyName)
{
    D_PTR(BaseClient);
    watchDevice(deviceName);
    d->cWatchProperties[deviceName].insert(propertyName);
}

bool INDI::BaseClient::connectServer()
{
    D_PTR(BaseClient);
    return d->connect();
}

bool INDI::BaseClient::isListenerRunning() const
{
    D_PTR(const BaseClient);
    return d->listenerRunning;
}

bool INDI::BaseClient::connectServerWithin(uint32_t seconds, uint32_t microseconds)
{
    D_PTR(BaseClient);
    return d->connect(std::chrono::seconds(seconds) + std::chrono::microseconds(microseconds));
}

bool INDI::BaseClient::disconnectServer(int exit_code)
{
    D_PTR(BaseClient);
    return d->disconnect(exit_code);
}

// #PS: avoid calling pure virtual method
void INDI::BaseClient::serverDisconnected(int exit_code)
{
    INDI_UNUSED(exit_code);
}

// Not connected once a disconnect has begun, though the listener has yet to clear sConnected: a
// send that gave up disconnects from the caller's thread, which may hold the devices lock the
// listener needs to finish (Codex re-review 2, 3)
bool INDI::BaseClient::isServerConnected() const
{
    D_PTR(const BaseClient);
    return d->sConnected && !d->sAboutToClose;
}

bool INDI::BaseClient::isServerClosing() const
{
    D_PTR(const BaseClient);
    // Until the last connection's listener has finished, as connectServer() waits for (SN-156 3.2b)
    return (d->sConnected && d->sAboutToClose) || (!d->sConnected && d->listenerRunning);
}

void INDI::BaseClient::connectDevice(const char *deviceName)
{
    D_PTR(BaseClient);
    d->setDriverConnection(true, deviceName);
}

void INDI::BaseClient::disconnectDevice(const char *deviceName)
{
    D_PTR(BaseClient);
    d->setDriverConnection(false, deviceName);
}

std::unique_lock<std::recursive_mutex> INDI::BaseClient::lockDevices()
{
    D_PTR(BaseClient);
    return std::unique_lock<std::recursive_mutex>(d->devicesMutex);
}

INDI::BaseDevice *INDI::BaseClient::getDevice(const char *deviceName)
{
    D_PTR(BaseClient);
    std::lock_guard<std::recursive_mutex> devicesLocker(d->devicesMutex);
    for (auto &device : d->cDevices)
    {
        if (device->isDeviceNameMatch(deviceName))
            return device;
    }
    return nullptr;
}

const std::vector<INDI::BaseDevice *> &INDI::BaseClient::getDevices() const
{
    D_PTR(const BaseClient);
    return d->cDevices;
}

const char *INDI::BaseClient::getHost() const
{
    D_PTR(const BaseClient);
    return d->cServer.c_str();
}

int INDI::BaseClient::getPort() const
{
    D_PTR(const BaseClient);
    return d->cPort;
}

void INDI::BaseClient::newUniversalMessage(std::string message)
{
    IDLog("%s\n", message.c_str());
}

void INDI::BaseClient::sendNewText(ITextVectorProperty *tvp)
{
    D_PTR(BaseClient);
    tvp->s = IPS_BUSY;
    IUUserIONewText(&io, d, tvp);
}

void INDI::BaseClient::sendNewText(const char *deviceName, const char *propertyName, const char *elementName,
                                   const char *text)
{
    auto devicesLocker = lockDevices();
    INDI::BaseDevice *drv = getDevice(deviceName);

    if (!drv)
        return;

    auto tvp = drv->getText(propertyName);

    if (!tvp)
        return;

    auto tp = tvp->findWidgetByName(elementName);

    if (!tp)
        return;

    tp->setText(text);

    sendNewText(tvp);
}

void INDI::BaseClient::sendNewNumber(INumberVectorProperty *nvp)
{
    D_PTR(BaseClient);
    nvp->s = IPS_BUSY;
    IUUserIONewNumber(&io, d, nvp);
}

void INDI::BaseClient::sendNewNumber(const char *deviceName, const char *propertyName, const char *elementName,
                                     double value)
{
    auto devicesLocker = lockDevices();
    INDI::BaseDevice *drv = getDevice(deviceName);

    if (!drv)
        return;

    auto nvp = drv->getNumber(propertyName);

    if (!nvp)
        return;

    auto np = nvp->findWidgetByName(elementName);

    if (!np)
        return;

    np->setValue(value);

    sendNewNumber(nvp);
}

void INDI::BaseClient::sendNewSwitch(ISwitchVectorProperty *svp)
{
    D_PTR(BaseClient);
    svp->s = IPS_BUSY;
    IUUserIONewSwitch(&io, d, svp);
}

void INDI::BaseClient::sendNewSwitch(const char *deviceName, const char *propertyName, const char *elementName)
{
    auto devicesLocker = lockDevices();
    INDI::BaseDevice *drv = getDevice(deviceName);

    if (!drv)
        return;

    auto svp = drv->getSwitch(propertyName);

    if (!svp)
        return;

    auto sp = svp->findWidgetByName(elementName);

    if (!sp)
        return;

    sp->setState(ISS_ON);

    sendNewSwitch(svp);
}

void INDI::BaseClient::startBlob(const char *devName, const char *propName, const char *timestamp)
{
    D_PTR(BaseClient);
    IUUserIONewBLOBStart(&io, d, devName, propName, timestamp);
}

void INDI::BaseClient::sendOneBlob(IBLOB *bp)
{
    D_PTR(BaseClient);
    IUUserIOBLOBContextOne(
        &io, d,
        bp->name, bp->size, bp->bloblen, bp->blob, bp->format
    );
}

void INDI::BaseClient::sendOneBlob(const char *blobName, unsigned int blobSize, const char *blobFormat,
                                   void *blobBuffer)
{
    D_PTR(BaseClient);
    IUUserIOBLOBContextOne(
        &io, d,
        blobName, blobSize, blobSize, blobBuffer, blobFormat
    );
}

void INDI::BaseClient::finishBlob()
{
    D_PTR(BaseClient);
    IUUserIONewBLOBFinish(&io, d);
}

void INDI::BaseClient::setBLOBMode(BLOBHandling blobH, const char *dev, const char *prop)
{
    D_PTR(BaseClient);
    if (!dev[0])
        return;

    BLOBMode *bMode = d->findBLOBMode(std::string(dev), (prop ? std::string(prop) : std::string()));

    if (bMode == nullptr)
    {
        BLOBMode newMode;
        newMode.device   = std::string(dev);
        newMode.property = (prop ? std::string(prop) : std::string());
        newMode.blobMode = blobH;
        d->blobModes.push_back(std::move(newMode));
    }
    else
    {
        // If nothing changed, nothing to to do
        if (bMode->blobMode == blobH)
            return;

        bMode->blobMode = blobH;
    }

    IUUserIOEnableBLOB(&io, d, dev, prop, blobH);
}

BLOBHandling INDI::BaseClient::getBLOBMode(const char *dev, const char *prop)
{
    D_PTR(BaseClient);
    BLOBHandling bHandle = B_ALSO;

    BLOBMode *bMode = d->findBLOBMode(dev, (prop ? std::string(prop) : std::string()));

    if (bMode)
        bHandle = bMode->blobMode;

    return bHandle;
}

bool INDI::BaseClient::getDevices(std::vector<INDI::BaseDevice *> &deviceList, uint16_t driverInterface )
{
    D_PTR(BaseClient);
    std::lock_guard<std::recursive_mutex> devicesLocker(d->devicesMutex);
    for (INDI::BaseDevice *device : d->cDevices)
    {
        if (device->getDriverInterface() & driverInterface)
            deviceList.push_back(device);
    }

    return (deviceList.size() > 0);
}
void INDI::BaseClient::setResolverForTests(std::function<bool(const std::string &, uint32_t *)> resolve)
{
    std::lock_guard<std::mutex> locker(sTestResolverMutex);
    sTestResolver = std::move(resolve);
}
