#ifndef _MINIEAP_PLATFORM_H
#define _MINIEAP_PLATFORM_H

#if defined(_WIN32)
#define MINIEAP_WINDOWS 1

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>

#ifndef IFNAMSIZ
#define IFNAMSIZ 256
#endif

#else

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>

#endif

#endif
