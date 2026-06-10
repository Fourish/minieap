#ifndef TYPES_H
#define TYPES_H
typedef unsigned char *POINTER;

#ifdef _WIN32
#include <windef.h>
#else
typedef unsigned char BYTE;
typedef unsigned char UCHAR;
typedef unsigned short int WORD;
typedef int LONG;
typedef unsigned int DWORD;
#endif

typedef unsigned int UINT4;
#endif
