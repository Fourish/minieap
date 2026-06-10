#### Platform-derived settings ####

HOST_UNAME ?= $(shell uname -s)
HOST_IS_LINUX := $(if $(filter Linux,$(HOST_UNAME)),true,false)
HOST_IS_MINGW := $(if $(findstring MINGW,$(HOST_UNAME)),true,false)

PLATFORM_CFLAGS :=
PLATFORM_LDFLAGS :=
PLATFORM_LIBS :=

SELECTED_IF_IMPL_MODULE :=

ifeq ($(HOST_IS_LINUX),true)
PLATFORM_LDFLAGS += -T minieap_init_func.lds
endif

ifeq ($(HOST_IS_MINGW),true)
PLATFORM_LIBS += -lws2_32 -liphlpapi
ifeq ($(ENABLE_ICONV),true)
PLATFORM_LIBS += -liconv
endif
NPCAP_DLL ?= /c/Windows/System32/wpcap.dll
LIBPCAP_LDFLAGS ?= $(NPCAP_DLL)
endif

ifeq ($(IF_IMPL_MODULE),auto)
ifeq ($(HOST_IS_LINUX),true)
SELECTED_IF_IMPL_MODULE := if_impl_sockraw
else
SELECTED_IF_IMPL_MODULE := if_impl_libpcap
endif
else
SELECTED_IF_IMPL_MODULE := $(IF_IMPL_MODULE)
endif

LIBPCAP_LDFLAGS ?= -lpcap

ifneq ($(SELECTED_IF_IMPL_MODULE),)
PLUGIN_MODULES += $(SELECTED_IF_IMPL_MODULE)
endif
