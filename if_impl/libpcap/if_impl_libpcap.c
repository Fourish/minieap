/*
 * Implement packet sending/receiving by libpcap.
 * It's portable but the program size (+ libpcap)
 * is considerably larger.
 */
#include "if_impl.h"
#include "minieap_common.h"
#include "logging.h"
#include "minieap_platform.h"

#include <pcap.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <iphlpapi.h>
#include <windows.h>
#endif

typedef struct _if_impl_libpcap_priv {
    int promisc;
    char ifname[IFNAMSIZ];
    short proto;
    pcap_t* pcapdev;
    void (*handler)(ETH_EAP_FRAME* frame); /* Packet handler */
} libpcap_priv;

#define PRIV ((libpcap_priv*)(this->priv))

static int pcap_name_matches(const pcap_if_t* dev, const char* ifname) {
    if (dev->name != NULL &&
            (strcmp(dev->name, ifname) == 0 || strstr(dev->name, ifname) != NULL)) {
        return TRUE;
    }

    return dev->description != NULL &&
           (strcmp(dev->description, ifname) == 0 || strstr(dev->description, ifname) != NULL);
}

#ifdef _WIN32
static int wide_text_matches(const wchar_t* wide, const char* text) {
    if (wide == NULL || text == NULL) {
        return FALSE;
    }

    int len = WideCharToMultiByte(CP_UTF8, 0, wide, -1, NULL, 0, NULL, NULL);
    if (len <= 0) {
        return FALSE;
    }

    char* utf8 = (char*)malloc(len);
    if (utf8 == NULL) {
        return FALSE;
    }

    int matched = FALSE;
    if (WideCharToMultiByte(CP_UTF8, 0, wide, -1, utf8, len, NULL, NULL) > 0) {
        matched = (strcmp(text, utf8) == 0 || strstr(text, utf8) != NULL);
    }

    free(utf8);
    return matched;
}

static int adapter_matches_ifname(const IP_ADAPTER_ADDRESSES* adapter, const char* ifname) {
    if (adapter == NULL || ifname == NULL) {
        return FALSE;
    }

    if (adapter->AdapterName != NULL &&
            (strcmp(ifname, adapter->AdapterName) == 0 || strstr(ifname, adapter->AdapterName) != NULL)) {
        return TRUE;
    }

    return wide_text_matches(adapter->FriendlyName, ifname) ||
           wide_text_matches(adapter->Description, ifname);
}

static int find_adapter_guid_for_ifname(const char* ifname, char* guid_buf, int buflen) {
    ULONG buf_len = 15 * 1024;
    ULONG ret;
    IP_ADAPTER_ADDRESSES* adapters = NULL;

    for (int i = 0; i < 3; i++) {
        adapters = (IP_ADAPTER_ADDRESSES*)malloc(buf_len);
        if (adapters == NULL) {
            return FALSE;
        }

        ret = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_ALL_INTERFACES,
                                   NULL, adapters, &buf_len);
        if (ret == NO_ERROR) {
            break;
        }

        free(adapters);
        adapters = NULL;
        if (ret != ERROR_BUFFER_OVERFLOW) {
            return FALSE;
        }
    }

    if (adapters == NULL) {
        return FALSE;
    }

    int found = FALSE;
    for (IP_ADAPTER_ADDRESSES* adapter = adapters; adapter != NULL; adapter = adapter->Next) {
        if (adapter_matches_ifname(adapter, ifname) && adapter->AdapterName != NULL) {
            strncpy(guid_buf, adapter->AdapterName, buflen - 1);
            guid_buf[buflen - 1] = 0;
            found = TRUE;
            break;
        }
    }

    free(adapters);
    return found;
}
#endif

static void libpcap_resolve_ifname(const char* ifname, char* buf, int buflen) {
#ifdef _WIN32
    pcap_if_t* alldevs = NULL;
    char err_buf[PCAP_ERRBUF_SIZE] = {0};
    char adapter_guid[IFNAMSIZ] = {0};

    find_adapter_guid_for_ifname(ifname, adapter_guid, sizeof(adapter_guid));

    if (pcap_findalldevs(&alldevs, err_buf) == 0) {
        for (pcap_if_t* dev = alldevs; dev != NULL; dev = dev->next) {
            if (pcap_name_matches(dev, ifname) ||
                    (adapter_guid[0] != 0 && dev->name != NULL && strstr(dev->name, adapter_guid) != NULL)) {
                strncpy(buf, dev->name, buflen - 1);
                buf[buflen - 1] = 0;
                pcap_freealldevs(alldevs);
                return;
            }
        }
        pcap_freealldevs(alldevs);
    }
#endif

    strncpy(buf, ifname, buflen - 1);
    buf[buflen - 1] = 0;
}

RESULT libpcap_list_devices(struct _if_impl* this) {
    pcap_if_t* alldevs = NULL;
    pcap_if_t* dev = NULL;
    char err_buf[PCAP_ERRBUF_SIZE] = {0};
    int count = 0;

    (void)this;

    if (pcap_findalldevs(&alldevs, err_buf) < 0) {
        PR_ERR("libpcap 网卡列表获取失败：%s", err_buf);
        return FAILURE;
    }

    PR_RAW("当前 libpcap 可用网卡设备：\n\n");
    for (dev = alldevs; dev != NULL; dev = dev->next) {
        count++;
        PR_RAW("    %s", dev->name ? dev->name : "(unknown)");
        if (dev->description != NULL) {
            PR_RAW(" (%s)", dev->description);
        }
        PR_RAW("\n");
    }

    if (count == 0) {
        PR_RAW("    未找到可用设备\n");
    }

    pcap_freealldevs(alldevs);
    return SUCCESS;
}

static void libpcap_packet_handler(uint8_t* vthis, const struct pcap_pkthdr* pkthdr, const uint8_t* packet) {
    ETH_EAP_FRAME _frame;
    IF_IMPL* this = (IF_IMPL*)vthis;

    _frame.buffer_len = _frame.actual_len = pkthdr->caplen;
    _frame.content = (uint8_t*)packet;
    PRIV->handler(&_frame);
}

RESULT libpcap_set_ifname(struct _if_impl* this, const char* ifname) {
    libpcap_resolve_ifname(ifname, PRIV->ifname, IFNAMSIZ);
    return SUCCESS;
}

RESULT libpcap_get_ifname(struct _if_impl* this, char* buf, int buflen) {
    if (buflen < strnlen(PRIV->ifname, IFNAMSIZ)) {
        return FAILURE;
    }
    strncpy(buf, PRIV->ifname, buflen);
    return SUCCESS;
}

RESULT libpcap_setup_capture_params(struct _if_impl* this, unsigned short eth_protocol, int promisc) {
    PRIV->proto = eth_protocol;
    PRIV->promisc = promisc;
    return SUCCESS;
}

RESULT libpcap_prepare_interface(struct _if_impl* this) {
    char _err_buf[PCAP_ERRBUF_SIZE] = {0};
    PRIV->pcapdev = pcap_open_live(PRIV->ifname, FRAME_BUF_SIZE, PRIV->promisc, 100, _err_buf);
    if (PRIV->pcapdev == NULL) {
        PR_ERR("libpcap 打开设备失败： %s", _err_buf);
        return FAILURE;
    }

    char _filter_str[30] = {0};
    struct bpf_program _bpf;
    sprintf(_filter_str, "ether proto 0x%hx", PRIV->proto);
    if (pcap_compile(PRIV->pcapdev, &_bpf, _filter_str, 0, 0) < 0) {
        PR_ERR("libpcap 过滤器编译失败");
        return FAILURE;
    }

    if (pcap_setfilter(PRIV->pcapdev, &_bpf) < 0) {
        PR_ERR("libpcap 过滤器设置失败");
        return FAILURE;
    }
    return SUCCESS;
}

RESULT libpcap_start_capture(struct _if_impl* this) {
    pcap_loop(PRIV->pcapdev, -1, libpcap_packet_handler, (uint8_t*)this);
    return SUCCESS; /* No use if it's blocking... */
}

RESULT libpcap_stop_capture(struct _if_impl* this) {
    if (PRIV->pcapdev) {
        pcap_breakloop(PRIV->pcapdev);
        return SUCCESS;
    } else {
        return FAILURE;
    }
}

RESULT libpcap_send_frame(struct _if_impl* this, ETH_EAP_FRAME* frame) {
    if (!PRIV->pcapdev || pcap_sendpacket(PRIV->pcapdev, frame->content, frame->actual_len) < 0) {
        return FAILURE;
    }
    return SUCCESS;
}

void libpcap_set_frame_handler(struct _if_impl* this, void (*handler)(ETH_EAP_FRAME* frame)) {
    PRIV->handler = handler;
}

void libpcap_destroy(IF_IMPL* this) {
    if (PRIV->pcapdev) pcap_close(PRIV->pcapdev);
    free(PRIV);
    free(this);
}

IF_IMPL* libpcap_new() {
    IF_IMPL* this = (IF_IMPL*)malloc(sizeof(IF_IMPL));
    if (this == NULL) {
        PR_ERRNO("libpcap 主结构内存分配失败");
        return NULL;
    }
    memset(this, 0, sizeof(IF_IMPL));

    /* The priv pointer in if_impl.h is a libpcap_priv* here */
    this->priv = (libpcap_priv*)malloc(sizeof(libpcap_priv));
    if (this->priv == NULL) {
        PR_ERRNO("libpcap 私有结构内存分配失败");
        free(this);
        return NULL;
    }
    memset(this->priv, 0, sizeof(libpcap_priv));

    this->set_ifname = libpcap_set_ifname;
    this->get_ifname = libpcap_get_ifname;
    this->destroy = libpcap_destroy;
    this->setup_capture_params = libpcap_setup_capture_params;
    this->prepare_interface = libpcap_prepare_interface;
    this->start_capture = libpcap_start_capture;
    this->stop_capture = libpcap_stop_capture;
    this->send_frame = libpcap_send_frame;
    this->set_frame_handler = libpcap_set_frame_handler;
    this->list_devices = libpcap_list_devices;
    this->name = "libpcap";
    this->description = "采用 libpcap 进行通信的可移植网络接口模块";
    return this;
}
IF_IMPL_INIT(libpcap_new)
