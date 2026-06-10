#include "minieap_common.h"
#include "linkedlist.h"
#include "logging.h"
#include "misc.h"
#include "sched_alarm.h"

#include <limits.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#include <signal.h>
#endif
#include <stdlib.h>

#ifdef _WIN32
typedef struct _alarm_event {
    ULONGLONG due_time;
    int id;
    void (*func)(void*);
    void* user;
} ALARM_EVENT;

static LIST_ELEMENT* g_alarm_list = NULL;
static CRITICAL_SECTION g_alarm_lock;
static HANDLE g_alarm_wakeup = NULL;
static HANDLE g_alarm_thread = NULL;
static DWORD g_alarm_thread_id = 0;
static int g_last_id = 0;
static int g_alarm_shutdown = FALSE;
static int g_alarm_initialized = FALSE;

static DWORD get_next_timeout_locked() {
    ULONGLONG now = GetTickCount64();
    ULONGLONG min_due = ULLONG_MAX;

    for (LIST_ELEMENT* curr = g_alarm_list; curr != NULL; curr = curr->next) {
        ALARM_EVENT* event = (ALARM_EVENT*)curr->content;
        if (event->due_time < min_due) {
            min_due = event->due_time;
        }
    }

    if (min_due == ULLONG_MAX) {
        return INFINITE;
    }
    if (min_due <= now) {
        return 0;
    }

    ULONGLONG timeout = min_due - now;
    return timeout > (INFINITE - 1) ? (INFINITE - 1) : (DWORD)timeout;
}

static LIST_ELEMENT* take_due_events_locked() {
    ULONGLONG now = GetTickCount64();
    LIST_ELEMENT* due = NULL;
    LIST_ELEMENT** curr = &g_alarm_list;

    while (*curr != NULL) {
        LIST_ELEMENT* node = *curr;
        ALARM_EVENT* event = (ALARM_EVENT*)node->content;
        if (event->due_time <= now) {
            *curr = node->next;
            node->next = due;
            due = node;
        } else {
            curr = &node->next;
        }
    }

    return due;
}

static void fire_due_events(LIST_ELEMENT* due) {
    while (due != NULL) {
        LIST_ELEMENT* node = due;
        ALARM_EVENT* event = (ALARM_EVENT*)node->content;
        due = due->next;

        event->func(event->user);
        free(event);
        free(node);
    }
}

static DWORD WINAPI alarm_thread_main(LPVOID unused) {
    (void)unused;

    while (TRUE) {
        EnterCriticalSection(&g_alarm_lock);
        if (g_alarm_shutdown) {
            LeaveCriticalSection(&g_alarm_lock);
            break;
        }
        DWORD timeout = get_next_timeout_locked();
        LeaveCriticalSection(&g_alarm_lock);

        DWORD wait_result = WaitForSingleObject(g_alarm_wakeup, timeout);
        if (wait_result == WAIT_OBJECT_0) {
            continue;
        }

        EnterCriticalSection(&g_alarm_lock);
        LIST_ELEMENT* due = take_due_events_locked();
        LeaveCriticalSection(&g_alarm_lock);

        fire_due_events(due);
    }

    return 0;
}

RESULT sched_alarm_init() {
    if (g_alarm_initialized) {
        return SUCCESS;
    }

    InitializeCriticalSection(&g_alarm_lock);
    g_alarm_wakeup = CreateEvent(NULL, FALSE, FALSE, NULL);
    if (g_alarm_wakeup == NULL) {
        DeleteCriticalSection(&g_alarm_lock);
        PR_ERR("Windows 定时器事件创建失败");
        return FAILURE;
    }

    g_alarm_shutdown = FALSE;
    g_alarm_thread = CreateThread(NULL, 0, alarm_thread_main, NULL, 0, &g_alarm_thread_id);
    if (g_alarm_thread == NULL) {
        CloseHandle(g_alarm_wakeup);
        DeleteCriticalSection(&g_alarm_lock);
        PR_ERR("Windows 定时器线程创建失败");
        return FAILURE;
    }

    g_alarm_initialized = TRUE;
    return SUCCESS;
}

void sched_alarm_destroy() {
    if (!g_alarm_initialized) {
        return;
    }

    EnterCriticalSection(&g_alarm_lock);
    g_alarm_shutdown = TRUE;
    SetEvent(g_alarm_wakeup);
    LeaveCriticalSection(&g_alarm_lock);

    if (GetCurrentThreadId() != g_alarm_thread_id) {
        WaitForSingleObject(g_alarm_thread, INFINITE);
    }
    CloseHandle(g_alarm_thread);
    CloseHandle(g_alarm_wakeup);

    list_destroy(&g_alarm_list, TRUE);
    DeleteCriticalSection(&g_alarm_lock);

    g_alarm_thread = NULL;
    g_alarm_thread_id = 0;
    g_alarm_wakeup = NULL;
    g_alarm_initialized = FALSE;
}

static int alarm_event_id_node_cmpfunc(void* id, void* node) {
    return (*(int*)id == ((ALARM_EVENT*)node)->id) ? 0 : 1;
}

void unschedule_alarm(int id) {
    if (!g_alarm_initialized) {
        return;
    }

    EnterCriticalSection(&g_alarm_lock);
    remove_data(&g_alarm_list, &id, alarm_event_id_node_cmpfunc, TRUE);
    SetEvent(g_alarm_wakeup);
    LeaveCriticalSection(&g_alarm_lock);
}

int schedule_alarm(int secs, void (*func)(void*), void* user) {
    if (!g_alarm_initialized && IS_FAIL(sched_alarm_init())) {
        return -1;
    }

    ALARM_EVENT* event = (ALARM_EVENT*)malloc(sizeof(ALARM_EVENT));
    if (event == NULL) {
        PR_ERR("无法为 Windows 闹钟事件分配内存");
        return -1;
    }

    EnterCriticalSection(&g_alarm_lock);
    event->id = ++g_last_id;
    event->due_time = GetTickCount64() + (ULONGLONG)secs * 1000;
    event->func = func;
    event->user = user;
    insert_data(&g_alarm_list, event);
    SetEvent(g_alarm_wakeup);
    int id = event->id;
    LeaveCriticalSection(&g_alarm_lock);

    return id;
}

#else

typedef struct _alarm_event {
    int remaining;
    int id;
    int marked_delete;
    void (*func)(void*);
    void* user;
} ALARM_EVENT;

static LIST_ELEMENT* g_alarm_list = NULL;
static LIST_ELEMENT* g_alarm_list_add_temp = NULL;
static int g_last_id = 0;
static int g_ringing = 0;
static int g_last_set_time = 0;

#ifdef DEBUG
static void print_list(LIST_ELEMENT** list) {
    ALARM_EVENT* elem;
    LIST_ELEMENT** ref = list;
    while (*ref) {
        PR_DBG("List print: node at %p", *ref);
        PR_DBG("    next at %p", (*ref)->next);
        PR_DBG("    content at %p", (*ref)->content);
        elem = (*ref)->content;
        PR_DBG("    remain %d", elem->remaining);
        PR_DBG("    id %d", elem->id);
        PR_DBG("    marked delete %d", elem->marked_delete);
        PR_DBG("    func %p", elem->func);
        PR_DBG("    user %p", elem->user);
        ref = &(*ref)->next;
    }
    PR_DBG("List print end.");
}
#endif

static void set_alarm(int time) {
    alarm(time);
    g_last_set_time = time;
}

static int find_min_remaining(LIST_ELEMENT* list) {
    LIST_ELEMENT* _curr;
    int _min = INT_MAX;

    for (_curr = list; _curr; _curr = _curr->next) {
#define CURR ((ALARM_EVENT*)_curr->content)
        if (CURR->remaining != 0 && CURR->remaining< _min) {
            _min = CURR->remaining;
        }
    }
    return _min;
}

static void update_remaining_single(void* alarm_event, void* secs) {
#define EVENT ((ALARM_EVENT*)alarm_event)
    EVENT->remaining -= *(int*)secs;
}

static void fire_single(void* alarm_event, void* unused) {
    if (EVENT->remaining <= 0) {
        EVENT->func(EVENT->user);
    }
}

/* cmpfunc: 0 = match (should be cleaned / not valid), other = unmatch */
static int alarm_valid_cmpfunc(void* unused, void* alarm_event) {
    return EVENT->remaining > 0 && EVENT->marked_delete == FALSE;
}

void alarm_sig_handler(int sig) {
    g_ringing = TRUE;
#ifdef DEBUG
    PR_DBG("RING!");
    print_list(&g_alarm_list);
#endif

    /* We need to avoid maniputing the alarm list during traverse,so
     * 1. Update all the remaining time fields before calling user func
     *    to make sure schedule_alarm works.
     *    Or find_min_remaining in user func may return some value that
     *    will expire just in this triggered alarm.
     * 2. Call user func, and prevent removing/adding nodes during this process.
     *    This will ensure the list's integrity during traversing.
     * 3. Apply deletion / insertion, clean up expired alarms.
     */
    list_traverse(g_alarm_list, update_remaining_single, &g_last_set_time);
    list_traverse(g_alarm_list, fire_single, NULL);

    /* Clean up expired and mark-as-delete alarms */
    remove_data(&g_alarm_list, NULL, alarm_valid_cmpfunc, TRUE);

    /* Append newly scheduled alarms */
    list_concat(&g_alarm_list, g_alarm_list_add_temp);
    /* Prepare for further new lists */
    g_alarm_list_add_temp = NULL;

    int _curr_remaining = find_min_remaining(g_alarm_list);
    set_alarm(_curr_remaining);

#ifdef DEBUG
    PR_DBG("RING END!");
    print_list(&g_alarm_list);
#endif
    g_ringing = FALSE;
}

RESULT sched_alarm_init() {
    signal(SIGALRM, alarm_sig_handler);
    return SUCCESS;
}

void sched_alarm_destroy() {
    list_destroy(&g_alarm_list, TRUE);
    alarm(0);
}

static void alarm_mark_as_delete_single(void* alarm_event, void* id) {
    if (EVENT->id == *(int*)id) {
        EVENT->marked_delete = TRUE;
    }
}

static int alarm_event_id_node_cmpfunc(void* id, void* node) {
    if (*(int*)id == ((ALARM_EVENT*)node)->id) {
        return 0;
    }
    return 1;
}

void unschedule_alarm(int id) {
    if (g_ringing) {
        list_traverse(g_alarm_list, alarm_mark_as_delete_single, &id);
#ifdef DEBUG
        PR_DBG("Marked event id = %d as deletion", id);
        print_list(&g_alarm_list);
#endif
    } else {
        remove_data(&g_alarm_list, &id, alarm_event_id_node_cmpfunc, TRUE);
#ifdef DEBUG
        PR_DBG("Removed event id = %d", id);
        print_list(&g_alarm_list);
#endif
    }
}

int schedule_alarm(int secs, void (*func)(void*), void* user) {
    ALARM_EVENT* _event = (ALARM_EVENT*)malloc(sizeof(ALARM_EVENT));
    if (_event == NULL) {
        PR_ERR("无法为闹钟事件分配内存");
        return -1;
    }
    _event->remaining = secs;
    _event->id = ++g_last_id;
    _event->func = func;
    _event->user = user;
    _event->marked_delete = FALSE;

    if (g_ringing) {
        /* It's ringing. Do not reset alarm here. The signal handler will do this */
        insert_data(&g_alarm_list_add_temp, _event);
#ifdef DEBUG
        PR_DBG("Pending new alarm event insertion");
        print_list(&g_alarm_list_add_temp);
#endif
    } else {
        /* Not ringing. Time to next alarm should be obtained by alarm(0) */
        int _curr_remaining = alarm(0);
        /* When there is no alarm set, alarm(0) would be 0. Fix to INT_MAX for comparsion */
        if (_curr_remaining == 0) _curr_remaining = INT_MAX;
        /* Reset since we stopped the alarm half way. */
        set_alarm(_curr_remaining < secs ? _curr_remaining : secs);
        insert_data(&g_alarm_list, _event);
#ifdef DEBUG
        PR_DBG("New alarm event added");
        print_list(&g_alarm_list);
#endif
    }
    return _event->id;
}

#endif
