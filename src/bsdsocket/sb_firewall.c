/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * The firewall's settings — see sb_firewall.h.
 *
 * The file is read here and not through prefs_open(): that one cannot say
 * whether a file is missing (the firewall is off) or cannot be read (nothing
 * may change), and it hands out a line that is too long as two, which would
 * cut a port number in half: "5900" read as 59 opens the wrong port.
 */

#include "sb_base.h"

#include <dos/dos.h>
#include <dos/dosextens.h>
#include <proto/dos.h> /* __NOLIBBASE__ (sb_base.h): DOSBase is a local below */

#include <debug.h>
#include <prefs.h>
#include <strutil.h>
#include <string.h>

#include <lwip/ip4_addr.h>
#include <lwip/prot/ip.h>

#include "netstack.h"
#include "netstack_fw.h"
#include "sb_firewall.h"

#define SB_FW_FILE     "ENV:netstack.prefs"
#define SB_FW_LINE     300 /* with the NUL, as struct prefs_file */
#define SB_FW_LOG_SECS 60
#define SB_FW_EXPIRE_SECS 60

static ULONG sbFwSecs;   /* since the last log line */
static ULONG sbFwExpire; /* since the last ns_fw_expire() */
static ULONG sbFwLogged; /* blocked, as that line had it */

static void sb_fw_ports(const char *key, const char *val, struct NsFwRange *r, u8_t *n)
{
    const char *entry;
    int len;
    unsigned short from, to;
    int res;

    while ((res = fw_ports_next(&val, &from, &to, &entry, &len)) != 0)
    {
        char text[24];
        strlcpy(text, entry, (ULONG)len < sizeof(text) ? (ULONG)len + 1 : sizeof(text));
        if (res < 0)
            SB_LOG(NS_LOG_WARNING, "netstack.prefs: bad port '%s' in %s, left out", text, key);
        else if (*n >= FW_PORTS_MAX)
            SB_LOG(NS_LOG_WARNING, "netstack.prefs: more than %ld entries in %s, '%s' left out",
                   (LONG)FW_PORTS_MAX, key, text);
        else
        {
            r[*n].from = from;
            r[*n].to = to;
            (*n)++;
        }
    }
}

static void sb_fw_key(struct NsFwRules *r, const char *key, const char *val)
{
    BOOL b;

    if (_Stricmp((CONST_STRPTR)key, (CONST_STRPTR) "FIREWALL") == 0)
    {
        b = FALSE;
        if (!prefs_bool(val, &b))
            SB_LOG(NS_LOG_WARNING, "netstack.prefs: bad FIREWALL '%s', the firewall is off", val);
        r->on = b != FALSE;
    }
    else if (_Stricmp((CONST_STRPTR)key, (CONST_STRPTR) "FIREWALL_LOCAL") == 0)
    {
        b = FALSE; /* unreadable: the stricter of the two */
        if (!prefs_bool(val, &b))
            SB_LOG(NS_LOG_WARNING, "netstack.prefs: bad FIREWALL_LOCAL '%s', taken as no", val);
        r->local = b != FALSE;
    }
    else if (_Stricmp((CONST_STRPTR)key, (CONST_STRPTR) "FIREWALL_TCP") == 0)
        sb_fw_ports(key, val, r->tcp, &r->ntcp);
    else if (_Stricmp((CONST_STRPTR)key, (CONST_STRPTR) "FIREWALL_UDP") == 0)
        sb_fw_ports(key, val, r->udp, &r->nudp);
}

/* One line, put together from what Read() delivers */
struct SbFwLine
{
    char text[SB_FW_LINE];
    ULONG len;
    BOOL bad; /* longer than text, or with a NUL in it: left out as a whole */
};

static void sb_fw_line(struct NsFwRules *r, struct SbFwLine *l)
{
    char *key, *val;

    l->text[l->len] = '\0';
    if (prefs_split(l->text, &key, &val))
    {
        if (!l->bad)
            sb_fw_key(r, key, val);
        else if (_Strnicmp((CONST_STRPTR)key, (CONST_STRPTR) "FIREWALL", 8) == 0)
            SB_LOG(NS_LOG_WARNING, "netstack.prefs: the %s line is too long, left out", key);
    }
    l->len = 0;
    l->bad = FALSE;
}

/* 0, or an AmigaDOS error: the file could not be read to its end. Read() and
 * not FGets(): that one returns NULL for the end and for an error, and leaves
 * it to IoErr(), which nobody clears for it. */
static LONG sb_fw_read(struct NsFwRules *r)
{
    memset(r, 0, sizeof(*r));
    r->local = 1;

    struct DosLibrary *DOSBase = (struct DosLibrary *)OpenLibrary((CONST_STRPTR) "dos.library", 36);
    if (DOSBase == NULL)
        return ERROR_NO_FREE_STORE;

    /* no requester ("Please insert volume ENV:") on the stack task: every
     * timer of the stack would wait for the click */
    struct Process *me = (struct Process *)FindTask(NULL);
    APTR win = me->pr_WindowPtr;
    me->pr_WindowPtr = (APTR)-1;

    LONG err = 0;
    BPTR fh = Open((CONST_STRPTR)SB_FW_FILE, MODE_OLDFILE);
    if (fh == 0)
    {
        err = IoErr();
        if (err == ERROR_OBJECT_NOT_FOUND)
            err = 0; /* no file: the defaults */
        else if (err == 0)
            err = ERROR_OBJECT_IN_USE; /* a handler that gave no reason */
    }
    else
    {
        char buf[256];
        LONG n;
        struct SbFwLine l;
        l.len = 0;
        l.bad = FALSE;

        while ((n = Read(fh, buf, sizeof(buf))) > 0)
        {
            for (LONG i = 0; i < n; i++)
            {
                if (buf[i] == '\n')
                    sb_fw_line(r, &l);
                else if (buf[i] == '\0' || l.len >= sizeof(l.text) - 1)
                    l.bad = TRUE;
                else
                    l.text[l.len++] = buf[i];
            }
        }
        if (n < 0)
        {
            err = IoErr();
            if (err == 0)
                err = ERROR_SEEK_ERROR; /* as above: it must not pass for the end */
        }
        else
            sb_fw_line(r, &l); /* a last line without a line end */
        Close(fh);
    }
    me->pr_WindowPtr = win;
    CloseLibrary((struct Library *)DOSBase);
    return err;
}

LONG sb_fw_load(LONG *err)
{
    struct NsFwRules r;

    *err = sb_fw_read(&r);
    if (*err != 0)
    {
        SB_LOG(NS_LOG_ERR, "firewall: cannot read " SB_FW_FILE " (error %ld), it stays %s", *err,
               NS_FW_ON() ? "on" : "off");
        return NETCTL_ERR_FILE;
    }

    netstack_lock();
    BOOL was = NS_FW_ON();
    ns_fw_set(&r);
    netstack_unlock();

    if (r.on)
        SB_LOG(NS_LOG_NOTICE, "firewall on: local network %s, open: %lu TCP and %lu UDP entries",
               r.local ? "allowed" : "not allowed", (ULONG)r.ntcp, (ULONG)r.nudp);
    else if (was)
        SB_LOG(NS_LOG_NOTICE, "firewall off");
    return NETCTL_OK;
}

void sb_fw_start(void)
{
    LONG err;

    netstack_lock();
    ns_fw_reset();
    netstack_unlock();
    sbFwSecs = SB_FW_LOG_SECS; /* the first block is reported at once */
    sbFwLogged = 0;
    sbFwExpire = 0;
    sb_fw_load(&err);
}

void sb_fw_status(LONG *on, ULONG *blocked)
{
    netstack_lock();
    *on = NS_FW_ON() ? 1 : 0;
    *blocked = ns_fw.blocked;
    netstack_unlock();
}

void sb_fw_second(void)
{
    if (++sbFwExpire >= SB_FW_EXPIRE_SECS)
    {
        sbFwExpire = 0;
        netstack_lock();
        ns_fw_expire();
        netstack_unlock();
    }

    if (sbFwSecs < SB_FW_LOG_SECS)
    {
        sbFwSecs++;
        return;
    }

    netstack_lock();
    ULONG blocked = ns_fw.blocked;
    ip4_addr_t from;
    ip4_addr_set_u32(&from, ns_fw.lastAddr);
    u16_t port = ns_fw.lastPort;
    BOOL tcp = ns_fw.lastProto == IP_PROTO_TCP;
    netstack_unlock();

    if (blocked == sbFwLogged)
        return;

    char addr[16];
    ip4addr_ntoa_r(&from, addr, sizeof(addr));
    SB_LOG(NS_LOG_NOTICE, "firewall: %lu blocked, last %s port %lu from %s", blocked - sbFwLogged,
           tcp ? "TCP" : "UDP", (ULONG)port, addr);
    sbFwLogged = blocked;
    sbFwSecs = 0;
}
