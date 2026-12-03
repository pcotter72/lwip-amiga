/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * The port lists of the firewall (FIREWALL_TCP / FIREWALL_UDP in
 * netstack.prefs): "21, 80, 5900-5910". One reader for the library and for
 * the settings program, so that both refuse the same entries. Plain C, no
 * library calls, nothing is written to the string.
 */

#ifndef FW_PORTS_H
#define FW_PORTS_H

#define FW_PORTS_MAX 32 /* entries per protocol, a range counts as one */

/* 1 to 65535, decimal digits only; 0 when there is none at *s. Larger numbers
 * saturate at 65536, so that they cannot wrap into a valid port. */
static inline unsigned long fw_ports_number(const char **s)
{
    unsigned long v = 0;
    while (**s >= '0' && **s <= '9')
    {
        v = v * 10 + (unsigned long)(**s - '0');
        if (v > 65535UL)
            v = 65536UL;
        (*s)++;
    }
    return v;
}

static inline void fw_ports_blanks(const char **s)
{
    while (**s == ' ' || **s == '\t')
        (*s)++;
}

/* Take the next entry of the list at *s; entries are separated by commas and
 * empty ones are passed over. *s moves on to the next entry in every case.
 *
 *  1  an entry: *from <= *to, both 1 to 65535
 *  0  the end of the list
 * -1  an entry that is no port and no range (not a number, 0, above 65535,
 *     reversed, more than one number); *entry points to it, *len characters */
static inline int fw_ports_next(const char **s, unsigned short *from, unsigned short *to,
                                const char **entry, int *len)
{
    fw_ports_blanks(s);
    while (**s == ',')
    {
        (*s)++;
        fw_ports_blanks(s);
    }
    if (**s == '\0')
        return 0;

    const char *p = *s;
    *entry = p;
    unsigned long a = fw_ports_number(&p);
    unsigned long b = a;
    fw_ports_blanks(&p);
    if (*p == '-')
    {
        p++;
        fw_ports_blanks(&p);
        b = fw_ports_number(&p);
        fw_ports_blanks(&p);
    }
    int ok = (*p == ',' || *p == '\0') && a >= 1 && b <= 65535UL && a <= b;

    while (*p != ',' && *p != '\0')
        p++;
    *s = p;
    while (p > *entry && (p[-1] == ' ' || p[-1] == '\t'))
        p--;
    *len = (int)(p - *entry);
    if (!ok)
        return -1;
    *from = (unsigned short)a;
    *to = (unsigned short)b;
    return 1;
}

#endif /* FW_PORTS_H */
