/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * NetSpeed menu — see nsp_menu.h.
 */

#include "nsp_menu.h"

#include <string.h>

#include <classes/window.h>

#include <clib/alib_protos.h>
#include <proto/gadtools.h>
#include <proto/intuition.h>

/* Item ids (nm_UserData): the group in the high byte, the choice in the
 * low. Group 0 holds the plain actions. */
#define MID_ID(group, choice) (((group) << 8) | (choice))
#define MID_GROUP(id) ((id) >> 8)
#define MID_CHOICE(id) ((id) & 0xFFUL)
#define MID_IFACE 1UL              /* choice 0 = all interfaces, n = ifaceNames[n - 1] */
#define MID_SETTING(i) (2UL + (i)) /* choice = index into nspSettings[i].choices */

enum
{
    MID_ABOUT = 1,
    MID_RESET,
    MID_ICONIFY,
    MID_QUIT,
    MID_SAVE
};

/* --- building ------------------------------------------------------------- */

/* One NewMenu entry; the NM_END slot is always kept free. */
static void nsp_menu_add(struct NspMenu *m, UBYTE type, const char *label, const char *key,
                         UWORD flags, LONG mx, ULONG id)
{
    if (m->count >= NSP_MENU_MAX - 1)
        return;
    struct NewMenu *nm = &m->items[m->count++];
    nm->nm_Type = type;
    nm->nm_Label = (CONST_STRPTR)label;
    nm->nm_CommKey = (CONST_STRPTR)key;
    nm->nm_Flags = flags;
    nm->nm_MutualExclude = mx;
    nm->nm_UserData = (APTR)id;
}

/* A radio group is the whole run of checkmarked sub-items under one NM_ITEM:
 * open it with nsp_menu_group(), add the choices, close it with
 * nsp_menu_group_end(). */
static ULONG nsp_menu_group(struct NspMenu *m, const char *label)
{
    nsp_menu_add(m, NM_ITEM, label, NULL, 0, 0, 0);
    return m->count; /* the group's first sub-item lands here */
}

/* One checkmarked sub-item; nsp_menu_group_end() does the excluding. */
static void nsp_menu_choice(struct NspMenu *m, const char *label, BOOL checked, ULONG id)
{
    nsp_menu_add(m, NM_SUB, label, NULL, (UWORD)(CHECKIT | (checked ? CHECKED : 0)), 0, id);
}

/* nm_MutualExclude bit j means "clear sub-item j of this item", so each
 * choice excludes every sibling but itself. Filling the masks in once the
 * group is complete keeps them right however many choices there were, and
 * however many nsp_menu_add() had room for. */
static void nsp_menu_group_end(struct NspMenu *m, ULONG first)
{
    ULONG siblings = (1UL << (m->count - first)) - 1;
    for (ULONG i = first; i < m->count; i++)
        m->items[i].nm_MutualExclude = (LONG)(siblings & ~(1UL << (i - first)));
}

/* The whole array from the settings and the copied interface names. */
static void nsp_menu_build(struct NspMenu *m, const struct NspSettings *s)
{
    m->count = 0;
    nsp_menu_add(m, NM_TITLE, "Project", NULL, 0, 0, 0);
    nsp_menu_add(m, NM_ITEM, "About...", "?", 0, 0, MID_ABOUT);
    nsp_menu_add(m, NM_ITEM, "Reset statistics", "R", 0, 0, MID_RESET);
    nsp_menu_add(m, NM_ITEM, "Iconify", "I", 0, 0, MID_ICONIFY);
    nsp_menu_add(m, NM_ITEM, (const char *)NM_BARLABEL, NULL, 0, 0, 0);
    nsp_menu_add(m, NM_ITEM, "Quit", "Q", 0, 0, MID_QUIT);

    nsp_menu_add(m, NM_TITLE, "Settings", NULL, 0, 0, 0);
    ULONG ifaceGroup = nsp_menu_group(m, "Interface");
    nsp_menu_choice(m, "All interfaces", s->interface[0] == '\0', MID_ID(MID_IFACE, 0));
    for (ULONG i = 0; i < m->ifaceCount; i++)
        nsp_menu_choice(m, m->ifaceNames[i], strcmp(m->ifaceNames[i], s->interface) == 0,
                        MID_ID(MID_IFACE, i + 1));
    nsp_menu_group_end(m, ifaceGroup);
    for (ULONG i = 0; i < NSP_SET_COUNT; i++)
    {
        const struct NspSetting *set = &nspSettings[i];
        ULONG group = nsp_menu_group(m, set->label);
        for (ULONG k = 0; k < set->count; k++)
            nsp_menu_choice(m, set->choices[k].label, s->choice[i] == k, MID_ID(MID_SETTING(i), k));
        nsp_menu_group_end(m, group);
    }
    nsp_menu_add(m, NM_ITEM, (const char *)NM_BARLABEL, NULL, 0, 0, 0);
    nsp_menu_add(m, NM_ITEM, "Save", "S", 0, 0, MID_SAVE);

    struct NewMenu *end = &m->items[m->count];
    end->nm_Type = NM_END;
    end->nm_Label = NULL;
    end->nm_CommKey = NULL;
    end->nm_Flags = 0;
    end->nm_MutualExclude = 0;
    end->nm_UserData = NULL;
}

/* --- the strip for window.class before V47 --------------------------------- */

/* Test builds only (cmake -DCAOS_GUI_TOOL_TRACE=<file>): one line per menu
 * strip step, appended to that file. Called from the tool's own process only. */
#ifdef CAOS_MENU_TRACE
#include <stdarg.h>
#include <stdio.h>
void nsp_trace(const char *fmt, ...)
{
    FILE *f = fopen(CAOS_MENU_TRACE, "a");
    if (f == NULL)
        return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}
#endif

/* NextSelect is "filled in by Intuition when this MenuItem is selected by the
 * user" (RKRM Libraries); what a fresh GadTools item holds there is not
 * documented. A pick that was queued while an older strip was still on the
 * window is walked on the new one (see nsp_menu_item), so every chain of a
 * strip ends before the strip is attached. */
static void nsp_menu_end_chains(struct Menu *menu)
{
    for (; menu != NULL; menu = menu->NextMenu)
        for (struct MenuItem *item = menu->FirstItem; item != NULL; item = item->NextItem)
        {
            item->NextSelect = MENUNULL;
            for (struct MenuItem *sub = item->SubItem; sub != NULL; sub = sub->NextItem)
                sub->NextSelect = MENUNULL;
        }
}

/* A strip from the array, laid out for the open window's own screen and
 * look, as WINDOW_NewMenu does from V47 on. The VisualInfo is kept as long
 * as the strip (gadtools.doc, GetVisualInfoA: "Once the gadgets/menus are no
 * longer needed ... call FreeVisualInfo()"), and both are gone before the
 * window closes, so nothing of ours is left for a screen the window no
 * longer holds. window.class is told about the strip (WINDOW_MenuStrip); it
 * is attached here when the class did not do that for a window that is
 * already open. Without memory the window simply has no menus. */
void nsp_menu_attach(struct NspMenu *m, Object *winObj, struct Window *win)
{
    if (!m->own || win == NULL || m->strip != NULL)
        return;
    nsp_trace("attach: before, the window has %08lx", (ULONG)win->MenuStrip);
    if (win->MenuStrip != NULL)
        ClearMenuStrip(win); /* not ours: the class was told 0 before and after the last close */
    APTR vi = GetVisualInfoA(win->WScreen, NULL);
    if (vi == NULL)
        return;
    struct TagItem layoutTags[] = {
        {GTMN_NewLookMenus, (win->Flags & WFLG_NEWLOOKMENUS) != 0},
        {TAG_DONE, 0},
    };
    struct Menu *strip = CreateMenusA(m->items, NULL);
    if (strip != NULL && !LayoutMenusA(strip, vi, layoutTags))
    {
        FreeMenus(strip);
        strip = NULL;
    }
    nsp_trace("attach: newlook %ld strip %08lx", (LONG)((win->Flags & WFLG_NEWLOOKMENUS) != 0),
              (ULONG)strip);
    if (strip == NULL)
    {
        FreeVisualInfo(vi);
        return;
    }
    nsp_menu_end_chains(strip);
    SetAttrs(winObj, WINDOW_MenuStrip, (ULONG)strip, TAG_DONE);
    nsp_trace("attach: after WINDOW_MenuStrip the window has %08lx (%s)", (ULONG)win->MenuStrip,
              win->MenuStrip == strip ? "set by the class" : "SetMenuStrip from here");
    if (win->MenuStrip != strip)
        SetMenuStrip(win, strip);
    m->strip = strip;
    m->vi = vi;
}

/* Before the window closes or iconifies, and before the strip is replaced.
 * The class forgets the strip first (and takes it off the window, if it acts
 * on an open one); otherwise it comes off here. Then the order of the
 * GadTools documentation (RKRM Libraries, "The VisualInfo data must be freed
 * after all the gadgets and menus have been freed but before releasing the
 * screen"): strip, VisualInfo, and only then the close. */
void nsp_menu_remove(struct NspMenu *m, Object *winObj, struct Window *win)
{
    if (m->strip == NULL)
        return;
    SetAttrs(winObj, WINDOW_MenuStrip, 0UL, TAG_DONE);
    if (win != NULL)
    {
        nsp_trace("remove: strip %08lx, after WINDOW_MenuStrip 0 the window has %08lx (%s)",
                  (ULONG)m->strip, (ULONG)win->MenuStrip,
                  win->MenuStrip == NULL ? "removed by the class" : "ClearMenuStrip from here");
        if (win->MenuStrip != NULL)
            ClearMenuStrip(win);
    }
    FreeMenus(m->strip);
    m->strip = NULL;
    FreeVisualInfo(m->vi);
    m->vi = NULL;
}

/* V47: window.class recreates the strip now, or at the next open while
 * iconified. Before V47: an open window gets a new strip here; a closed one
 * gets it at its next open. */
void nsp_menu_sync(struct NspMenu *m, Object *winObj, struct Window *win,
                   const struct NspIfaceSet *ifaces, const struct NspSettings *s)
{
    /* CreateMenusA() does not copy the labels, and the interface names are
     * about to be overwritten: the live strip goes first */
    BOOL had = m->own && m->strip != NULL;
    if (winObj != NULL)
        nsp_trace("sync: own %ld strip %08lx window %08lx", (LONG)m->own, (ULONG)m->strip, (ULONG)win);
    if (had)
        nsp_menu_remove(m, winObj, win);

    m->ifaceCount = ifaces->count < NSP_IFACE_MAX ? ifaces->count : NSP_IFACE_MAX;
    for (ULONG i = 0; i < m->ifaceCount; i++)
        strlcpy(m->ifaceNames[i], ifaces->names[i], NSP_NAME_MAX);
    nsp_menu_build(m, s);
    if (winObj == NULL)
        return;
    if (!m->own)
    {
        SetAttrs(winObj, WINDOW_NewMenu, (ULONG)m->items, TAG_END);
        return;
    }
    if (win == NULL)
        return; /* closed: the next open builds the strip from the array */
    /* open: a new strip, also when an earlier attach found no memory */
    nsp_menu_attach(m, winObj, win);
}

/* --- picking -------------------------------------------------------------- */

/* Project » About... */
static void nsp_menu_about(struct Window *win)
{
    nsp_request(win, "OK",
                NSP_NAME " " TOOL_VERSION " " TOOL_DATE "\n\n"
                "Network throughput per interface.\n"
                "Received above the line, sent below,\n"
                "both halves on one scale.");
}

/* Intuition has already moved the checkmarks; after a setting pick the array
 * is rebuilt to match. Quit ends the walk, everything else is latched so the
 * rest of a multi-selection still runs. */
/* ItemAddress() with every step checked. ItemAddress() presumes "a valid item
 * number selector for your menu strip" (intuition.doc). ClearMenuStrip()
 * waits while the menus are in use, so a pick made on a strip that
 * nsp_menu_sync() then replaced can still be in the queue: its number need
 * not exist in the new strip. Such a pick finds the item at the same place
 * or none, and its chain ends there (nsp_menu_end_chains). A sub-item
 * number for an item without sub-items finds none: "if there were no
 * sub-items attached to that item, SubNumber will equal NOSUB" (RKRM). */
static struct MenuItem *nsp_menu_item(struct Menu *menu, UWORD code)
{
    if (code == MENUNULL || MENUNUM(code) == NOMENU || ITEMNUM(code) == NOITEM)
        return NULL;
    for (ULONG n = MENUNUM(code); menu != NULL && n > 0; n--)
        menu = menu->NextMenu;
    if (menu == NULL)
        return NULL;
    struct MenuItem *item = menu->FirstItem;
    for (ULONG n = ITEMNUM(code); item != NULL && n > 0; n--)
        item = item->NextItem;
    if (item == NULL || SUBNUM(code) == NOSUB)
        return item;
    item = item->SubItem;
    for (ULONG n = SUBNUM(code); item != NULL && n > 0; n--)
        item = item->NextItem;
    return item;
}

ULONG nsp_menu_pick(struct NspMenu *m, struct Window *win, struct NspSettings *s, UWORD code)
{
    ULONG ev = 0;
    BOOL changed = FALSE;

    while (code != MENUNULL)
    {
        struct MenuItem *item = m->own ? nsp_menu_item(win->MenuStrip, code)
                                       : ItemAddress(win->MenuStrip, code);
        nsp_trace("pick: code %04lx item %08lx", (ULONG)code, (ULONG)item);
        if (item == NULL)
            break;
        ULONG id = (ULONG)GTMENUITEM_USERDATA(item);
        ULONG group = MID_GROUP(id);
        ULONG choice = MID_CHOICE(id);
        if (group == MID_IFACE)
        {
            strlcpy(s->interface,
                    choice >= 1 && choice <= m->ifaceCount ? m->ifaceNames[choice - 1] : "",
                    NSP_NAME_MAX);
            ev |= NSP_EV_SOURCE;
            changed = TRUE;
        }
        else if (group >= MID_SETTING(0))
        {
            ULONG i = group - MID_SETTING(0);
            if (i < NSP_SET_COUNT && choice < nspSettings[i].count)
            {
                s->choice[i] = choice;
                changed = TRUE;
            }
        }
        else
        {
            switch (id)
            {
            case MID_ABOUT:
                nsp_menu_about(win);
                break;
            case MID_RESET:
                ev |= NSP_EV_RESET;
                break;
            case MID_ICONIFY:
                ev |= NSP_EV_ICONIFY;
                break;
            case MID_QUIT:
                return NSP_EV_QUIT;
            case MID_SAVE:
                ev |= NSP_EV_SAVE;
                break;
            default:
                break;
            }
        }
        code = item->NextSelect;
    }
    if (changed)
        nsp_menu_build(m, s);
    return ev;
}
