/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Intrusive doubly linked list.
 *
 * A list is a ring of struct ss_list nodes around one head node that carries
 * no data. An empty list is a head that points to itself in both directions.
 * A data element embeds a struct ss_list and is found back from that node with
 * SS_LIST_GET() (container-of). Nothing here allocates memory.
 *
 *          +------+    +--------+    +--------+
 *     +--->| head |--->| elem 1 |--->| elem 2 |---+   next
 *     |    +------+    +--------+    +--------+   |
 *     +-------------------------------------------+
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>

struct ss_list {
	/*! node before this one (for the head: the last element) */
	struct ss_list *previous;
	/*! node after this one (for the head: the first element) */
	struct ss_list *next;
};

/*! Make a head of an empty list (or an unlinked node). */
static inline void ss_list_init(struct ss_list *list)
{
	list->next = list;
	list->previous = list;
}

/*! Tell whether ss_list_init() or a link operation has set up the node; a
 *  zeroed node and a node taken out with ss_list_remove() are not set up. */
static inline bool ss_list_initialized(const struct ss_list *list)
{
	return list->previous && list->next;
}

/*! Tell whether a list has no elements. */
static inline bool ss_list_empty(const struct ss_list *list)
{
	return list->next == list;
}

/* Link node between two neighbours that are adjacent. */
static inline void ss_list_link_between(struct ss_list *node, struct ss_list *before, struct ss_list *after)
{
	node->previous = before;
	node->next = after;
	before->next = node;
	after->previous = node;
}

/*! Append an element at the end of a list. */
static inline void ss_list_put(struct ss_list *list, struct ss_list *elem)
{
	ss_list_link_between(elem, list->previous, list);
}

/*! Insert an element at the start of a list. */
static inline void ss_list_push(struct ss_list *list, struct ss_list *elem)
{
	ss_list_link_between(elem, list, list->next);
}

/*! Unlink an element from its list. Its node is left cleared, so
 *  ss_list_initialized() is false for it afterwards. */
static inline void ss_list_remove(struct ss_list *elem)
{
	elem->previous->next = elem->next;
	elem->next->previous = elem->previous;
	elem->next = NULL;
	elem->previous = NULL;
}

/*! The structure of type struct_type whose member struct_member is the node
 *  node (container-of). */
#define SS_LIST_GET(node, struct_type, struct_member) \
	((struct_type *)(void *)((char *)(node) - offsetof(struct_type, struct_member)))

/*! The structure that holds the node after node. */
#define SS_LIST_GET_NEXT(node, struct_type, struct_member) SS_LIST_GET((node)->next, struct_type, struct_member)

/*! Visit each element of the list with head list_begin; cursor is a pointer to
 *  struct_type. The loop must not unlink the cursor. */
#define SS_LIST_FOR_EACH(list_begin, cursor, struct_type, struct_member)          \
	for ((cursor) = SS_LIST_GET_NEXT(list_begin, struct_type, struct_member); \
	     &(cursor)->struct_member != (list_begin);                            \
	     (cursor) = SS_LIST_GET_NEXT(&(cursor)->struct_member, struct_type, struct_member))

/*! As SS_LIST_FOR_EACH, but the loop body may unlink or free the cursor: the
 *  following element is taken into lookahead before the body runs. */
#define SS_LIST_FOR_EACH_SAVE(list_begin, cursor, lookahead, struct_type, struct_member)          \
	for ((cursor) = SS_LIST_GET_NEXT(list_begin, struct_type, struct_member),                 \
	    (lookahead) = SS_LIST_GET_NEXT(&(cursor)->struct_member, struct_type, struct_member); \
	     &(cursor)->struct_member != (list_begin); (cursor) = (lookahead),                    \
	    (lookahead) = SS_LIST_GET_NEXT(&(cursor)->struct_member, struct_type, struct_member))
