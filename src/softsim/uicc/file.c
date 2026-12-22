/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#include <stddef.h>
#include <open-uicc/softsim/file.h>
#include <open-uicc/softsim/list.h>

struct ss_file *ss_get_file_from_path(const struct ss_list *path)
{
	if (ss_list_empty(path))
		return NULL;
	/* the tip is the last node, just before the head */
	return SS_LIST_GET(path->previous, struct ss_file, list);
}

struct ss_file *ss_get_parent_file_from_path(const struct ss_list *path)
{
	const struct ss_list *tip = path->previous;

	if (ss_list_empty(path) || tip->previous == path)
		return NULL;
	return SS_LIST_GET(tip->previous, struct ss_file, list);
}
