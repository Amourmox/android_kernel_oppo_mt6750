/* Copyright (c) 2011-2014 PLUMgrid, http://plumgrid.com
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of version 2 of the GNU General Public
 * License as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * General Public License for more details.
 */
#include <linux/bpf.h>
#include <linux/err.h>
#include <linux/vmalloc.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/percpu.h>
#include <linux/sched.h>

struct bpf_array {
	struct bpf_map map;
	u32 elem_size;
	union {
		char value[0] __aligned(8);
		void __percpu *percpu_value[0];
	};
};

/* Called from syscall */
static struct bpf_map *array_map_alloc(union bpf_attr *attr)
{
	struct bpf_array *array;
	bool percpu = attr->map_type == BPF_MAP_TYPE_PERCPU_ARRAY;
	size_t size;
	u32 elem_size, slot_size, index;

	/* check sanity of attributes */
	if (attr->max_entries == 0 || attr->key_size != 4 ||
	    attr->value_size == 0)
		return ERR_PTR(-EINVAL);
	if (attr->value_size > U32_MAX - 7)
		return ERR_PTR(-E2BIG);

	elem_size = round_up(attr->value_size, 8);
	if (percpu && elem_size > PCPU_MIN_UNIT_SIZE)
		return ERR_PTR(-E2BIG);
	slot_size = percpu ? sizeof(void *) : elem_size;
	if (attr->max_entries > (SIZE_MAX - sizeof(*array)) / slot_size)
		return ERR_PTR(-E2BIG);
	size = sizeof(*array) + (size_t)attr->max_entries * slot_size;

	/* allocate all map elements and zero-initialize them */
	array = kzalloc(size, GFP_USER | __GFP_NOWARN);
	if (!array)
		array = vzalloc(size);
	if (!array)
		return ERR_PTR(-ENOMEM);

	/* copy mandatory map attributes */
	array->map.key_size = attr->key_size;
	array->map.value_size = attr->value_size;
	array->map.max_entries = attr->max_entries;

	array->elem_size = elem_size;

	if (percpu) {
		for (index = 0; index < attr->max_entries; index++) {
			array->percpu_value[index] = __alloc_percpu(elem_size, 8);
			if (!array->percpu_value[index])
				goto free_percpu;
			cond_resched();
		}
	}

	return &array->map;

free_percpu:
	while (index)
		free_percpu(array->percpu_value[--index]);
	kvfree(array);
	return ERR_PTR(-ENOMEM);
}

/* Called from syscall or from eBPF program */
static void *array_map_lookup_elem(struct bpf_map *map, void *key)
{
	struct bpf_array *array = container_of(map, struct bpf_array, map);
	u32 index = *(u32 *)key;

	if (index >= array->map.max_entries)
		return NULL;

	return array->value + (size_t)array->elem_size * index;
}

static void *percpu_array_map_lookup_elem(struct bpf_map *map, void *key)
{
	struct bpf_array *array = container_of(map, struct bpf_array, map);
	u32 index = *(u32 *)key;

	if (index >= map->max_entries)
		return NULL;
	return this_cpu_ptr(array->percpu_value[index]);
}

int bpf_percpu_array_copy(struct bpf_map *map, const void *key, void *value)
{
	struct bpf_array *array = container_of(map, struct bpf_array, map);
	u32 index = *(const u32 *)key;
	int cpu;

	if (index >= map->max_entries)
		return -ENOENT;
	for_each_possible_cpu(cpu) {
		memcpy(value, per_cpu_ptr(array->percpu_value[index], cpu),
		       array->elem_size);
		value += array->elem_size;
	}
	return 0;
}

/* Called from syscall */
static int array_map_get_next_key(struct bpf_map *map, void *key, void *next_key)
{
	struct bpf_array *array = container_of(map, struct bpf_array, map);
	u32 *next = (u32 *)next_key;
	u32 index = key ? *(u32 *)key : U32_MAX;

	if (index >= array->map.max_entries) {
		*next = 0;
		return 0;
	}

	if (index == array->map.max_entries - 1)
		return -ENOENT;

	*next = index + 1;
	return 0;
}

static int array_map_check_update(const struct bpf_map *map, u32 index, u64 flags)
{
	if (flags > BPF_EXIST)
		return -EINVAL;
	if (index >= map->max_entries)
		return -E2BIG;
	if (flags == BPF_NOEXIST)
		return -EEXIST;
	return 0;
}

static int array_map_update_elem(struct bpf_map *map, void *key, void *value,
				 u64 flags)
{
	struct bpf_array *array = container_of(map, struct bpf_array, map);
	u32 index = *(u32 *)key;
	int ret = array_map_check_update(map, index, flags);

	if (ret)
		return ret;
	memcpy(array->value + (size_t)array->elem_size * index, value, map->value_size);
	return 0;
}

static int percpu_array_map_update_elem(struct bpf_map *map, void *key,
					void *value, u64 flags)
{
	struct bpf_array *array = container_of(map, struct bpf_array, map);
	u32 index = *(u32 *)key;
	int ret = array_map_check_update(map, index, flags);

	if (ret)
		return ret;
	memcpy(this_cpu_ptr(array->percpu_value[index]), value, map->value_size);
	return 0;
}

int bpf_percpu_array_update(struct bpf_map *map, const void *key,
			    const void *value, u64 flags)
{
	struct bpf_array *array = container_of(map, struct bpf_array, map);
	u32 index = *(const u32 *)key;
	int ret = array_map_check_update(map, index, flags);
	int cpu;

	if (ret)
		return ret;
	for_each_possible_cpu(cpu) {
		memcpy(per_cpu_ptr(array->percpu_value[index], cpu), value,
		       map->value_size);
		value += array->elem_size;
	}
	return 0;
}

/* Called from syscall or from eBPF program */
static int array_map_delete_elem(struct bpf_map *map, void *key)
{
	return -EINVAL;
}

/* Called when map->refcnt goes to zero, either from workqueue or from syscall */
static void array_map_free(struct bpf_map *map)
{
	struct bpf_array *array = container_of(map, struct bpf_array, map);
	u32 index;

	/* at this point bpf_prog->aux->refcnt == 0 and this map->refcnt == 0,
	 * so the programs (can be more than one that used this map) were
	 * disconnected from events. Wait for outstanding programs to complete
	 * and free the array
	 */
	synchronize_rcu();

	if (map->map_type == BPF_MAP_TYPE_PERCPU_ARRAY) {
		for (index = 0; index < map->max_entries; index++)
			free_percpu(array->percpu_value[index]);
	}
	kvfree(array);
}

static struct bpf_map_ops array_ops = {
	.map_alloc = array_map_alloc,
	.map_free = array_map_free,
	.map_get_next_key = array_map_get_next_key,
	.map_lookup_elem = array_map_lookup_elem,
	.map_update_elem = array_map_update_elem,
	.map_delete_elem = array_map_delete_elem,
};

static struct bpf_map_type_list tl = {
	.ops = &array_ops,
	.type = BPF_MAP_TYPE_ARRAY,
};

static struct bpf_map_ops percpu_array_ops = {
	.map_alloc = array_map_alloc,
	.map_free = array_map_free,
	.map_get_next_key = array_map_get_next_key,
	.map_lookup_elem = percpu_array_map_lookup_elem,
	.map_update_elem = percpu_array_map_update_elem,
	.map_delete_elem = array_map_delete_elem,
};

static struct bpf_map_type_list percpu_array_type = {
	.ops = &percpu_array_ops,
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
};

static int __init register_array_map(void)
{
	bpf_register_map_type(&tl);
	bpf_register_map_type(&percpu_array_type);
	return 0;
}
late_initcall(register_array_map);
