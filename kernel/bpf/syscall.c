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
#include <linux/bpf-cgroup.h>
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/syscalls.h>
#include <linux/slab.h>
#include <linux/anon_inodes.h>
#include <linux/file.h>
#include <linux/license.h>
#include <linux/filter.h>
#include <linux/idr.h>
#include <linux/ctype.h>

static LIST_HEAD(bpf_map_types);
static DEFINE_IDR(bpf_map_idr);
static DEFINE_SPINLOCK(bpf_map_idr_lock);
static DEFINE_IDR(bpf_prog_idr);
static DEFINE_SPINLOCK(bpf_prog_idr_lock);

/* IDs belong to kernel objects and remain allocated while the object is pinned. */
static int bpf_alloc_id(struct idr *idr, spinlock_t *lock, void *obj, u32 *object_id)
{
	int id;

	idr_preload(GFP_KERNEL);
	spin_lock_bh(lock);
	id = idr_alloc_cyclic(idr, obj, 1, INT_MAX, GFP_NOWAIT);
	if (id > 0)
		*object_id = id;
	spin_unlock_bh(lock);
	idr_preload_end();
	return id > 0 ? 0 : id;
}

static void bpf_free_id(struct idr *idr, spinlock_t *lock, u32 id)
{
	if (!id)
		return;
	spin_lock_bh(lock);
	idr_remove(idr, id);
	spin_unlock_bh(lock);
}

#define BPF_MAX_REFCNT 32768

int bpf_ref_get(atomic_t *refcnt)
{
	if (atomic_inc_return(refcnt) > BPF_MAX_REFCNT) {
		atomic_dec(refcnt);
		return -EBUSY;
	}
	return 0;
}

static struct bpf_map *find_and_alloc_map(union bpf_attr *attr)
{
	struct bpf_map_type_list *tl;
	struct bpf_map *map;

	list_for_each_entry(tl, &bpf_map_types, list_node) {
		if (tl->type == attr->map_type) {
			map = tl->ops->map_alloc(attr);
			if (IS_ERR(map))
				return map;
			map->ops = tl->ops;
			map->map_type = attr->map_type;
			return map;
		}
	}
	return ERR_PTR(-EINVAL);
}

/* boot time registration of different map implementations */
void bpf_register_map_type(struct bpf_map_type_list *tl)
{
	list_add(&tl->list_node, &bpf_map_types);
}

/* called from workqueue */
static void bpf_map_free_deferred(struct work_struct *work)
{
	struct bpf_map *map = container_of(work, struct bpf_map, work);

	btf_put(map->btf);
	/* implementation dependent freeing */
	map->ops->map_free(map);
}

/* decrement map refcnt and schedule it for freeing via workqueue
 * (unrelying map implementation ops->map_free() might sleep)
 */
void bpf_map_put(struct bpf_map *map)
{
	if (atomic_dec_and_test(&map->refcnt)) {
		bpf_free_id(&bpf_map_idr, &bpf_map_idr_lock, map->id);
		INIT_WORK(&map->work, bpf_map_free_deferred);
		schedule_work(&map->work);
	}
}

static int bpf_map_release(struct inode *inode, struct file *filp)
{
	struct bpf_map *map = filp->private_data;

	bpf_map_put(map);
	return 0;
}

static const struct file_operations bpf_map_fops = {
	.release = bpf_map_release,
};

int bpf_map_new_fd(struct bpf_map *map, int flags)
{
	return anon_inode_getfd("bpf-map", &bpf_map_fops, map,
				flags | O_CLOEXEC);
}

/* helper macro to check that unused fields 'union bpf_attr' are zero */
#define CHECK_ATTR(CMD) \
	memchr_inv((void *) &attr->CMD##_LAST_FIELD + \
		   sizeof(attr->CMD##_LAST_FIELD), 0, \
		   sizeof(*attr) - \
		   offsetof(union bpf_attr, CMD##_LAST_FIELD) - \
		   sizeof(attr->CMD##_LAST_FIELD)) != NULL

#define BPF_MAP_CREATE_LAST_FIELD btf_value_type_id

static int bpf_map_set_btf(struct bpf_map *map, const union bpf_attr *attr)
{
	u32 key_type = attr->btf_key_type_id;
	u32 value_type = attr->btf_value_type_id;
	u32 key_size, value_size;
	struct btf *btf;

	if (!key_type && !value_type)
		return attr->btf_fd ? -EINVAL : 0;
	if (!key_type || !value_type)
		return -EINVAL;

	btf = btf_get_by_fd(attr->btf_fd);
	if (IS_ERR(btf))
		return PTR_ERR(btf);

	if (!btf_type_id_size(btf, &key_type, &key_size) ||
	    !btf_type_id_size(btf, &value_type, &value_size) ||
	    key_size != map->key_size || value_size != map->value_size) {
		btf_put(btf);
		return -EINVAL;
	}

	map->btf = btf;
	map->btf_key_type_id = attr->btf_key_type_id;
	map->btf_value_type_id = attr->btf_value_type_id;
	return 0;
}

/* called via syscall */
static int map_create(union bpf_attr *attr)
{
	struct bpf_map *map;
	unsigned int name_len, i;
	int err;

	if (CHECK_ATTR(BPF_MAP_CREATE) ||
	    attr->inner_map_fd || attr->numa_node || attr->map_ifindex)
		return -EINVAL;
	if (attr->map_flags &&
	    (attr->map_flags != BPF_F_NO_PREALLOC ||
	     (attr->map_type != BPF_MAP_TYPE_HASH &&
	      attr->map_type != BPF_MAP_TYPE_LPM_TRIE)))
		return -EINVAL;

	if (attr->map_type == BPF_MAP_TYPE_DEVMAP_HASH &&
	    (attr->key_size != sizeof(u32) || attr->value_size != sizeof(u32) ||
	     attr->btf_fd || attr->btf_key_type_id || attr->btf_value_type_id))
		return -EINVAL;

	name_len = strnlen(attr->map_name, BPF_OBJ_NAME_LEN);
	if (name_len == BPF_OBJ_NAME_LEN)
		return -EINVAL;
	for (i = 0; i < name_len; i++) {
		unsigned char ch = attr->map_name[i];

		if (!isalnum(ch) && ch != '_' && ch != '.')
			return -EINVAL;
	}

	/* find map type and init map: hashtable vs rbtree vs bloom vs ... */
	map = find_and_alloc_map(attr);
	if (IS_ERR(map))
		return PTR_ERR(map);

	map->map_flags = attr->map_flags;
	memcpy(map->name, attr->map_name, name_len);
	err = bpf_map_set_btf(map, attr);
	if (err)
		goto free_map;

	atomic_set(&map->refcnt, 1);
	err = bpf_alloc_id(&bpf_map_idr, &bpf_map_idr_lock, map, &map->id);
	if (err)
		goto put_btf;

	err = bpf_map_new_fd(map, O_RDWR);
	if (err < 0)
		bpf_map_put(map);
	return err;

put_btf:
	btf_put(map->btf);
free_map:
	map->ops->map_free(map);
	return err;
}

/* if error is returned, fd is released.
 * On success caller should complete fd access with matching fdput()
 */
struct bpf_map *bpf_map_get(struct fd f)
{
	struct bpf_map *map;

	if (!f.file)
		return ERR_PTR(-EBADF);

	if (f.file->f_op != &bpf_map_fops) {
		fdput(f);
		return ERR_PTR(-EINVAL);
	}

	map = f.file->private_data;

	return map;
}

/* helper to convert user pointers passed inside __aligned_u64 fields */
static void __user *u64_to_ptr(__u64 val)
{
	return (void __user *) (unsigned long) val;
}

/* last field in 'union bpf_attr' used by this command */
#define BPF_MAP_LOOKUP_ELEM_LAST_FIELD value

static int map_lookup_elem(union bpf_attr *attr)
{
	void __user *ukey = u64_to_ptr(attr->key);
	void __user *uvalue = u64_to_ptr(attr->value);
	int ufd = attr->map_fd;
	struct fd f;
	struct bpf_map *map;
	void *key, *value;
	int err;

	if (CHECK_ATTR(BPF_MAP_LOOKUP_ELEM))
		return -EINVAL;

	f = fdget(ufd);
	map = bpf_map_get(f);
	if (IS_ERR(map))
		return PTR_ERR(map);
	if (!(f.file->f_mode & FMODE_READ)) {
		err = -EPERM;
		goto err_put;
	}

	err = -ENOMEM;
	key = kmalloc(map->key_size, GFP_USER);
	if (!key)
		goto err_put;

	err = -EFAULT;
	if (copy_from_user(key, ukey, map->key_size) != 0)
		goto free_key;

	if (map->map_type == BPF_MAP_TYPE_PERCPU_ARRAY) {
		size_t size = round_up(map->value_size, 8) * num_possible_cpus();

		err = -ENOMEM;
		value = kmalloc(size, GFP_USER);
		if (!value)
			goto free_key;
		err = bpf_percpu_array_copy(map, key, value);
		if (!err && copy_to_user(uvalue, value, size))
			err = -EFAULT;
		kfree(value);
		goto free_key;
	}

	err = -ESRCH;
	rcu_read_lock();
	value = map->ops->map_lookup_elem(map, key);
	if (!value)
		goto err_unlock;

	err = -EFAULT;
	if (copy_to_user(uvalue, value, map->value_size) != 0)
		goto err_unlock;

	err = 0;

err_unlock:
	rcu_read_unlock();
free_key:
	kfree(key);
err_put:
	fdput(f);
	return err;
}

#define BPF_MAP_UPDATE_ELEM_LAST_FIELD flags

static int map_update_elem(union bpf_attr *attr)
{
	void __user *ukey = u64_to_ptr(attr->key);
	void __user *uvalue = u64_to_ptr(attr->value);
	int ufd = attr->map_fd;
	struct fd f;
	struct bpf_map *map;
	void *key, *value;
	size_t value_size;
	int err;

	if (CHECK_ATTR(BPF_MAP_UPDATE_ELEM))
		return -EINVAL;

	f = fdget(ufd);
	map = bpf_map_get(f);
	if (IS_ERR(map))
		return PTR_ERR(map);
	if (!(f.file->f_mode & FMODE_WRITE)) {
		err = -EPERM;
		goto err_put;
	}

	err = -ENOMEM;
	key = kmalloc(map->key_size, GFP_USER);
	if (!key)
		goto err_put;

	err = -EFAULT;
	if (copy_from_user(key, ukey, map->key_size) != 0)
		goto free_key;

	value_size = map->value_size;
	if (map->map_type == BPF_MAP_TYPE_PERCPU_ARRAY)
		value_size = round_up(value_size, 8) * num_possible_cpus();
	err = -ENOMEM;
	value = kmalloc(value_size, GFP_USER);
	if (!value)
		goto free_key;

	err = -EFAULT;
	if (copy_from_user(value, uvalue, value_size) != 0)
		goto free_value;

	/* eBPF program that use maps are running under rcu_read_lock(),
	 * therefore all map accessors rely on this fact, so do the same here
	 */
	rcu_read_lock();
	if (map->map_type == BPF_MAP_TYPE_PERCPU_ARRAY)
		err = bpf_percpu_array_update(map, key, value, attr->flags);
	else
		err = map->ops->map_update_elem(map, key, value, attr->flags);
	rcu_read_unlock();

free_value:
	kfree(value);
free_key:
	kfree(key);
err_put:
	fdput(f);
	return err;
}

#define BPF_MAP_DELETE_ELEM_LAST_FIELD key

static int map_delete_elem(union bpf_attr *attr)
{
	void __user *ukey = u64_to_ptr(attr->key);
	int ufd = attr->map_fd;
	struct fd f;
	struct bpf_map *map;
	void *key;
	int err;

	if (CHECK_ATTR(BPF_MAP_DELETE_ELEM))
		return -EINVAL;

	f = fdget(ufd);
	map = bpf_map_get(f);
	if (IS_ERR(map))
		return PTR_ERR(map);
	if (!(f.file->f_mode & FMODE_WRITE)) {
		err = -EPERM;
		goto err_put;
	}

	err = -ENOMEM;
	key = kmalloc(map->key_size, GFP_USER);
	if (!key)
		goto err_put;

	err = -EFAULT;
	if (copy_from_user(key, ukey, map->key_size) != 0)
		goto free_key;

	rcu_read_lock();
	err = map->ops->map_delete_elem(map, key);
	rcu_read_unlock();

free_key:
	kfree(key);
err_put:
	fdput(f);
	return err;
}

/* last field in 'union bpf_attr' used by this command */
#define BPF_MAP_GET_NEXT_KEY_LAST_FIELD next_key

static int map_get_next_key(union bpf_attr *attr)
{
	void __user *ukey = u64_to_ptr(attr->key);
	void __user *unext_key = u64_to_ptr(attr->next_key);
	int ufd = attr->map_fd;
	struct fd f;
	struct bpf_map *map;
	void *key, *next_key;
	int err;

	if (CHECK_ATTR(BPF_MAP_GET_NEXT_KEY))
		return -EINVAL;

	f = fdget(ufd);
	map = bpf_map_get(f);
	if (IS_ERR(map))
		return PTR_ERR(map);
	if (!(f.file->f_mode & FMODE_READ)) {
		err = -EPERM;
		goto err_put;
	}

	key = NULL;
	if (ukey) {
		err = -ENOMEM;
		key = kmalloc(map->key_size, GFP_USER);
		if (!key)
			goto err_put;

		err = -EFAULT;
		if (copy_from_user(key, ukey, map->key_size))
			goto free_key;
	}

	err = -ENOMEM;
	next_key = kmalloc(map->key_size, GFP_USER);
	if (!next_key)
		goto free_key;

	rcu_read_lock();
	err = map->ops->map_get_next_key(map, key, next_key);
	rcu_read_unlock();
	if (err)
		goto free_next_key;

	err = -EFAULT;
	if (copy_to_user(unext_key, next_key, map->key_size) != 0)
		goto free_next_key;

	err = 0;

free_next_key:
	kfree(next_key);
free_key:
	kfree(key);
err_put:
	fdput(f);
	return err;
}

static LIST_HEAD(bpf_prog_types);

static int find_prog_type(enum bpf_prog_type type, struct bpf_prog *prog)
{
	struct bpf_prog_type_list *tl;

	list_for_each_entry(tl, &bpf_prog_types, list_node) {
		if (tl->type == type) {
			prog->aux->ops = tl->ops;
			prog->aux->prog_type = type;
			return 0;
		}
	}
	return -EINVAL;
}

void bpf_register_prog_type(struct bpf_prog_type_list *tl)
{
	list_add(&tl->list_node, &bpf_prog_types);
}

/* fixup insn->imm field of bpf_call instructions:
 * if (insn->imm == BPF_FUNC_map_lookup_elem)
 *      insn->imm = bpf_map_lookup_elem - __bpf_call_base;
 * else if (insn->imm == BPF_FUNC_map_update_elem)
 *      insn->imm = bpf_map_update_elem - __bpf_call_base;
 * else ...
 *
 * this function is called after eBPF program passed verification
 */
static void fixup_bpf_calls(struct bpf_prog *prog)
{
	const struct bpf_func_proto *fn;
	int i;

	for (i = 0; i < prog->len; i++) {
		struct bpf_insn *insn = &prog->insnsi[i];

		if (insn->code == (BPF_JMP | BPF_CALL)) {
			/* we reach here when program has bpf_call instructions
			 * and it passed bpf_check(), means that
			 * ops->get_func_proto must have been supplied, check it
			 */
			BUG_ON(!prog->aux->ops->get_func_proto);

			fn = prog->aux->ops->get_func_proto(insn->imm);
			/* all functions that have prototype and verifier allowed
			 * programs to call them, must be real in-kernel functions
			 */
			BUG_ON(!fn->func);
			insn->imm = fn->func - __bpf_call_base;
		}
	}
}

/* drop refcnt on maps used by eBPF program and free auxilary data */
static void free_used_maps(struct bpf_prog_aux *aux)
{
	int i;

	for (i = 0; i < aux->used_map_cnt; i++)
		bpf_map_put(aux->used_maps[i]);

	kfree(aux->used_maps);
}

void bpf_prog_put(struct bpf_prog *prog)
{
	if (atomic_dec_and_test(&prog->aux->refcnt)) {
		bpf_free_id(&bpf_prog_idr, &bpf_prog_idr_lock, prog->aux->id);
		free_used_maps(prog->aux);
		bpf_prog_free(prog);
	}
}
EXPORT_SYMBOL_GPL(bpf_prog_put);

static int bpf_prog_release(struct inode *inode, struct file *filp)
{
	struct bpf_prog *prog = filp->private_data;

	bpf_prog_put(prog);
	return 0;
}

static const struct file_operations bpf_prog_fops = {
	.release = bpf_prog_release,
};

int bpf_prog_new_fd(struct bpf_prog *prog)
{
	return anon_inode_getfd("bpf-prog", &bpf_prog_fops, prog,
				O_RDWR | O_CLOEXEC);
}

/* Hold one file reference while identifying the object and acquiring its ref. */
void *bpf_fd_get(u32 ufd, enum bpf_type *type)
{
	struct fd f = fdget(ufd);
	void *object;
	int ret;

	if (!f.file)
		return ERR_PTR(-EBADF);

	object = f.file->private_data;
	if (f.file->f_op == &bpf_map_fops) {
		*type = BPF_TYPE_MAP;
		ret = bpf_ref_get(&((struct bpf_map *)object)->refcnt);
	} else if (f.file->f_op == &bpf_prog_fops) {
		*type = BPF_TYPE_PROG;
		ret = bpf_ref_get(&((struct bpf_prog *)object)->aux->refcnt);
	} else {
		ret = -EINVAL;
	}

	fdput(f);
	return ret ? ERR_PTR(ret) : object;
}

static struct bpf_prog *get_prog(struct fd f)
{
	struct bpf_prog *prog;

	if (!f.file)
		return ERR_PTR(-EBADF);

	if (f.file->f_op != &bpf_prog_fops) {
		fdput(f);
		return ERR_PTR(-EINVAL);
	}

	prog = f.file->private_data;

	return prog;
}

/* called by sockets/tracing/seccomp before attaching program to an event
 * pairs with bpf_prog_put()
 */
struct bpf_prog *bpf_prog_get(u32 ufd)
{
	struct fd f = fdget(ufd);
	struct bpf_prog *prog;

	prog = get_prog(f);

	if (IS_ERR(prog))
		return prog;

	atomic_inc(&prog->aux->refcnt);
	fdput(f);
	return prog;
}
EXPORT_SYMBOL_GPL(bpf_prog_get);

/* last field in 'union bpf_attr' used by this command */
#define BPF_PROG_LOAD_LAST_FIELD expected_attach_type

static bool bpf_attach_type_valid(enum bpf_prog_type type, u32 attach_type)
{
	switch (type) {
	case BPF_PROG_TYPE_CGROUP_SKB:
		return attach_type <= BPF_CGROUP_INET_EGRESS;
	case BPF_PROG_TYPE_CGROUP_SOCK:
		return attach_type == BPF_CGROUP_INET_SOCK_CREATE;
	case BPF_PROG_TYPE_CGROUP_SOCK_ADDR:
		switch (attach_type) {
		case BPF_CGROUP_INET4_BIND:
		case BPF_CGROUP_INET6_BIND:
		case BPF_CGROUP_INET4_CONNECT:
		case BPF_CGROUP_INET6_CONNECT:
		case BPF_CGROUP_UDP4_SENDMSG:
		case BPF_CGROUP_UDP6_SENDMSG:
		case BPF_CGROUP_UDP4_RECVMSG:
		case BPF_CGROUP_UDP6_RECVMSG:
			return true;
		default:
			return false;
		}
	case BPF_PROG_TYPE_CGROUP_SOCKOPT:
		return attach_type == BPF_CGROUP_GETSOCKOPT ||
		       attach_type == BPF_CGROUP_SETSOCKOPT;
	default:
		return attach_type == 0;
	}
}

static int bpf_prog_load(union bpf_attr *attr)
{
	enum bpf_prog_type type = attr->prog_type;
	struct bpf_prog *prog;
	int err;
	char license[128];
	bool is_gpl;
	unsigned int name_len, i;

	if (CHECK_ATTR(BPF_PROG_LOAD) || attr->kern_version ||
	    attr->prog_flags || attr->prog_ifindex)
		return -EINVAL;
	/* Old socket-create programs leave the attach type unspecified. */
	if (type == BPF_PROG_TYPE_CGROUP_SOCK && !attr->expected_attach_type)
		attr->expected_attach_type = BPF_CGROUP_INET_SOCK_CREATE;
	if (!bpf_attach_type_valid(type, attr->expected_attach_type))
		return -EINVAL;

	name_len = strnlen(attr->prog_name, BPF_OBJ_NAME_LEN);
	if (name_len == BPF_OBJ_NAME_LEN)
		return -EINVAL;
	for (i = 0; i < name_len; i++) {
		unsigned char ch = attr->prog_name[i];

		if (!isalnum(ch) && ch != '_' && ch != '.')
			return -EINVAL;
	}

	/* copy eBPF program license from user space */
	if (strncpy_from_user(license, u64_to_ptr(attr->license),
			      sizeof(license) - 1) < 0)
		return -EFAULT;
	license[sizeof(license) - 1] = 0;

	/* eBPF programs must be GPL compatible to use GPL-ed functions */
	is_gpl = license_is_gpl_compatible(license);

	if (attr->insn_cnt >= BPF_MAXINSNS)
		return -EINVAL;

	/* plain bpf_prog allocation */
	prog = bpf_prog_alloc(bpf_prog_size(attr->insn_cnt), GFP_USER);
	if (!prog)
		return -ENOMEM;

	prog->len = attr->insn_cnt;

	err = -EFAULT;
	if (copy_from_user(prog->insns, u64_to_ptr(attr->insns),
			   prog->len * sizeof(struct bpf_insn)) != 0)
		goto free_prog;

	prog->orig_prog = NULL;
	prog->jited = false;

	atomic_set(&prog->aux->refcnt, 1);
	prog->aux->is_gpl_compatible = is_gpl;
	prog->aux->expected_attach_type = attr->expected_attach_type;
	memcpy(prog->aux->name, attr->prog_name, name_len);

	/* find program type: socket_filter vs tracing_filter */
	err = find_prog_type(type, prog);
	if (err < 0)
		goto free_prog;

	/* run eBPF verifier */
	err = bpf_check(&prog, attr);

	if (err < 0)
		goto free_used_maps;

	/* fixup BPF_CALL->imm field */
	fixup_bpf_calls(prog);

	/* eBPF program is ready to be JITed */
	bpf_prog_select_runtime(prog);

	err = bpf_alloc_id(&bpf_prog_idr, &bpf_prog_idr_lock, prog, &prog->aux->id);
	if (err)
		goto free_used_maps;

	err = bpf_prog_new_fd(prog);
	if (err < 0)
		bpf_prog_put(prog);
	return err;

free_used_maps:
	free_used_maps(prog->aux);
free_prog:
	bpf_prog_free(prog);
	return err;
}

#define BPF_OBJ_PIN_LAST_FIELD bpf_fd
#define BPF_OBJ_GET_LAST_FIELD file_flags

static int bpf_obj_pin(const union bpf_attr *attr)
{
	if (CHECK_ATTR(BPF_OBJ_PIN))
		return -EINVAL;
	return bpf_obj_pin_user(attr->bpf_fd, u64_to_ptr(attr->pathname));
}

static int bpf_obj_get(const union bpf_attr *attr)
{
	int open_flags;

	if (CHECK_ATTR(BPF_OBJ_GET) || attr->bpf_fd)
		return -EINVAL;

	switch (attr->file_flags) {
	case 0:
		open_flags = O_RDWR;
		break;
	case BPF_F_RDONLY:
		open_flags = O_RDONLY;
		break;
	case BPF_F_WRONLY:
		open_flags = O_WRONLY;
		break;
	default:
		return -EINVAL;
	}

	return bpf_obj_get_user(u64_to_ptr(attr->pathname), open_flags);
}

#define BPF_OBJ_GET_NEXT_ID_LAST_FIELD next_id

static int bpf_get_next_id(const union bpf_attr *attr, union bpf_attr __user *uattr,
			   struct idr *idr, spinlock_t *lock)
{
	int next_id;
	bool found;

	if (CHECK_ATTR(BPF_OBJ_GET_NEXT_ID) || attr->start_id >= INT_MAX)
		return -EINVAL;

	next_id = attr->start_id + 1;
	spin_lock_bh(lock);
	found = idr_get_next(idr, &next_id) != NULL;
	spin_unlock_bh(lock);
	if (!found)
		return -ENOENT;
	return put_user((u32)next_id, &uattr->next_id);
}

#define BPF_OBJ_GET_INFO_BY_FD_LAST_FIELD info.info

static int bpf_copy_info(const union bpf_attr *attr, union bpf_attr __user *uattr,
			 const void *info, u32 size)
{
	u8 __user *user_info = u64_to_ptr(attr->info.info);
	u32 len = attr->info.info_len;
	u32 i;

	if (len > PAGE_SIZE)
		return -E2BIG;

	for (i = size; i < len; i++) {
		u8 value;

		if (get_user(value, user_info + i))
			return -EFAULT;
		if (value)
			return -E2BIG;
	}

	len = min(len, size);
	if (copy_to_user(user_info, info, len))
		return -EFAULT;

	return put_user(len, &uattr->info.info_len);
}

static int bpf_obj_get_info_by_fd(const union bpf_attr *attr,
				  union bpf_attr __user *uattr)
{
	struct fd f;
	int err;

	if (CHECK_ATTR(BPF_OBJ_GET_INFO_BY_FD))
		return -EINVAL;

	f = fdget(attr->info.bpf_fd);
	if (!f.file)
		return -EBADFD;

	if (f.file->f_op == &bpf_map_fops) {
		struct bpf_map *map = f.file->private_data;
		struct bpf_map_info info = {
			.type = map->map_type,
			.id = map->id,
			.key_size = map->key_size,
			.value_size = map->value_size,
			.max_entries = map->max_entries,
			.map_flags = map->map_flags,
			.btf_key_type_id = map->btf_key_type_id,
			.btf_value_type_id = map->btf_value_type_id,
		};

		if (map->map_type == BPF_MAP_TYPE_DEVMAP_HASH)
			info.map_flags = BPF_F_RDONLY_PROG;
		memcpy(info.name, map->name, sizeof(info.name));
		if (map->btf)
			info.btf_id = btf_id(map->btf);
		err = bpf_copy_info(attr, uattr, &info, sizeof(info));
	} else if (f.file->f_op == &bpf_prog_fops) {
		struct bpf_prog *prog = f.file->private_data;
		struct bpf_prog_info info = {
			.type = prog->aux->prog_type,
			.id = prog->aux->id,
			.jited_prog_len = prog->jited_len,
			.xlated_prog_len = prog->len * sizeof(struct bpf_insn),
		};

		err = bpf_copy_info(attr, uattr, &info, sizeof(info));
	} else {
		err = -EINVAL;
	}

	fdput(f);
	return err;
}

#define BPF_BTF_LOAD_LAST_FIELD btf_log_level

static int bpf_btf_load(const union bpf_attr *attr)
{
	if (CHECK_ATTR(BPF_BTF_LOAD))
		return -EINVAL;
	return btf_new_fd(attr);
}

#if defined(CONFIG_CGROUPS) && defined(CONFIG_INET)
#define BPF_PROG_ATTACH_LAST_FIELD attach_flags
#define BPF_PROG_DETACH_LAST_FIELD attach_type

static int bpf_prog_attach(const union bpf_attr *attr)
{
	struct bpf_prog *prog;
	int ret;

	if (CHECK_ATTR(BPF_PROG_ATTACH) || attr->attach_flags ||
	    attr->attach_type > BPF_CGROUP_INET_EGRESS)
		return -EINVAL;
	prog = bpf_prog_get(attr->attach_bpf_fd);
	if (IS_ERR(prog))
		return PTR_ERR(prog);
	/* Legacy cgroup_skb objects can be attached in either direction. */
	if (prog->aux->prog_type != BPF_PROG_TYPE_CGROUP_SKB)
		ret = -EINVAL;
	else
		ret = cgroup_bpf_skb_update(attr->target_fd, attr->attach_type, prog);
	if (ret)
		bpf_prog_put(prog);
	return ret;
}

static int bpf_prog_detach(const union bpf_attr *attr)
{
	if (CHECK_ATTR(BPF_PROG_DETACH) || attr->attach_bpf_fd)
		return -EINVAL;
	return cgroup_bpf_skb_update(attr->target_fd, attr->attach_type, NULL);
}
#endif

static bool bpf_is_net_admin_cmd(int cmd)
{
	switch (cmd) {
	case BPF_MAP_CREATE:
	case BPF_OBJ_GET:
	case BPF_MAP_LOOKUP_ELEM:
	case BPF_MAP_UPDATE_ELEM:
	case BPF_MAP_DELETE_ELEM:
	case BPF_MAP_GET_NEXT_KEY:
	case BPF_OBJ_GET_INFO_BY_FD:
	case BPF_PROG_ATTACH:
	case BPF_PROG_DETACH:
		return true;
	default:
		return false;
	}
}

SYSCALL_DEFINE3(bpf, int, cmd, union bpf_attr __user *, uattr, unsigned int, size)
{
	union bpf_attr attr = {};
	bool privileged = capable(CAP_SYS_ADMIN);
	int err;

	/* Program loading, pinning and general map creation require SYS_ADMIN.
	 * Existing network objects are protected by bpffs and FD permissions.
	 */
	if (!privileged &&
	    !(bpf_is_net_admin_cmd(cmd) && capable(CAP_NET_ADMIN)))
		return -EPERM;

	if (!access_ok(VERIFY_READ, uattr, 1))
		return -EFAULT;

	if (size > PAGE_SIZE)	/* silly large */
		return -E2BIG;

	/* If we're handed a bigger struct than we know of,
	 * ensure all the unknown bits are 0 - i.e. new
	 * user-space does not rely on any kernel feature
	 * extensions we dont know about yet.
	 */
	if (size > sizeof(attr)) {
		unsigned char __user *addr;
		unsigned char __user *end;
		unsigned char val;

		addr = (void __user *)uattr + sizeof(attr);
		end  = (void __user *)uattr + size;

		for (; addr < end; addr++) {
			err = get_user(val, addr);
			if (err)
				return err;
			if (val)
				return -E2BIG;
		}
		size = sizeof(attr);
	}

	/* copy attributes from user space, may be less than sizeof(bpf_attr) */
	if (copy_from_user(&attr, uattr, size) != 0)
		return -EFAULT;

	switch (cmd) {
	case BPF_MAP_CREATE:
		if (!privileged &&
		    (attr.map_type != BPF_MAP_TYPE_ARRAY || attr.map_flags ||
		     attr.btf_fd))
			return -EPERM;
		err = map_create(&attr);
		break;
	case BPF_MAP_LOOKUP_ELEM:
		err = map_lookup_elem(&attr);
		break;
	case BPF_MAP_UPDATE_ELEM:
		err = map_update_elem(&attr);
		break;
	case BPF_MAP_DELETE_ELEM:
		err = map_delete_elem(&attr);
		break;
	case BPF_MAP_GET_NEXT_KEY:
		err = map_get_next_key(&attr);
		break;
	case BPF_PROG_LOAD:
		err = bpf_prog_load(&attr);
		break;
	case BPF_OBJ_PIN:
		err = bpf_obj_pin(&attr);
		break;
	case BPF_OBJ_GET:
		err = bpf_obj_get(&attr);
		break;
#if defined(CONFIG_CGROUPS) && defined(CONFIG_INET)
	case BPF_PROG_ATTACH:
		err = bpf_prog_attach(&attr);
		break;
	case BPF_PROG_DETACH:
		err = bpf_prog_detach(&attr);
		break;
#endif
	case BPF_PROG_GET_NEXT_ID:
		err = bpf_get_next_id(&attr, uattr, &bpf_prog_idr, &bpf_prog_idr_lock);
		break;
	case BPF_MAP_GET_NEXT_ID:
		err = bpf_get_next_id(&attr, uattr, &bpf_map_idr, &bpf_map_idr_lock);
		break;
	case BPF_OBJ_GET_INFO_BY_FD:
		err = bpf_obj_get_info_by_fd(&attr, uattr);
		break;
	case BPF_BTF_LOAD:
		err = bpf_btf_load(&attr);
		break;
	default:
		err = -EINVAL;
		break;
	}

	return err;
}
