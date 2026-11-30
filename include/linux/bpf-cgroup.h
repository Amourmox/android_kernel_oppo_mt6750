#ifndef _LINUX_BPF_CGROUP_H
#define _LINUX_BPF_CGROUP_H

#include <linux/types.h>

struct bpf_prog;
struct cgroup;
struct sk_buff;
struct sock;

#if defined(CONFIG_CGROUPS) && defined(CONFIG_BPF_SYSCALL) && defined(CONFIG_INET)
int cgroup_bpf_skb_update(int fd, u32 type, struct bpf_prog *prog);
struct cgroup *cgroup_bpf_skb_sock_get(void);
void cgroup_bpf_skb_sock_clone(struct cgroup *cgrp);
void cgroup_bpf_skb_sock_put(struct cgroup *cgrp);
int cgroup_bpf_skb_run(struct sock *sk, struct sk_buff *skb, u32 type);
#else
static inline int cgroup_bpf_skb_run(struct sock *sk, struct sk_buff *skb,
				    u32 type)
{
	return 0;
}
#endif

#endif
