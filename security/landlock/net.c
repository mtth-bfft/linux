// SPDX-License-Identifier: GPL-2.0-only
/*
 * Landlock LSM - Network management and hooks
 *
 * Copyright © 2022-2023 Huawei Tech. Co., Ltd.
 * Copyright © 2022-2023 Microsoft Corporation
 */

#include <linux/in.h>
#include <linux/net.h>
#include <linux/socket.h>
#include <net/ipv6.h>
#include <net/transp_v6.h>
#include <net/ip.h>

#include "common.h"
#include "cred.h"
#include "limits.h"
#include "net.h"
#include "ruleset.h"

int landlock_append_net_rule(struct landlock_ruleset *const ruleset,
			     const u16 port, access_mask_t access_rights)
{
	int err;
	const struct landlock_id id = {
		.key.data = (__force uintptr_t)htons(port),
		.type = LANDLOCK_KEY_NET_PORT,
	};

	BUILD_BUG_ON(sizeof(port) > sizeof(id.key.data));

	/* Transforms relative access rights to absolute ones. */
	access_rights |= LANDLOCK_MASK_ACCESS_NET &
			 ~landlock_get_net_access_mask(ruleset, 0);

	mutex_lock(&ruleset->lock);
	err = landlock_insert_rule(ruleset, id, access_rights);
	mutex_unlock(&ruleset->lock);

	return err;
}

static const struct access_masks any_net = {
	.net = ~0,
};

static int current_check_access_socket(struct socket *const sock,
				       struct sockaddr *const address,
				       const int addrlen,
				       access_mask_t access_request)
{
	__be16 port;
	layer_mask_t layer_masks[LANDLOCK_NUM_ACCESS_NET] = {};
	const struct landlock_rule *rule;
	struct landlock_id id = {
		.type = LANDLOCK_KEY_NET_PORT,
	};
	const struct landlock_ruleset *const dom =
		landlock_match_ruleset(landlock_get_current_domain(), any_net);

	if (!dom)
		return 0;
	if (WARN_ON_ONCE(dom->num_layers < 1))
		return -EACCES;

	/*
	 * Checks if it's a (potential) UDP or TCP socket (could be a
	 * e.g. Unix or L2TP socket at this point). Can't use sk_is_udp()
	 * because we need to handle AF_UNSPEC
	 */
	if (sock->type != SOCK_STREAM && sock->type != SOCK_DGRAM)
		return 0;

	/* Checks for minimal header length to safely read sa_family. */
	if (addrlen < offsetofend(typeof(*address), sa_family))
		return -EINVAL;

	switch (address->sa_family) {
	case AF_UNSPEC:
		/*
		 * Connecting to an address with AF_UNSPEC dissolves the socket
		 * association. For SOCK_STREAM, it has the same effect as closing
		 * the connection while retaining the socket object (i.e., the
		 * file descriptor). For SOCK_DGRAM, it removes any configured
		 * destination address. Both cases remove accessible resources, so
		 * they are always legitimate and allowed, like dropping any
		 * privilege.
		 */
		if (access_request == LANDLOCK_ACCESS_NET_CONNECT_TCP ||
		    access_request == LANDLOCK_ACCESS_NET_CONNECT_UDP)
			return 0;
		/*
		 * On an IPv4 socket, AF_UNSPEC is parsed as AF_INET for
		 * UDP bind(). Other protocols could use AF_UNSPEC, do not
		 * restrict them.
		 */
		if (sock->sk->__sk_common.skc_family != AF_INET)
			return 0;

		if (!(access_request == LANDLOCK_ACCESS_NET_BIND_TCP ||
		      access_request == LANDLOCK_ACCESS_NET_BIND_UDP) ||
		fallthrough;
	case AF_INET:
		if (addrlen < sizeof(struct sockaddr_in))
			return -EINVAL;
		port = ((struct sockaddr_in *)address)->sin_port;
		break;

#if IS_ENABLED(CONFIG_IPV6)
	case AF_INET6:
		if (addrlen < SIN6_LEN_RFC2133)
			return -EINVAL;
		port = ((struct sockaddr_in6 *)address)->sin6_port;
		break;
#endif /* IS_ENABLED(CONFIG_IPV6) */

	default:
		return 0;
	}

		/*
		 * For compatibility reason, accept AF_UNSPEC for bind
		 * accesses (mapped to AF_INET) only if the address is
		 * INADDR_ANY (cf. __inet_bind).  Checking the address is
		 * required to not wrongfully return -EACCES instead of
		 * -EAFNOSUPPORT.
		 *
		 * We could return 0 and let the network stack handle these
		 * checks, but it is safer to return a proper error and test
		 * consistency thanks to kselftest.
		 */
		if (access_request == LANDLOCK_ACCESS_NET_BIND_TCP ||
		    access_request == LANDLOCK_ACCESS_NET_BIND_UDP) {
			/* addrlen has already been checked for AF_UNSPEC. */
			const struct sockaddr_in *const sockaddr =
				(struct sockaddr_in *)address;

			if (sock->sk->__sk_common.skc_family != AF_INET)
				return -EINVAL;

			if (sockaddr->sin_addr.s_addr != htonl(INADDR_ANY))
				return -EAFNOSUPPORT;
		}
	} else {
		/*
		 * Checks sa_family consistency to not wrongfully return
		 * -EACCES instead of -EINVAL.  Valid sa_family changes are
		 * only (from AF_INET or AF_INET6) to AF_UNSPEC.
		 *
		 * We could return 0 and let the network stack handle this
		 * check, but it is safer to return a proper error and test
		 * consistency thanks to kselftest.
		 */
		if (address->sa_family != sock->sk->__sk_common.skc_family)
			return -EINVAL;
	}

	id.key.data = (__force uintptr_t)port;
	BUILD_BUG_ON(sizeof(port) > sizeof(id.key.data));

	rule = landlock_find_rule(dom, id);
	access_request = landlock_init_layer_masks(
		dom, access_request, &layer_masks, LANDLOCK_KEY_NET_PORT);
	if (landlock_unmask_layers(rule, access_request, &layer_masks,
				   ARRAY_SIZE(layer_masks)))
		return 0;

	return -EACCES;
}

static int check_access_port(const struct landlock_ruleset *const dom,
			     access_mask_t access_request, __be16 port)
{
	layer_mask_t layer_masks[LANDLOCK_NUM_ACCESS_NET] = {};
	const struct landlock_rule *rule;
	const struct landlock_id id = {
		.key.data = (__force uintptr_t)port,
		.type = LANDLOCK_KEY_NET_PORT,
	};
	BUILD_BUG_ON(sizeof(port) > sizeof(id.key.data));

	rule = landlock_find_rule(dom, id);
	access_request = landlock_init_layer_masks(
		dom, access_request, &layer_masks, LANDLOCK_KEY_NET_PORT);
	if (landlock_unmask_layers(rule, access_request, &layer_masks,
				   ARRAY_SIZE(layer_masks)))
		return 0;

	return -EACCES;
}

static int hook_socket_bind(struct socket *const sock,
			    struct sockaddr *const address, const int addrlen)
{
	access_mask_t access_request;

	/*
	 * Check if it's a (potential) TCP or UDP socket. These checks
	 * could match e.g. Unix, netlink, or udplite sockets.
	 */
	if (sock->type == SOCK_STREAM)
		access_request = LANDLOCK_ACCESS_NET_BIND_TCP;
	else if (sock->type == SOCK_DGRAM)
		access_request = LANDLOCK_ACCESS_NET_BIND_UDP;
	else
		return 0;

	return current_check_access_socket(sock, address, addrlen,
					   access_request);
}

static int hook_socket_connect(struct socket *const sock,
			       struct sockaddr *const address,
			       const int addrlen)
{
	access_mask_t access_request;

	/*
	 * Check if it's a (potential) TCP or UDP socket. These checks
	 * could match e.g. Unix, netlink, or udplite sockets.
	 */
	if (sock->type == SOCK_STREAM)
		access_request = LANDLOCK_ACCESS_NET_CONNECT_TCP;
	else if (sock->type == SOCK_DGRAM)
		access_request = LANDLOCK_ACCESS_NET_CONNECT_UDP;
	else
		return 0;

	return current_check_access_socket(sock, address, addrlen,
					   access_request);
}

static int hook_socket_sendmsg(const struct socket *sock,
			       const struct msghdr *msg, const int size)
{
	const struct landlock_ruleset *const dom = get_current_net_domain();
	const struct sockaddr *address = (const struct sockaddr *)msg->msg_name;
	int err;
	__be16 port;

	if (!dom)
		return 0;
	if (WARN_ON_ONCE(dom->num_layers < 1))
		return -EACCES;
	/* We can't use sk_is_udp() because we need to handle AF_UNSPEC */
	if (sock->type != SOCK_DGRAM || sock->sk->sk_protocol != IPPROTO_UDP)
		return 0;

	/*
	 * Don't mimic all checks udp_sendmsg() and udpv6_sendmsg() do. Just
	 * read what we need for access control, and fail if we can't (e.g.
	 * because the input buffer is too short) with the same error codes as
	 * they do. Selftests enforce that these error codes do not diverge
	 * with the actual implementation's ones.
	 */

	/*
	 * If there is a more specific address in the message, it will take
	 * precedence over any connect()ed address. Base our access check on it.
	 */
	if (address) {
		const bool in_udpv6_sendmsg =
			(sock->sk->sk_prot == &udpv6_prot);

		err = get_addr_port(address, msg->msg_namelen, in_udpv6_sendmsg,
				    &port);
		if (err != 0)
			return err;

		/*
		 * In udpv6_sendmsg(), AF_UNSPEC is interpreted as "no address".
		 * In that case, the call above will succeed but without
		 * returning a port.
		 */
		if (in_udpv6_sendmsg && address->sa_family == AF_UNSPEC)
			address = NULL;
	}

	/*
	 * Without a message-specific destination address, the socket must be
	 * connect()ed to an address, base our access check on that one.
	 */
	if (!address) {
		/*
		 * We could let this through and count on udp_sendmsg() and
		 * udpv6_sendmsg() to error out, but they could change in the
		 * future and open a hole here without knowing. Enforce an
		 * error, and enforce in selftests that we don't diverge in
		 * behaviours compared to them.
		 */
		if (sock->sk->sk_state != TCP_ESTABLISHED)
			return -EDESTADDRREQ;

		port = inet_sk(sock->sk)->inet_dport;
	}

	return check_access_port(dom, LANDLOCK_ACCESS_NET_SENDMSG_UDP, port);
}

static int hook_socket_recvmsg(const struct socket *sock,
			       const struct msghdr *msg, const int size,
			       const int flags)
{
	const struct landlock_ruleset *const dom = get_current_net_domain();
	struct sock *sk = sock->sk;
	int err;
	__be16 port_bigendian;
	int ephemeral_low;
	int ephemeral_high;
	__u16 port_hostendian;

	if (!dom)
		return 0;
	if (WARN_ON_ONCE(dom->num_layers < 1))
		return -EACCES;
	/* We can't use sk_is_udp() because we need to handle AF_UNSPEC */
	if (sock->type != SOCK_DGRAM || sock->sk->sk_protocol != IPPROTO_UDP)
		return 0;

	/* "fast" path: socket is bound to an explicitly allowed port */
	port_bigendian = inet_sk(sk)->inet_sport;
	err = check_access_port(dom, LANDLOCK_ACCESS_NET_RECVMSG_UDP,
				port_bigendian);
	if (err != -EACCES)
		return err;

	/*
	 * Slow path: socket is bound to an ephemeral port. Need a second check
	 * on port 0 with different semantics ("any ephemeral port").
	 */
	inet_sk_get_local_port_range(sk, &ephemeral_low, &ephemeral_high);
	port_hostendian = ntohs(port_bigendian);
	if (ephemeral_low <= port_hostendian &&
	    port_hostendian <= ephemeral_high)
		return check_access_port(dom, LANDLOCK_ACCESS_NET_RECVMSG_UDP,
					 0);

	return -EACCES;
}

static struct security_hook_list landlock_hooks[] __ro_after_init = {
	LSM_HOOK_INIT(socket_bind, hook_socket_bind),
	LSM_HOOK_INIT(socket_connect, hook_socket_connect),
	/*
	 * Casts below needed to constify hook arguments (hooks do not
	 * modify socket state nor message).
	 */
	LSM_HOOK_INIT(socket_sendmsg, (int(*)(struct socket*, struct msghdr*, int))hook_socket_sendmsg),
	LSM_HOOK_INIT(socket_recvmsg, (int(*)(struct socket*, struct msghdr*, int, int))hook_socket_recvmsg),
};

__init void landlock_add_net_hooks(void)
{
	security_add_hooks(landlock_hooks, ARRAY_SIZE(landlock_hooks),
			   &landlock_lsmid);
}
