/*	$NetBSD$	*/
/* $OpenBSD: fq_codel.h,v 1.4 2020/06/18 23:29:59 dlg Exp $ */

/*
 * Copyright (c) 2017 Mike Belopuhov
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * FQ-CoDel (RFC 8290) as an ALTQ discipline.  The algorithm is
 * OpenBSD's sys/net/fq_codel.c (rev 1.22) by Mike Belopuhov.
 */

#ifndef _ALTQ_ALTQ_FQCODEL_H_
#define	_ALTQ_ALTQ_FQCODEL_H_

#include <altq/altq.h>

struct fqcodel_interface {
	char	fqcodel_ifname[IFNAMSIZ];
};

/* zero means default */
struct fqcodel_conf {
	struct fqcodel_interface iface;
	u_int	flows;		/* number of flow queues (1024) */
	u_int	qlimit;		/* total packet limit (1024) */
	u_int	quantum;	/* DRR quantum in bytes (MTU + link header) */
	u_int	target;		/* CoDel target delay, usec (5000) */
	u_int	interval;	/* CoDel interval, usec (100000) */
};

struct fqcodel_pktcntr {
	u_int64_t	packets;
	u_int64_t	bytes;
};

struct fqcodel_ifstats {
	struct fqcodel_interface iface;
	struct fqcodel_pktcntr	xmit_cnt;
	struct fqcodel_pktcntr	drop_cnt;	/* all drops */
	u_int64_t		overlimit_drops; /* drops because of qlimit */
	u_int			qlength;
	u_int			qlimit;
	u_int			flows;		/* configured flow queues */
	u_int			active_flows;	/* flows with packets */
	u_int			quantum;
	u_int			target;		/* usec */
	u_int			interval;	/* usec */
	u_int64_t		delaysum;	/* usec, over active flows */
	u_int64_t		delaysumsq;
};

/* numbers not used by the other ALTQ disciplines (kdump needs them unique) */
#define	FQCODEL_IF_ATTACH	_IOW('Q', 40, struct fqcodel_interface)
#define	FQCODEL_IF_DETACH	_IOW('Q', 41, struct fqcodel_interface)
#define	FQCODEL_ENABLE		_IOW('Q', 42, struct fqcodel_interface)
#define	FQCODEL_DISABLE		_IOW('Q', 43, struct fqcodel_interface)
#define	FQCODEL_CONFIG		_IOWR('Q', 44, struct fqcodel_conf)
#define	FQCODEL_GETSTATS	_IOWR('Q', 45, struct fqcodel_ifstats)

#endif /* _ALTQ_ALTQ_FQCODEL_H_ */
