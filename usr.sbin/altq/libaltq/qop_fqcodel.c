/*	$NetBSD$	*/

/*
 * Copyright (c) 2026 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include <sys/param.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/ioctl.h>
#include <sys/fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <stddef.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <syslog.h>
#include <netdb.h>

#include <altq/altq.h>
#include <altq/altq_fqcodel.h>
#include "altq_qop.h"
#include "qop_fqcodel.h"

static int fqcodel_attach(struct ifinfo *);
static int fqcodel_detach(struct ifinfo *);
static int fqcodel_enable(struct ifinfo *);
static int fqcodel_disable(struct ifinfo *);

#define	FQCODEL_DEVICE	"/dev/altq/fqcodel"

static int fqcodel_fd = -1;
static int fqcodel_refcount = 0;

static struct qdisc_ops fqcodel_qdisc = {
	ALTQT_FQCODEL,
	"fqcodel",
	fqcodel_attach,
	fqcodel_detach,
	NULL,			/* clear */
	fqcodel_enable,
	fqcodel_disable,
	NULL,			/* add class */
	NULL,			/* modify class */
	NULL,			/* delete class */
	NULL,			/* add filter */
	NULL			/* delete filter */
};

/*
 * parser interface:
 *	interface <if> [bandwidth <bps>] [tbrsize <bytes>] fqcodel
 *	    [flows <n>] [qlimit <pkts>] [quantum <bytes>]
 *	    [target <ms>] [interval <ms>]
 */
static u_int
atousec(const char *s)
{
	char *cp;
	double v;

	v = strtod(s, &cp);
	if (*cp == '\0' || strcmp(cp, "ms") == 0)
		return (u_int)(v * 1000);
	if (strcmp(cp, "us") == 0)
		return (u_int)v;
	if (strcmp(cp, "s") == 0)
		return (u_int)(v * 1000000);
	LOG(LOG_ERR, 0, "bad time value '%s'", s);
	return 0;
}

int
fqcodel_interface_parser(const char *ifname, int argc, char **argv)
{
	u_int	bandwidth = 100000000;	/* 100Mbps */
	u_int	tbrsize = 0;
	struct fqcodel_conf conf;

	memset(&conf, 0, sizeof(conf));
	while (argc > 0) {
		if (EQUAL(*argv, "bandwidth")) {
			argc--; argv++;
			if (argc > 0)
				bandwidth = atobps(*argv);
		} else if (EQUAL(*argv, "tbrsize")) {
			argc--; argv++;
			if (argc > 0)
				tbrsize = atobytes(*argv);
		} else if (EQUAL(*argv, "flows")) {
			argc--; argv++;
			if (argc > 0)
				conf.flows = (u_int)strtoul(*argv, NULL, 0);
		} else if (EQUAL(*argv, "qlimit")) {
			argc--; argv++;
			if (argc > 0)
				conf.qlimit = (u_int)strtoul(*argv, NULL, 0);
		} else if (EQUAL(*argv, "quantum")) {
			argc--; argv++;
			if (argc > 0)
				conf.quantum = atobytes(*argv);
		} else if (EQUAL(*argv, "target")) {
			argc--; argv++;
			if (argc > 0)
				conf.target = atousec(*argv);
		} else if (EQUAL(*argv, "interval")) {
			argc--; argv++;
			if (argc > 0)
				conf.interval = atousec(*argv);
		} else if (EQUAL(*argv, "fqcodel")) {
			/* just skip */
		} else {
			LOG(LOG_ERR, 0, "Unknown keyword '%s'", *argv);
			return 0;
		}
		argc--; argv++;
	}

	if (qcmd_tbr_register(ifname, bandwidth, tbrsize) != 0)
		return 0;

	if (qcmd_fqcodel_add_if(ifname, bandwidth, &conf) != 0)
		return 0;
	return 1;
}

/*
 * qcmd api
 */
int
qcmd_fqcodel_add_if(const char *ifname, u_int bandwidth,
    const struct fqcodel_conf *conf)
{
	int error;

	error = qop_fqcodel_add_if(NULL, ifname, bandwidth, conf);
	if (error != 0)
		LOG(LOG_ERR, errno, "%s: can't add fqcodel on interface '%s'",
		    qoperror(error), ifname);
	return error;
}

/*
 * qop api
 */
int
qop_fqcodel_add_if(struct ifinfo **rp, const char *ifname, u_int bandwidth,
    const struct fqcodel_conf *conf)
{
	struct ifinfo *ifinfo = NULL;
	struct fqcodel_conf *fqconf;
	int error;

	if ((fqconf = calloc(1, sizeof(*fqconf))) == NULL)
		return QOPERR_NOMEM;
	if (conf != NULL)
		*fqconf = *conf;

	error = qop_add_if(&ifinfo, ifname, bandwidth, &fqcodel_qdisc, fqconf);
	if (error != 0) {
		free(fqconf);
		return error;
	}

	if (rp != NULL)
		*rp = ifinfo;
	return 0;
}

/*
 *  system call interfaces for qdisc_ops
 */
static int
fqcodel_attach(struct ifinfo *ifinfo)
{
	struct fqcodel_interface iface;
	struct fqcodel_conf conf;

	if (fqcodel_fd < 0 &&
	    (fqcodel_fd = open(FQCODEL_DEVICE, O_RDWR)) < 0 &&
	    (fqcodel_fd = open_module(FQCODEL_DEVICE, O_RDWR)) < 0) {
		LOG(LOG_ERR, errno, "FQCODEL open");
		return QOPERR_SYSCALL;
	}

	fqcodel_refcount++;
	memset(&iface, 0, sizeof(iface));
	strncpy(iface.fqcodel_ifname, ifinfo->ifname, IFNAMSIZ);

	if (ioctl(fqcodel_fd, FQCODEL_IF_ATTACH, &iface) < 0)
		return QOPERR_SYSCALL;

	conf = *(struct fqcodel_conf *)ifinfo->private;
	strncpy(conf.iface.fqcodel_ifname, ifinfo->ifname, IFNAMSIZ);
	if (ioctl(fqcodel_fd, FQCODEL_CONFIG, &conf) < 0)
		return QOPERR_SYSCALL;

	LOG(LOG_INFO, 0, "fqcodel attached to %s: %u flows, qlimit %u, "
	    "quantum %u, target %uus, interval %uus", iface.fqcodel_ifname,
	    conf.flows, conf.qlimit, conf.quantum, conf.target,
	    conf.interval);
	return 0;
}

static int
fqcodel_detach(struct ifinfo *ifinfo)
{
	struct fqcodel_interface iface;

	memset(&iface, 0, sizeof(iface));
	strncpy(iface.fqcodel_ifname, ifinfo->ifname, IFNAMSIZ);

	if (ioctl(fqcodel_fd, FQCODEL_IF_DETACH, &iface) < 0)
		return QOPERR_SYSCALL;

	if (--fqcodel_refcount == 0) {
		close(fqcodel_fd);
		fqcodel_fd = -1;
	}
	return 0;
}

static int
fqcodel_enable(struct ifinfo *ifinfo)
{
	struct fqcodel_interface iface;

	memset(&iface, 0, sizeof(iface));
	strncpy(iface.fqcodel_ifname, ifinfo->ifname, IFNAMSIZ);

	if (ioctl(fqcodel_fd, FQCODEL_ENABLE, &iface) < 0)
		return QOPERR_SYSCALL;
	return 0;
}

static int
fqcodel_disable(struct ifinfo *ifinfo)
{
	struct fqcodel_interface iface;

	memset(&iface, 0, sizeof(iface));
	strncpy(iface.fqcodel_ifname, ifinfo->ifname, IFNAMSIZ);

	if (ioctl(fqcodel_fd, FQCODEL_DISABLE, &iface) < 0)
		return QOPERR_SYSCALL;
	return 0;
}
