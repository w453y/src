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
#include <sys/ioctl.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <net/if.h>
#include <netinet/in.h>
#include <altq/altq.h>
#include <altq/altq_fqcodel.h>

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <signal.h>
#include <errno.h>
#include <err.h>

#include "altqstat.h"

void
fqcodel_stat_loop(int fd, const char *ifname, int count, int interval)
{
	struct fqcodel_ifstats st;
	struct timeval cur_time, last_time;
	u_int64_t last_bytes;
	double sec, avg, sd;
	int cnt = count;
	sigset_t omask;

	memset(&st, 0, sizeof(st));
	strlcpy(st.iface.fqcodel_ifname, ifname,
	    sizeof(st.iface.fqcodel_ifname));

	gettimeofday(&last_time, NULL);
	last_time.tv_sec -= interval;
	last_bytes = 0;

	for (;;) {
		if (ioctl(fd, FQCODEL_GETSTATS, &st) < 0)
			err(1, "ioctl FQCODEL_GETSTATS");

		gettimeofday(&cur_time, NULL);
		sec = calc_interval(&cur_time, &last_time);

		printf("fqcodel on %s: %u flows, quantum %u, target %.1fms, "
		    "interval %.1fms\n", ifname, st.flows, st.quantum,
		    st.target / 1000.0, st.interval / 1000.0);
		printf(" qlength: %u/%u, active flows: %u\n",
		    st.qlength, st.qlimit, st.active_flows);
		printf(" xmit: %llu pkts (%llu bytes), drop: %llu pkts "
		    "(%llu bytes, %llu over qlimit)\n",
		    (ull)st.xmit_cnt.packets, (ull)st.xmit_cnt.bytes,
		    (ull)st.drop_cnt.packets, (ull)st.drop_cnt.bytes,
		    (ull)st.overlimit_drops);
		if (st.active_flows > 0) {
			avg = (double)st.delaysum / st.active_flows;
			sd = (double)st.delaysumsq / st.active_flows - avg * avg;
			sd = sd > 0 ? sqrt(sd) : 0;
			printf(" delay of the active flows: avg %.2fms, "
			    "stddev %.2fms\n", avg / 1000, sd / 1000);
		}
		printf(" throughput: %sbps\n",
		    rate2str(calc_rate(st.xmit_cnt.bytes, last_bytes, sec)));
		printf("\n");

		last_bytes = st.xmit_cnt.bytes;
		last_time = cur_time;

		if (count != 0 && --cnt == 0)
			break;

		/* wait for alarm signal */
		if (sigprocmask(SIG_BLOCK, NULL, &omask) == 0)
			sigsuspend(&omask);
	}
}
