/*	$NetBSD$	*/
/* $OpenBSD: fq_codel.c,v 1.22 2026/10/25 14:17:33 bket Exp $ */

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
 * K. Nichols, V. Jacobson, A. McGregor and J. Iyengar, Controlled Delay
 * Active Queue Management, RFC 8289, January 2018
 *
 * T. Hoeiland-Joergensen, P. McKenney, D. Taht, J. Gettys and E. Dumazet,
 * The Flow Queue CoDel Packet Scheduler and Active Queue Management
 * Algorithm, RFC 8290, January 2018
 *
 * The CoDel and FQ-CoDel code is OpenBSD's sys/net/fq_codel.c (rev 1.22,
 * Mike Belopuhov), which is based on the implementation by Rasool Al-Saadi
 * (Swinburne University of Technology).  Only the glue is new: it runs as
 * an ALTQ discipline configured by altqd(8), flows are hashed from the
 * ALTQ flow info, and the enqueue time is kept in an mbuf tag.
 */

#include <sys/cdefs.h>
__KERNEL_RCSID(0, "$NetBSD$");

#ifdef _KERNEL_OPT
#include "opt_altq.h"
#include "opt_inet.h"
#endif

#ifdef ALTQ_FQCODEL

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/malloc.h>
#include <sys/mbuf.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/errno.h>
#include <sys/kernel.h>
#include <sys/kauth.h>
#include <sys/cprng.h>
#include <sys/hash.h>
#include <sys/time.h>

#include <net/if.h>
#include <netinet/in.h>

#include <altq/altq.h>
#include <altq/altq_conf.h>
#include <altq/altq_var.h>
#include <altq/altq_fqcodel.h>

/* Small mbuf list, like OpenBSD's mbuf_list. */
struct fqc_ml {
	struct mbuf	*ml_head;
	struct mbuf	*ml_tail;
	u_int		 ml_len;
};

static inline void
ml_init(struct fqc_ml *ml)
{
	ml->ml_head = ml->ml_tail = NULL;
	ml->ml_len = 0;
}

static inline void
ml_enqueue(struct fqc_ml *ml, struct mbuf *m)
{
	m->m_nextpkt = NULL;
	if (ml->ml_tail == NULL)
		ml->ml_head = m;
	else
		ml->ml_tail->m_nextpkt = m;
	ml->ml_tail = m;
	ml->ml_len++;
}

static inline struct mbuf *
ml_dequeue(struct fqc_ml *ml)
{
	struct mbuf *m;

	if ((m = ml->ml_head) != NULL) {
		if ((ml->ml_head = m->m_nextpkt) == NULL)
			ml->ml_tail = NULL;
		m->m_nextpkt = NULL;
		ml->ml_len--;
	}
	return m;
}

#define	ml_first(ml)	((ml)->ml_head)
#define	ml_len(ml)	((ml)->ml_len)

struct codel {
	struct fqc_ml	 q;

	unsigned int	 dropping:1;	/* Dropping state */
	unsigned int	 backlog:31;	/* Number of bytes in the queue */

	unsigned short	 drops;		/* Free running counter of drops */
	unsigned short	 ldrops;	/* Value from the previous run */

	int64_t		 start;		/* The moment queue was above target */
	int64_t		 next;		/* Next interval */
	int64_t		 delay;		/* Delay incurred by the last packet */
};

struct codel_params {
	int64_t		 target;
	int64_t		 interval;
	int64_t		 grace;
	int		 quantum;

	uint32_t	*intervals;
};

struct flow {
	struct codel		 cd;
	int			 active:1;
	int			 deficit:31;
	SIMPLEQ_ENTRY(flow)	 flowentry;
};
SIMPLEQ_HEAD(flowq, flow);

struct fqcodel {
	struct fqcodel		*fqc_next;	/* interface state list */
	struct ifaltq		*fqc_ifq;
	struct ifnet		*ifp;

	struct flowq		 newq;
	struct flowq		 oldq;

	struct flow		*flows;
	unsigned int		 qlength;

	struct codel_params	 cparams;

	unsigned int		 nflows;
	unsigned int		 qlimit;
	int			 quantum;
	uint32_t		 seed;		/* flow hash perturbation */

	unsigned int		 flags;
#define	FQCF_FIXED_QUANTUM	  0x1

	/* packet returned by ALTDQ_POLL, handed out by the next remove */
	struct mbuf		*poll_m;
	struct flow		*poll_flow;

	/* stats */
	struct fqcodel_pktcntr	 xmit_cnt;
	struct fqcodel_pktcntr	 drop_cnt;
	uint64_t		 overlimit_drops;
};

static struct fqcodel *fqcodel_list = NULL;

/* Default aggregate queue depth and number of flows */
static const unsigned int fqcodel_qlimit = 1024;
static const unsigned int fqcodel_nflows = 1024;

/* Delay target, 5ms */
static const int64_t codel_target = 5000000;

/* First 399 "100 / sqrt(x)" intervals, ns precision */
static const uint32_t codel_intervals[] = {
	100000000, 70710678, 57735027, 50000000, 44721360, 40824829, 37796447,
	35355339,  33333333, 31622777, 30151134, 28867513, 27735010, 26726124,
	25819889,  25000000, 24253563, 23570226, 22941573, 22360680, 21821789,
	21320072,  20851441, 20412415, 20000000, 19611614, 19245009, 18898224,
	18569534,  18257419, 17960530, 17677670, 17407766, 17149859, 16903085,
	16666667,  16439899, 16222142, 16012815, 15811388, 15617376, 15430335,
	15249857,  15075567, 14907120, 14744196, 14586499, 14433757, 14285714,
	14142136,  14002801, 13867505, 13736056, 13608276, 13483997, 13363062,
	13245324,  13130643, 13018891, 12909944, 12803688, 12700013, 12598816,
	12500000,  12403473, 12309149, 12216944, 12126781, 12038585, 11952286,
	11867817,  11785113, 11704115, 11624764, 11547005, 11470787, 11396058,
	11322770,  11250879, 11180340, 11111111, 11043153, 10976426, 10910895,
	10846523,  10783277, 10721125, 10660036, 10599979, 10540926, 10482848,
	10425721,  10369517, 10314212, 10259784, 10206207, 10153462, 10101525,
	10050378,  10000000, 9950372,  9901475,  9853293,  9805807,  9759001,
	9712859,   9667365,  9622504,  9578263,  9534626,  9491580,  9449112,
	9407209,   9365858,  9325048,  9284767,  9245003,  9205746,  9166985,
	9128709,   9090909,  9053575,  9016696,  8980265,  8944272,  8908708,
	8873565,   8838835,  8804509,  8770580,  8737041,  8703883,  8671100,
	8638684,   8606630,  8574929,  8543577,  8512565,  8481889,  8451543,
	8421519,   8391814,  8362420,  8333333,  8304548,  8276059,  8247861,
	8219949,   8192319,  8164966,  8137885,  8111071,  8084521,  8058230,
	8032193,   8006408,  7980869,  7955573,  7930516,  7905694,  7881104,
	7856742,   7832604,  7808688,  7784989,  7761505,  7738232,  7715167,
	7692308,   7669650,  7647191,  7624929,  7602859,  7580980,  7559289,
	7537784,   7516460,  7495317,  7474351,  7453560,  7432941,  7412493,
	7392213,   7372098,  7352146,  7332356,  7312724,  7293250,  7273930,
	7254763,   7235746,  7216878,  7198158,  7179582,  7161149,  7142857,
	7124705,   7106691,  7088812,  7071068,  7053456,  7035975,  7018624,
	7001400,   6984303,  6967330,  6950480,  6933752,  6917145,  6900656,
	6884284,   6868028,  6851887,  6835859,  6819943,  6804138,  6788442,
	6772855,   6757374,  6741999,  6726728,  6711561,  6696495,  6681531,
	6666667,   6651901,  6637233,  6622662,  6608186,  6593805,  6579517,
	6565322,   6551218,  6537205,  6523281,  6509446,  6495698,  6482037,
	6468462,   6454972,  6441566,  6428243,  6415003,  6401844,  6388766,
	6375767,   6362848,  6350006,  6337243,  6324555,  6311944,  6299408,
	6286946,   6274558,  6262243,  6250000,  6237829,  6225728,  6213698,
	6201737,   6189845,  6178021,  6166264,  6154575,  6142951,  6131393,
	6119901,   6108472,  6097108,  6085806,  6074567,  6063391,  6052275,
	6041221,   6030227,  6019293,  6008418,  5997601,  5986843,  5976143,
	5965500,   5954913,  5944383,  5933908,  5923489,  5913124,  5902813,
	5892557,   5882353,  5872202,  5862104,  5852057,  5842062,  5832118,
	5822225,   5812382,  5802589,  5792844,  5783149,  5773503,  5763904,
	5754353,   5744850,  5735393,  5725983,  5716620,  5707301,  5698029,
	5688801,   5679618,  5670480,  5661385,  5652334,  5643326,  5634362,
	5625440,   5616560,  5607722,  5598925,  5590170,  5581456,  5572782,
	5564149,   5555556,  5547002,  5538488,  5530013,  5521576,  5513178,
	5504819,   5496497,  5488213,  5479966,  5471757,  5463584,  5455447,
	5447347,   5439283,  5431254,  5423261,  5415304,  5407381,  5399492,
	5391639,   5383819,  5376033,  5368281,  5360563,  5352877,  5345225,
	5337605,   5330018,  5322463,  5314940,  5307449,  5299989,  5292561,
	5285164,   5277798,  5270463,  5263158,  5255883,  5248639,  5241424,
	5234239,   5227084,  5219958,  5212860,  5205792,  5198752,  5191741,
	5184758,   5177804,  5170877,  5163978,  5157106,  5150262,  5143445,
	5136655,   5129892,  5123155,  5116445,  5109761,  5103104,  5096472,
	5089866,   5083286,  5076731,  5070201,  5063697,  5057217,  5050763,
	5044333,   5037927,  5031546,  5025189,  5018856,  5012547,  5006262
};

static int fqcodel_enqueue(struct ifaltq *, struct mbuf *);
static struct mbuf *fqcodel_dequeue(struct ifaltq *, int);
static int fqcodel_request(struct ifaltq *, int, void *);
static void *fqcodel_classify(void *, struct mbuf *, int);
static int fqcodel_detach(struct fqcodel *);

static inline int64_t
nsecuptime(void)
{
	struct timespec ts;

	nanouptime(&ts);
	return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

/*
 * The enqueue time.  NetBSD mbufs have no timestamp field, so keep it
 * in a tag (the same one altq_codel uses).
 */
static inline int
fqc_set_timestamp(struct mbuf *m, int64_t now)
{
	struct m_tag *mtag;

	if ((mtag = m_tag_find(m, PACKET_TAG_ALTQ_CODEL)) == NULL) {
		mtag = m_tag_get(PACKET_TAG_ALTQ_CODEL, sizeof(int64_t),
		    M_NOWAIT);
		if (mtag == NULL)
			return ENOBUFS;
		m_tag_prepend(m, mtag);
	}
	*(int64_t *)(mtag + 1) = now;
	return 0;
}

static inline int64_t
fqc_timestamp(struct mbuf *m)
{
	struct m_tag *mtag;

	if ((mtag = m_tag_find(m, PACKET_TAG_ALTQ_CODEL)) == NULL)
		return 0;
	return *(int64_t *)(mtag + 1);
}

/*
 * CoDel implementation
 */

static void
codel_initparams(struct codel_params *cp, unsigned int target,
    unsigned int interval, int quantum)
{
	uint64_t mult;
	unsigned int i;

	/*
	 * Update observation intervals table according to the configured
	 * initial interval value.
	 */
	if (interval > codel_intervals[0]) {
		/*
		 * Select either specified target or 5% of an interval
		 * (RFC 8289, section 4.3).
		 */
		cp->target = MAX(target, interval / 20);
		cp->interval = interval;

		/* The coefficient is scaled up by a 1000 */
		mult = ((uint64_t)cp->interval * 1000) / codel_intervals[0];

		/* Prepare table of intervals */
		cp->intervals = malloc(__arraycount(codel_intervals) *
		    sizeof(codel_intervals[0]), M_DEVBUF, M_WAITOK | M_ZERO);
		for (i = 0; i < __arraycount(codel_intervals); i++)
			cp->intervals[i] = ((uint64_t)codel_intervals[i] *
			    mult) / 1000;
	} else {
		cp->target = MAX(target, codel_target);
		cp->interval = codel_intervals[0];
		cp->intervals = __UNCONST(codel_intervals);
	}

	cp->quantum = quantum;

	/* Grace period for delta reuse (RFC 8289, section 5.5) */
	cp->grace = 16 * cp->interval;
}

static void
codel_freeparams(struct codel_params *cp)
{
	if (cp->intervals != NULL && cp->intervals != codel_intervals)
		free(cp->intervals, M_DEVBUF);
	cp->intervals = NULL;
}

static inline unsigned int
codel_backlog(struct codel *cd)
{
	return cd->backlog;
}

static inline unsigned int
codel_qlength(struct codel *cd)
{
	return ml_len(&cd->q);
}

static inline void
codel_enqueue(struct codel *cd, struct mbuf *m)
{
	ml_enqueue(&cd->q, m);
	cd->backlog += m->m_pkthdr.len;
}

/*
 * Select the next interval according to the number of drops
 * in the current one relative to the provided timestamp.
 */
static inline void
control_law(struct codel *cd, struct codel_params *cp, int64_t rts)
{
	unsigned int idx;

	KASSERT(cd->drops > 0);
	idx = MIN(cd->drops - 1, __arraycount(codel_intervals) - 1);
	cd->next = rts + cp->intervals[idx];
}

/*
 * Pick the next enqueued packet and determine the queueing delay
 * as well as whether or not it's a good candidate for dropping
 * from the queue.
 *
 * The decision whether to drop the packet or not is made based
 * on the queueing delay target of 5ms and on the current queue
 * length in bytes which shouldn't be less than the amount of data
 * that arrives in a typical interarrival time (MTU-sized packets
 * arriving spaced by the amount of time it takes to send such a
 * packet on the bottleneck).
 */
static inline struct mbuf *
codel_next_packet(struct codel *cd, struct codel_params *cp, int64_t now,
    int *drop)
{
	struct mbuf *m;

	*drop = 0;

	m = ml_first(&cd->q);
	if (m == NULL) {
		KASSERT(cd->backlog == 0);
		/* Empty queue, reset interval */
		cd->start = 0;
		return NULL;
	}

	KASSERT(cd->backlog >= m->m_pkthdr.len);
	if (now - fqc_timestamp(m) < cp->target ||
	    cd->backlog - m->m_pkthdr.len <= cp->quantum) {
		/*
		 * The minimum delay decreased below the target, reset
		 * the current observation interval.
		 */
		cd->start = 0;
		return m;
	}

	if (cd->start == 0) {
		/*
		 * This is the first packet to be delayed for more than
		 * the target, start the first observation interval after
		 * a single RTT and see if the minimum delay goes below
		 * the target within the interval, otherwise punish the
		 * next packet.
		 */
		cd->start = now + cp->interval;
	} else if (now >= cd->start) {
		*drop = 1;
	}
	return m;
}

enum { INITIAL, ACCEPTING, FIRSTDROP, DROPPING, CONTROL, RECOVERY };

static inline int
codel_state_change(struct codel *cd, int64_t now, struct mbuf *m, int drop,
    int state)
{
	if (state == FIRSTDROP)
		return ACCEPTING;

	if (cd->dropping) {
		if (!drop)
			return RECOVERY;
		else if (now >= cd->next)
			return (state == DROPPING ? CONTROL : DROPPING);
	} else if (drop)
		return FIRSTDROP;

	if (m == NULL)
		return RECOVERY;

	return ACCEPTING;
}

static struct mbuf *
codel_commit(struct codel *cd, struct mbuf *m)
{
	struct mbuf *n;

	n = ml_dequeue(&cd->q);
	if (m)
		KASSERT(n == m);
	KASSERT(n != NULL);
	KASSERT(cd->backlog >= n->m_pkthdr.len);
	cd->backlog -= n->m_pkthdr.len;
	return n;
}

static struct mbuf *
codel_dequeue(struct codel *cd, struct codel_params *cp, int64_t now,
    struct fqc_ml *free_ml, uint64_t *dpkts, uint64_t *dbytes)
{
	struct mbuf *m;
	unsigned short delta;
	int drop, state, done = 0;

	state = INITIAL;

	while (!done) {
		m = codel_next_packet(cd, cp, now, &drop);
		state = codel_state_change(cd, now, m, drop, state);

		switch (state) {
		case FIRSTDROP:
			m = codel_commit(cd, m);
			ml_enqueue(free_ml, m);

			*dpkts += 1;
			*dbytes += m->m_pkthdr.len;

			cd->dropping = 1;

			/*
			 * If we're still within the grace period and not
			 * meeting our minimal delay target we treat this
			 * as a continuation of the previous observation
			 * interval and shrink it further.  Otherwise we
			 * start from the initial one.
			 */
			delta = cd->drops - cd->ldrops;
			if (delta > 1 && (now < cd->next ||
			    now - cd->next < cp->grace))
				cd->drops = delta;
			else
				cd->drops = 1;
			control_law(cd, cp, now);
			cd->ldrops = cd->drops;

			/* fetches the next packet and goes to ACCEPTING */
			break;
		case DROPPING:
			m = codel_commit(cd, m);
			ml_enqueue(free_ml, m);

			/*
			 * Prevent counter wrap. Once drops saturates, lower
			 * ldrops to preserve the delta for grace-period reuse,
			 * until the delta itself saturates
			 */
			if (cd->drops < USHRT_MAX)
				cd->drops++;
			else if (cd->ldrops > 0)
				cd->ldrops--;

			*dpkts += 1;
			*dbytes += m->m_pkthdr.len;

			/* fetches the next packet and goes to CONTROL */
			break;
		case CONTROL:
			if (drop) {
				control_law(cd, cp, cd->next);
				continue;
			}
			/* FALLTHROUGH */
		case RECOVERY:
			cd->dropping = 0;
			/* FALLTHROUGH */
		case ACCEPTING:
			done = 1;
			break;
		}
	}

	if (m != NULL)
		cd->delay = now - fqc_timestamp(m);

	return m;
}

static void
codel_purge(struct codel *cd, struct fqc_ml *ml)
{
	struct mbuf *m;

	while ((m = ml_dequeue(&cd->q)) != NULL)
		ml_enqueue(ml, m);
	cd->backlog = 0;
}

/*
 * FQ-CoDel implementation
 */

/*
 * Classifier, called by altq_etherclassify() with the mbuf data at the
 * network header.  Hash the 5-tuple and keep it in pattr_class; zero
 * means "no flow info", which ends up in flow queue 0.
 */
static void *
fqcodel_classify(void *clfier, struct mbuf *m, int af)
{
	struct fqcodel *fqc = clfier;
	struct flowinfo fi;
	uint32_t h;

	memset(&fi, 0, sizeof(fi));
	switch (af) {
	case AF_INET: {
		struct flowinfo_in *fin = (struct flowinfo_in *)&fi;
		struct {
			struct in_addr	src, dst;
			uint16_t	sport, dport;
			uint8_t		proto;
		} __packed k;

		if (altq_extractflow(m, af, &fi, FIMB4_ALL) == 0)
			return NULL;
		k.src = fin->fi_src;
		k.dst = fin->fi_dst;
		k.sport = fin->fi_sport;
		k.dport = fin->fi_dport;
		k.proto = fin->fi_proto;
		h = hash32_buf(&k, sizeof(k), fqc->seed);
		break;
	}
#ifdef INET6
	case AF_INET6: {
		struct flowinfo_in6 *fin6 = (struct flowinfo_in6 *)&fi;
		struct {
			struct in6_addr	src, dst;
			uint16_t	sport, dport;
			uint8_t		proto;
		} __packed k;

		if (altq_extractflow(m, af, &fi, FIMB6_ALL) == 0)
			return NULL;
		k.src = fin6->fi6_src;
		k.dst = fin6->fi6_dst;
		k.sport = fin6->fi6_sport;
		k.dport = fin6->fi6_dport;
		k.proto = fin6->fi6_proto;
		h = hash32_buf(&k, sizeof(k), fqc->seed);
		break;
	}
#endif
	default:
		return NULL;
	}
	/* keep it non-zero */
	return (void *)(uintptr_t)(h | 0x80000000U);
}

static inline struct flow *
classify_flow(struct fqcodel *fqc, struct mbuf *m)
{
	unsigned int index = 0;
	uintptr_t h = (uintptr_t)m->m_pkthdr.pattr_class;

	if (h != 0)
		index = (uint32_t)h % fqc->nflows;

	return &fqc->flows[index];
}

static void
fqc_freeml(struct fqcodel *fqc, struct fqc_ml *ml)
{
	struct mbuf *m;

	while ((m = ml_dequeue(ml)) != NULL) {
		if (m == fqc->poll_m)
			fqc->poll_m = NULL;
		IFQ_DEC_LEN(fqc->fqc_ifq);
		m_freem(m);
	}
}

static int
fqcodel_enqueue(struct ifaltq *ifq, struct mbuf *m)
{
	struct fqcodel *fqc = (struct fqcodel *)ifq->altq_disc;
	struct fqc_ml drops;
	struct flow *flow;
	unsigned int backlog = 0;
	unsigned int i, ndrop;

	if ((m->m_flags & M_PKTHDR) == 0 ||
	    fqc_set_timestamp(m, nsecuptime()) != 0) {
		fqc->drop_cnt.packets++;
		fqc->drop_cnt.bytes += m_pktlen(m);
		m_freem(m);
		return ENOBUFS;
	}

	flow = classify_flow(fqc, m);
	codel_enqueue(&flow->cd, m);
	fqc->qlength++;
	IFQ_INC_LEN(ifq);

	if (!flow->active) {
		SIMPLEQ_INSERT_TAIL(&fqc->newq, flow, flowentry);
		flow->deficit = fqc->quantum;
		flow->active = 1;
	}

	/*
	 * If total queue length exceeds the limit, find the flow with the
	 * largest backlog and drop up to half of its packets, with a
	 * maximum of 64, from the head. Implements RFC 8290, section 4.1
	 * batch drop to handle overload efficiently.
	 */
	if (fqc->qlength > fqc->qlimit) {
		for (i = 0; i < fqc->nflows; i++) {
			if (codel_backlog(&fqc->flows[i].cd) > backlog) {
				flow = &fqc->flows[i];
				backlog = codel_backlog(&flow->cd);
			}
		}

		KASSERT(flow != NULL);

		ndrop = MIN(MAX(codel_qlength(&flow->cd) / 2, 1), 64);

		ml_init(&drops);
		for (i = 0; i < ndrop; i++) {
			if (ml_first(&flow->cd.q) == NULL)
				break;
			m = codel_commit(&flow->cd, NULL);
			fqc->drop_cnt.packets++;
			fqc->drop_cnt.bytes += m->m_pkthdr.len;
			fqc->overlimit_drops++;
			fqc->qlength--;
			ml_enqueue(&drops, m);
		}
		fqc_freeml(fqc, &drops);
	}

	return 0;
}

static inline struct flowq *
select_queue(struct fqcodel *fqc)
{
	struct flowq *fq = NULL;

	if (!SIMPLEQ_EMPTY(&fqc->newq))
		fq = &fqc->newq;
	else if (!SIMPLEQ_EMPTY(&fqc->oldq))
		fq = &fqc->oldq;
	return fq;
}

static inline struct flow *
first_flow(struct fqcodel *fqc, struct flowq **fq)
{
	struct flow *flow;

	while ((*fq = select_queue(fqc)) != NULL) {
		while ((flow = SIMPLEQ_FIRST(*fq)) != NULL) {
			if (flow->deficit <= 0) {
				flow->deficit += fqc->quantum;
				SIMPLEQ_REMOVE_HEAD(*fq, flowentry);
				SIMPLEQ_INSERT_TAIL(&fqc->oldq, flow,
				    flowentry);
			} else
				return flow;
		}
	}

	return NULL;
}

static inline struct flow *
next_flow(struct fqcodel *fqc, struct flow *flow, struct flowq **fq)
{
	SIMPLEQ_REMOVE_HEAD(*fq, flowentry);

	if (*fq == &fqc->newq && !SIMPLEQ_EMPTY(&fqc->oldq)) {
		/* A packet was dropped, starve the queue */
		SIMPLEQ_INSERT_TAIL(&fqc->oldq, flow, flowentry);
	} else {
		/* A packet was dropped on a starved queue, disable it */
		flow->active = 0;
	}

	return first_flow(fqc, fq);
}

static struct mbuf *
fqcodel_deq_begin(struct fqcodel *fqc, struct flow **cookiep)
{
	struct fqc_ml ml;
	struct flowq *fq;
	struct flow *flow;
	struct mbuf *m;
	int64_t now;

	if ((fqc->flags & FQCF_FIXED_QUANTUM) == 0)
		fqc->quantum = fqc->ifp->if_mtu + max_linkhdr;

	now = nsecuptime();

	ml_init(&ml);
	for (flow = first_flow(fqc, &fq); flow != NULL;
	    flow = next_flow(fqc, flow, &fq)) {
		m = codel_dequeue(&flow->cd, &fqc->cparams, now, &ml,
		    &fqc->drop_cnt.packets, &fqc->drop_cnt.bytes);

		KASSERT(fqc->qlength >= ml_len(&ml));
		fqc->qlength -= ml_len(&ml);
		fqc_freeml(fqc, &ml);

		if (m != NULL) {
			flow->deficit -= m->m_pkthdr.len;
			*cookiep = flow;
			return m;
		}
	}

	return NULL;
}

static void
fqcodel_deq_commit(struct fqcodel *fqc, struct mbuf *m, struct flow *flow)
{
	KASSERT(fqc->qlength > 0);
	fqc->qlength--;

	fqc->xmit_cnt.packets++;
	fqc->xmit_cnt.bytes += m->m_pkthdr.len;

	(void)codel_commit(&flow->cd, m);
}

static struct mbuf *
fqcodel_dequeue(struct ifaltq *ifq, int op)
{
	struct fqcodel *fqc = (struct fqcodel *)ifq->altq_disc;
	struct flow *flow;
	struct mbuf *m;

	if (IFQ_IS_EMPTY(ifq))
		return NULL;

	if (op == ALTDQ_POLL) {
		if (fqc->poll_m == NULL)
			fqc->poll_m = fqcodel_deq_begin(fqc, &fqc->poll_flow);
		return fqc->poll_m;
	}

	if (fqc->poll_m != NULL) {
		m = fqc->poll_m;
		flow = fqc->poll_flow;
		fqc->poll_m = NULL;
	} else if ((m = fqcodel_deq_begin(fqc, &flow)) == NULL)
		return NULL;

	fqcodel_deq_commit(fqc, m, flow);
	IFQ_DEC_LEN(ifq);
	return m;
}

static void
fqcodel_purge(struct fqcodel *fqc)
{
	struct fqc_ml ml;
	unsigned int i;

	ml_init(&ml);
	for (i = 0; fqc->flows != NULL && i < fqc->nflows; i++) {
		codel_purge(&fqc->flows[i].cd, &ml);
		fqc->flows[i].active = 0;
	}
	SIMPLEQ_INIT(&fqc->newq);
	SIMPLEQ_INIT(&fqc->oldq);
	fqc->drop_cnt.packets += ml_len(&ml);
	fqc_freeml(fqc, &ml);
	fqc->qlength = 0;
	fqc->poll_m = NULL;
	if (ALTQ_IS_ENABLED(fqc->fqc_ifq))
		fqc->fqc_ifq->ifq_len = 0;
}

static int
fqcodel_request(struct ifaltq *ifq, int req, void *arg)
{
	struct fqcodel *fqc = (struct fqcodel *)ifq->altq_disc;

	switch (req) {
	case ALTRQ_PURGE:
		fqcodel_purge(fqc);
		break;
	}
	return 0;
}

static void
fqcodel_free_flows(struct fqcodel *fqc)
{
	codel_freeparams(&fqc->cparams);
	if (fqc->flows != NULL)
		free(fqc->flows, M_DEVBUF);
	fqc->flows = NULL;
}

/*
 * Set the parameters and (re)allocate the flow table.  The new table is
 * allocated first and swapped in with the interface queue locked, so this
 * also works while the discipline is enabled.
 */
static int
fqcodel_setup(struct fqcodel *fqc, const struct fqcodel_conf *cf)
{
	unsigned int flows = fqcodel_nflows;
	unsigned int qlimit = fqcodel_qlimit;
	unsigned int target = 0, interval = 0;
	struct codel_params ncp, ocp;
	struct flow *nflows, *oflows;
	int quantum = 0, fixed = 0, s;

	if (cf != NULL) {
		if (cf->flows > 0xffff || cf->quantum > 0x7fffffff ||
		    cf->target > UINT_MAX / 1000 ||
		    cf->interval > UINT_MAX / 1000)
			return EINVAL;
		if (cf->flows != 0)
			flows = cf->flows;
		if (cf->qlimit != 0)
			qlimit = cf->qlimit;
		quantum = cf->quantum;
		/* usec -> nsec */
		target = cf->target * 1000;
		interval = cf->interval * 1000;
	}
	if (quantum > 0)
		fixed = 1;
	else
		quantum = fqc->ifp->if_mtu + max_linkhdr;

	codel_initparams(&ncp, target, interval, quantum);
	nflows = malloc(flows * sizeof(struct flow), M_DEVBUF,
	    M_WAITOK | M_ZERO);

	s = splnet();
	mutex_enter(fqc->fqc_ifq->ifq_lock);
	fqcodel_purge(fqc);
	ocp = fqc->cparams;
	oflows = fqc->flows;
	fqc->cparams = ncp;
	fqc->flows = nflows;
	fqc->nflows = flows;
	fqc->qlimit = qlimit;
	fqc->quantum = quantum;
	fqc->flags = fixed ? FQCF_FIXED_QUANTUM : 0;
	SIMPLEQ_INIT(&fqc->newq);
	SIMPLEQ_INIT(&fqc->oldq);
	mutex_exit(fqc->fqc_ifq->ifq_lock);
	splx(s);

	codel_freeparams(&ocp);
	if (oflows != NULL)
		free(oflows, M_DEVBUF);
	return 0;
}

/*
 * FQ-CoDel device interface (ALTQ3)
 */
altqdev_decl(fqcodel);

int
fqcodelopen(dev_t dev, int flag, int fmt, struct lwp *l)
{
	/* everything will be done when the queueing scheme is attached. */
	return 0;
}

int
fqcodelclose(dev_t dev, int flag, int fmt, struct lwp *l)
{
	struct fqcodel *fqc;
	int err, error = 0;

	while ((fqc = fqcodel_list) != NULL) {
		err = fqcodel_detach(fqc);
		if (err != 0 && error == 0)
			error = err;
	}
	return error;
}

int
fqcodelioctl(dev_t dev, ioctlcmd_t cmd, void *addr, int flag, struct lwp *l)
{
	struct fqcodel_interface *ifacep;
	struct fqcodel *fqc;
	struct ifnet *ifp;
	int s, error = 0;

	/* check super-user privilege */
	switch (cmd) {
	case FQCODEL_GETSTATS:
		break;
	default:
		if ((error = kauth_authorize_network(l->l_cred,
		    KAUTH_NETWORK_ALTQ, KAUTH_REQ_NETWORK_ALTQ_FQCODEL, NULL,
		    NULL, NULL)) != 0)
			return error;
		break;
	}

	switch (cmd) {
	case FQCODEL_ENABLE:
		ifacep = (struct fqcodel_interface *)addr;
		if ((fqc = altq_lookup(ifacep->fqcodel_ifname,
		    ALTQT_FQCODEL)) == NULL) {
			error = EBADF;
			break;
		}
		error = altq_enable(fqc->fqc_ifq);
		break;

	case FQCODEL_DISABLE:
		ifacep = (struct fqcodel_interface *)addr;
		if ((fqc = altq_lookup(ifacep->fqcodel_ifname,
		    ALTQT_FQCODEL)) == NULL) {
			error = EBADF;
			break;
		}
		error = altq_disable(fqc->fqc_ifq);
		break;

	case FQCODEL_IF_ATTACH:
		ifacep = (struct fqcodel_interface *)addr;
		if ((ifp = ifunit(ifacep->fqcodel_ifname)) == NULL) {
			error = ENXIO;
			break;
		}
		fqc = malloc(sizeof(*fqc), M_DEVBUF, M_WAITOK | M_ZERO);
		fqc->ifp = ifp;
		fqc->fqc_ifq = &ifp->if_snd;
		fqc->seed = cprng_fast32();
		(void)fqcodel_setup(fqc, NULL);

		s = splnet();
		error = altq_attach(&ifp->if_snd, ALTQT_FQCODEL, fqc,
		    fqcodel_enqueue, fqcodel_dequeue, fqcodel_request,
		    fqc, fqcodel_classify);
		splx(s);
		if (error) {
			fqcodel_free_flows(fqc);
			free(fqc, M_DEVBUF);
			break;
		}
		fqc->fqc_next = fqcodel_list;
		fqcodel_list = fqc;
		break;

	case FQCODEL_IF_DETACH:
		ifacep = (struct fqcodel_interface *)addr;
		if ((fqc = altq_lookup(ifacep->fqcodel_ifname,
		    ALTQT_FQCODEL)) == NULL) {
			error = EBADF;
			break;
		}
		error = fqcodel_detach(fqc);
		break;

	case FQCODEL_CONFIG: {
		struct fqcodel_conf *cf = (struct fqcodel_conf *)addr;

		if ((fqc = altq_lookup(cf->iface.fqcodel_ifname,
		    ALTQT_FQCODEL)) == NULL) {
			error = EBADF;
			break;
		}
		error = fqcodel_setup(fqc, cf);
		cf->flows = fqc->nflows;
		cf->qlimit = fqc->qlimit;
		cf->quantum = fqc->quantum;
		cf->target = fqc->cparams.target / 1000;
		cf->interval = fqc->cparams.interval / 1000;
		break;
	}

	case FQCODEL_GETSTATS: {
		struct fqcodel_ifstats *st = (struct fqcodel_ifstats *)addr;
		unsigned int i;
		int64_t delay;

		if ((fqc = altq_lookup(st->iface.fqcodel_ifname,
		    ALTQT_FQCODEL)) == NULL) {
			error = EBADF;
			break;
		}
		mutex_enter(fqc->fqc_ifq->ifq_lock);
		st->xmit_cnt = fqc->xmit_cnt;
		st->drop_cnt = fqc->drop_cnt;
		st->overlimit_drops = fqc->overlimit_drops;
		st->qlength = fqc->qlength;
		st->qlimit = fqc->qlimit;
		st->flows = fqc->nflows;
		st->quantum = fqc->quantum;
		st->target = fqc->cparams.target / 1000;
		st->interval = fqc->cparams.interval / 1000;
		st->active_flows = 0;
		st->delaysum = st->delaysumsq = 0;
		for (i = 0; i < fqc->nflows; i++) {
			if (codel_qlength(&fqc->flows[i].cd) == 0)
				continue;
			/* Scale down to microseconds to avoid overflows */
			delay = fqc->flows[i].cd.delay / 1000;
			st->delaysum += delay;
			st->delaysumsq += delay * delay;
			st->active_flows++;
		}
		mutex_exit(fqc->fqc_ifq->ifq_lock);
		break;
	}

	default:
		error = EINVAL;
		break;
	}
	return error;
}

static int
fqcodel_detach(struct fqcodel *fqc)
{
	struct fqcodel *tmp;
	int error, s;

	s = splnet();
	if (ALTQ_IS_ENABLED(fqc->fqc_ifq))
		altq_disable(fqc->fqc_ifq);

	mutex_enter(fqc->fqc_ifq->ifq_lock);
	fqcodel_purge(fqc);
	mutex_exit(fqc->fqc_ifq->ifq_lock);

	if ((error = altq_detach(fqc->fqc_ifq)) != 0) {
		splx(s);
		return error;
	}
	splx(s);

	if (fqcodel_list == fqc)
		fqcodel_list = fqc->fqc_next;
	else {
		for (tmp = fqcodel_list; tmp != NULL; tmp = tmp->fqc_next)
			if (tmp->fqc_next == fqc) {
				tmp->fqc_next = fqc->fqc_next;
				break;
			}
		if (tmp == NULL)
			printf("fqcodel_detach: no state found in list!\n");
	}

	fqcodel_free_flows(fqc);
	free(fqc, M_DEVBUF);
	return 0;
}

#endif /* ALTQ_FQCODEL */
