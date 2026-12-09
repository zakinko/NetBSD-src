/*	$NetBSD: pmap.c,v 1.125 2026/08/23 22:08:40 riastradh Exp $	*/
/*-
 * Copyright (c) 2001 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Matt Thomas <matt@3am-software.com> of Allegro Networks, Inc.
 *
 * Support for PPC64 Bridge mode added by Sanjay Lal <sanjayl@kymasys.com>
 * of Kyma Systems LLC.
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

/*
 * Copyright (C) 1995, 1996 Wolfgang Solfrank.
 * Copyright (C) 1995, 1996 TooLs GmbH.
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
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *	This product includes software developed by TooLs GmbH.
 * 4. The name of TooLs GmbH may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY TOOLS GMBH ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL TOOLS GMBH BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS;
 * OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
 * OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF
 * ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include <sys/cdefs.h>
__KERNEL_RCSID(0, "$NetBSD: pmap.c,v 1.125 2026/08/23 22:08:40 riastradh Exp $");

#define	PMAP_NOOPNAMES

#ifdef _KERNEL_OPT
#include "opt_altivec.h"
#include "opt_multiprocessor.h"
#include "opt_pmap.h"
#include "opt_ppcarch.h"
#endif

#include <sys/param.h>
#include <sys/proc.h>
#include <sys/pool.h>
#include <sys/queue.h>
#include <sys/device.h>		/* for evcnt */
#include <sys/systm.h>
#include <sys/atomic.h>

#include <uvm/uvm.h>
#include <uvm/uvm_physseg.h>

#include <machine/powerpc.h>
#include <powerpc/bat.h>
#include <powerpc/pcb.h>
#include <powerpc/psl.h>
#include <powerpc/spr.h>
#include <powerpc/oea/spr.h>
#include <powerpc/oea/sr_601.h>

#ifdef ALTIVEC
extern int pmap_use_altivec;
#endif

#ifdef PMAP_MEMLIMIT
static paddr_t pmap_memlimit = PMAP_MEMLIMIT;
#else
static paddr_t pmap_memlimit = -PAGE_SIZE;		/* there is no limit */
#endif

extern struct pmap kernel_pmap_;
static unsigned int pmap_pages_stolen;
static u_long pmap_pte_valid;
#if defined(DIAGNOSTIC) || defined(DEBUG) || defined(PMAPCHECK)
static u_long pmap_pvo_enter_depth;
static u_long pmap_pvo_remove_depth;
#endif

#ifndef MSGBUFADDR
extern paddr_t msgbuf_paddr;
#endif

static struct mem_region *mem, *avail;
static u_int mem_cnt, avail_cnt;

#if defined(PMAP_OEA64_SLB)
/*
 * Physical memory from segment 1 up to this is mapped at PMAP_DMAP_BASE
 * with large pages, so the SLB entries of those ESIDs carry L.  Zero
 * until pmap_setup_segment0_map() has laid them down, which is what
 * keeps an entry from claiming a size the page table does not have.
 * Segment 0 is not among them: it is mapped 1:1 with 4KB pages and the
 * kernel is running out of it before any of this.
 */
static paddr_t pmap_dmap_end;

static inline bool
pmap_dmap_large_p(vaddr_t va)
{

	return va >= PMAP_DMAP_BASE + SEGMENT_LENGTH &&
	    va - PMAP_DMAP_BASE < pmap_dmap_end;
}

/*
 * 2^m, the implemented real address.  m = 42: 970FX User's Manual v1.7,
 * Table 5-1; 970MP v2.3, 5.1; Cell BE Handbook v1.11, 4.2.6.4.  m = 50:
 * POWER8 User's Manual v1.3, 1.1 and 2.3.7.  m = 56 with the hashed page
 * table: POWER9 User's Manual v2.1, 1.1 and 2.3.7.  Power10 implements
 * RA 11:63 but takes RA(11) = 1 as control memory, reached only by paste
 * (User's Manual v1.0, 5.9.1 and 5.9.2), so memory ends below 2^52.
 */
static paddr_t
pmap_slb_real_limit(void)
{

	switch (mfpvr() >> 16) {
	case IBMPOWER8:
		return (paddr_t)1 << 50;
	case IBMPOWER9:
		return (paddr_t)1 << 56;
	case IBMPOWER10:
		return (paddr_t)1 << 52;
	default:
		return (paddr_t)1 << 42;
	}
}

/*
 * Nonzero when the page table is a hypervisor's and not this kernel's:
 * the LPAR option of LoPAPR 1.1.  It is then "a hypervisor resource"
 * (Power ISA 2.07, Book III-S 5.7.7.1, Programming Note), tlbie, tlbiel
 * and tlbsync are hypervisor privileged (5.9.3.3), and SDR1 can be
 * written only in hypervisor state (POWER8 User's Manual v1.3, Table
 * 3-8).  Entries are made and removed with the hcall()s of 14.5.4.1
 * instead, and each of those does its own tlbie.
 *
 * The value is log2 of the table's size in bytes, from "ibm,pft-size"
 * (B.6.4); ofwoea sets it before pmap_bootstrap().
 *
 * The partition cannot read that table.  pmap_pteg_table is then a copy
 * kept in the kernel's own memory, written alongside every hcall(), so
 * the code that searches it -- spill, the pvo checks, ddb -- reads the
 * copy unchanged.  Keeping a copy is this kernel's choice; LoPAPR only
 * offers H_READ.  What the copy cannot follow is R and C, which the
 * processor sets in the real entry, so those are always asked of the
 * hypervisor.
 */
u_int pmap_pft_shift;
#define	PMAP_PAPR_P()	(pmap_pft_shift != 0)

/* LoPAPR 1.1, Table 176 */
#define	H_REMOVE	0x04
#define	H_ENTER		0x08
#define	H_READ		0x0c
#define	H_CLEAR_MOD	0x10
#define	H_CLEAR_REF	0x14

/* Table 178; the numbers are bits of a 64-bit flags word */
#define	H_EXACT		__BIT(63 - 24)
#define	H_READ_4	__BIT(63 - 26)

/* Table 180 */
#define	H_SUCCESS	0
#define	H_BUSY		1
#define	H_LONG_BUSY_MIN	9900
#define	H_LONG_BUSY_MAX	9905

/*
 * The platform's own entries for the real mode area: "bolted", PTE bit
 * 59, which the OS must not remove (R1-14.1.2-2).  They sit in the last
 * slot of a group (R1-14.1.2-5).  Bit 59 is one of the software bits
 * (Book III-S 5.7.7.1, Figure 24), which this pmap does not otherwise use.
 */
#define	PTE_PAPR_BOLTED	0x0000000000000010ULL

/*
 * 14.5.3: the token and parameters go in r3 up, the status comes back
 * in r3 and the outputs in r4 up, and r0, r3-r12, CTR, XER and CR fields
 * 0, 1 and 5-7 are not preserved.  sc with LEV=1 invokes the hypervisor
 * (Book III-S 3.3.1).  out[] takes r4-r11, the most any of these
 * returns (H_READ with READ_4, 14.5.4.1.3).
 */
static long
pmap_hcall1(register_t token, register_t flags, register_t ptex,
    register_t pteh, register_t ptel, register_t out[8])
{
	register register_t r3 __asm("r3") = token;
	register register_t r4 __asm("r4") = flags;
	register register_t r5 __asm("r5") = ptex;
	register register_t r6 __asm("r6") = pteh;
	register register_t r7 __asm("r7") = ptel;
	register register_t r8 __asm("r8");
	register register_t r9 __asm("r9");
	register register_t r10 __asm("r10");
	register register_t r11 __asm("r11");

	__asm volatile("sc 1"
	    : "+r"(r3), "+r"(r4), "+r"(r5), "+r"(r6), "+r"(r7),
	      "=r"(r8), "=r"(r9), "=r"(r10), "=r"(r11)
	    :
	    : "r0", "r12", "ctr", "xer", "cr0", "cr1", "cr5", "cr6", "cr7",
	      "memory");
	out[0] = r4; out[1] = r5; out[2] = r6; out[3] = r7;
	out[4] = r8; out[5] = r9; out[6] = r10; out[7] = r11;
	return r3;
}

/*
 * The hcall-pft functions are of the Critical class: meeting a busy
 * resource they back out and return H_Busy, and "when subsequently
 * called, the operation begins again" (PAPR 10.60, Table 176).  The
 * long-busy codes are "identical to H_Busy", and an OS that cannot wait
 * is "free to immediately turn around and try again" (Table 180).
 */
static long
pmap_hcall(register_t token, register_t flags, register_t ptex,
    register_t pteh, register_t ptel, register_t out[8])
{
	long rv;

	do {
		rv = pmap_hcall1(token, flags, ptex, pteh, ptel, out);
	} while (rv == H_BUSY ||
	    (rv >= H_LONG_BUSY_MIN && rv <= H_LONG_BUSY_MAX));
	return rv;
}

/*
 * With translation off a partition reaches only its real mode area, the
 * first logical memory block, which starts at 0 (LoPAPR 14.1.1); past it
 * the access is a storage interrupt.  pmap_bootstrap1() writes the page
 * table copy and the pvo table with translation off, and interrupts are
 * taken the same way, so in a partition pmap_boot_find_memory() keeps
 * what it hands out from the bottom below this.  mem[] is the "reg" of
 * /memory in firmware order, so the region at 0 is that first block.
 * The message buffer, taken from the top, is written only after
 * oea_startup() has mapped it.  cpu_spinup() keeps a secondary
 * processor's hatch stack below it too.
 */
paddr_t pmap_boot_rma_end;

static paddr_t
pmap_papr_rma_end(void)
{
	u_int i;

	for (i = 0; i < mem_cnt; i++)
		if (mem[i].start == 0)
			return mem[i].size;
	panic("pmap: no memory region at 0 for the real mode area");
}

static inline register_t
pmap_ptex(volatile const struct pte *pt)
{

	return pt - &pmap_pteg_table[0].pt[0];
}
#endif

#if !defined(PMAP_OEA64) && !defined(PMAP_OEA64_BRIDGE) && \
    !defined(PMAP_OEA64_SLB)
# define	PMAP_OEA 1
#endif

#if defined(PMAP_OEA)
#define	_PRIxpte	"lx"
#else
#define	_PRIxpte	PRIx64
#endif
#define	_PRIxpa		"lx"
#define	_PRIxva		"lx"
#define	_PRIsr  	"lx"

#ifdef PMAP_NEEDS_FIXUP
#if defined(PMAP_OEA)
#define	PMAPNAME(name)	pmap32_##name
#elif defined(PMAP_OEA64)
#define	PMAPNAME(name)	pmap64_##name
#elif defined(PMAP_OEA64_BRIDGE)
#define	PMAPNAME(name)	pmap64bridge_##name
#elif defined(PMAP_OEA64_SLB)
#define	PMAPNAME(name)	pmap64slb_##name
#else
#error unknown variant for pmap
#endif
#endif /* PMAP_NEEDS_FIXUP */

#ifdef PMAPNAME
#define	STATIC			static
#define pmap_pte_spill		PMAPNAME(pte_spill)
#define pmap_real_memory	PMAPNAME(real_memory)
#define pmap_init		PMAPNAME(init)
#define pmap_virtual_space	PMAPNAME(virtual_space)
#define pmap_create		PMAPNAME(create)
#define pmap_reference		PMAPNAME(reference)
#define pmap_destroy		PMAPNAME(destroy)
#define pmap_copy		PMAPNAME(copy)
#define pmap_update		PMAPNAME(update)
#define pmap_enter		PMAPNAME(enter)
#define pmap_remove		PMAPNAME(remove)
#define pmap_kenter_pa		PMAPNAME(kenter_pa)
#define pmap_kremove		PMAPNAME(kremove)
#define pmap_extract		PMAPNAME(extract)
#define pmap_protect		PMAPNAME(protect)
#define pmap_unwire		PMAPNAME(unwire)
#define pmap_page_protect	PMAPNAME(page_protect)
#define	pmap_pv_protect		PMAPNAME(pv_protect)
#define pmap_query_bit		PMAPNAME(query_bit)
#define pmap_clear_bit		PMAPNAME(clear_bit)

#define pmap_activate		PMAPNAME(activate)
#define pmap_deactivate		PMAPNAME(deactivate)

#define pmap_pinit		PMAPNAME(pinit)
#define pmap_procwr		PMAPNAME(procwr)

#define pmap_pool		PMAPNAME(pool)
#define pmap_pvo_pool		PMAPNAME(pvo_pool)
#define pmap_pvo_table		PMAPNAME(pvo_table)
#if defined(DEBUG) || defined(PMAPCHECK) || defined(DDB)
#define pmap_pte_print		PMAPNAME(pte_print)
#define pmap_pteg_check		PMAPNAME(pteg_check)
#define pmap_print_mmruregs	PMAPNAME(print_mmuregs)
#define pmap_print_pte		PMAPNAME(print_pte)
#define pmap_pteg_dist		PMAPNAME(pteg_dist)
#endif
#if defined(DEBUG) || defined(PMAPCHECK)
#define	pmap_pvo_verify		PMAPNAME(pvo_verify)
#define pmapcheck		PMAPNAME(check)
#endif
#if defined(DEBUG) || defined(PMAPDEBUG)
#define pmapdebug		PMAPNAME(debug)
#endif
#define pmap_steal_memory	PMAPNAME(steal_memory)
#define pmap_bootstrap		PMAPNAME(bootstrap)
#define pmap_bootstrap1		PMAPNAME(bootstrap1)
#define pmap_bootstrap2		PMAPNAME(bootstrap2)
#else
#define	STATIC			/* nothing */
#endif /* PMAPNAME */

STATIC int pmap_pte_spill(struct pmap *, vaddr_t, bool);
STATIC void pmap_real_memory(paddr_t *, psize_t *);
STATIC void pmap_init(void);
STATIC void pmap_virtual_space(vaddr_t *, vaddr_t *);
STATIC pmap_t pmap_create(void);
STATIC void pmap_reference(pmap_t);
STATIC void pmap_destroy(pmap_t);
STATIC void pmap_copy(pmap_t, pmap_t, vaddr_t, vsize_t, vaddr_t);
STATIC void pmap_update(pmap_t);
STATIC int pmap_enter(pmap_t, vaddr_t, paddr_t, vm_prot_t, u_int);
STATIC void pmap_remove(pmap_t, vaddr_t, vaddr_t);
STATIC void pmap_kenter_pa(vaddr_t, paddr_t, vm_prot_t, u_int);
STATIC void pmap_kremove(vaddr_t, vsize_t);
STATIC bool pmap_extract(pmap_t, vaddr_t, paddr_t *);

STATIC void pmap_protect(pmap_t, vaddr_t, vaddr_t, vm_prot_t);
STATIC void pmap_unwire(pmap_t, vaddr_t);
STATIC void pmap_page_protect(struct vm_page *, vm_prot_t);
STATIC void pmap_pv_protect(paddr_t, vm_prot_t);
STATIC bool pmap_query_bit(struct vm_page *, int);
STATIC bool pmap_clear_bit(struct vm_page *, int);

STATIC void pmap_activate(struct lwp *);
STATIC void pmap_deactivate(struct lwp *);

STATIC void pmap_pinit(pmap_t pm);
STATIC void pmap_procwr(struct proc *, vaddr_t, size_t);

#if defined(DEBUG) || defined(PMAPCHECK) || defined(DDB)
STATIC void pmap_pte_print(volatile struct pte *);
STATIC void pmap_pteg_check(void);
STATIC void pmap_print_mmuregs(void);
STATIC void pmap_print_pte(pmap_t, vaddr_t);
STATIC void pmap_pteg_dist(void);
#endif
#if defined(DEBUG) || defined(PMAPCHECK)
STATIC void pmap_pvo_verify(void);
#endif
STATIC vaddr_t pmap_steal_memory(vsize_t, vaddr_t *, vaddr_t *);
STATIC void pmap_bootstrap(paddr_t, paddr_t);
STATIC void pmap_bootstrap1(paddr_t, paddr_t);
STATIC void pmap_bootstrap2(void);

#ifdef PMAPNAME
const struct pmap_ops PMAPNAME(ops) = {
	.pmapop_pte_spill = pmap_pte_spill,
	.pmapop_real_memory = pmap_real_memory,
	.pmapop_init = pmap_init,
	.pmapop_virtual_space = pmap_virtual_space,
	.pmapop_create = pmap_create,
	.pmapop_reference = pmap_reference,
	.pmapop_destroy = pmap_destroy,
	.pmapop_copy = pmap_copy,
	.pmapop_update = pmap_update,
	.pmapop_enter = pmap_enter,
	.pmapop_remove = pmap_remove,
	.pmapop_kenter_pa = pmap_kenter_pa,
	.pmapop_kremove = pmap_kremove,
	.pmapop_extract = pmap_extract,
	.pmapop_protect = pmap_protect,
	.pmapop_unwire = pmap_unwire,
	.pmapop_page_protect = pmap_page_protect,
	.pmapop_pv_protect = pmap_pv_protect,
	.pmapop_query_bit = pmap_query_bit,
	.pmapop_clear_bit = pmap_clear_bit,
	.pmapop_activate = pmap_activate,
	.pmapop_deactivate = pmap_deactivate,
	.pmapop_pinit = pmap_pinit,
	.pmapop_procwr = pmap_procwr,
#if defined(DEBUG) || defined(PMAPCHECK) || defined(DDB)
	.pmapop_pte_print = pmap_pte_print,
	.pmapop_pteg_check = pmap_pteg_check,
	.pmapop_print_mmuregs = pmap_print_mmuregs,
	.pmapop_print_pte = pmap_print_pte,
	.pmapop_pteg_dist = pmap_pteg_dist,
#else
	.pmapop_pte_print = NULL,
	.pmapop_pteg_check = NULL,
	.pmapop_print_mmuregs = NULL,
	.pmapop_print_pte = NULL,
	.pmapop_pteg_dist = NULL,
#endif
#if defined(DEBUG) || defined(PMAPCHECK)
	.pmapop_pvo_verify = pmap_pvo_verify,
#else
	.pmapop_pvo_verify = NULL,
#endif
	.pmapop_steal_memory = pmap_steal_memory,
	.pmapop_bootstrap = pmap_bootstrap,
	.pmapop_bootstrap1 = pmap_bootstrap1,
	.pmapop_bootstrap2 = pmap_bootstrap2,
};
#endif /* !PMAPNAME */

/*
 * The following structure is aligned to 32 bytes, if reasonably possible.
 */
struct pvo_entry {
	LIST_ENTRY(pvo_entry) pvo_vlink;	/* Link to common virt page */
	TAILQ_ENTRY(pvo_entry) pvo_olink;	/* Link to overflow entry */
	struct pte pvo_pte;			/* Prebuilt PTE */
	pmap_t pvo_pmap;			/* ptr to owning pmap */
	vaddr_t pvo_vaddr;			/* VA of entry */
#define	PVO_PTEGIDX_MASK	0x0007		/* which PTEG slot */
#define	PVO_PTEGIDX_VALID	0x0008		/* slot is valid */
#define	PVO_WIRED		0x0010		/* PVO entry is wired */
#define	PVO_MANAGED		0x0020		/* PVO e. for managed page */
#define	PVO_EXECUTABLE		0x0040		/* PVO e. for executable page */
#define	PVO_WIRED_P(pvo)	((pvo)->pvo_vaddr & PVO_WIRED)
#define	PVO_MANAGED_P(pvo)	((pvo)->pvo_vaddr & PVO_MANAGED)
#define	PVO_EXECUTABLE_P(pvo)	((pvo)->pvo_vaddr & PVO_EXECUTABLE)
#define	PVO_ENTER_INSERT	0		/* PVO has been removed */
#define	PVO_SPILL_UNSET		1		/* PVO has been evicted */
#define	PVO_SPILL_SET		2		/* PVO has been spilled */
#define	PVO_SPILL_INSERT	3		/* PVO has been inserted */
#define	PVO_PMAP_PAGE_PROTECT	4		/* PVO has changed */
#define	PVO_PMAP_PROTECT	5		/* PVO has changed */
#define	PVO_REMOVE		6		/* PVO has been removed */
#define	PVO_WHERE_MASK		15
#define	PVO_WHERE_SHFT		8
};

#if defined(PMAP_OEA) && !defined(DIAGNOSTIC)
#define	PMAP_PVO_ENTRY_ALIGN	32
#else
#define	PMAP_PVO_ENTRY_ALIGN	__alignof(struct pvo_entry)
#endif

#define	PVO_VADDR(pvo)		((pvo)->pvo_vaddr & ~ADDR_POFF)
#define	PVO_PTEGIDX_GET(pvo)	((pvo)->pvo_vaddr & PVO_PTEGIDX_MASK)
#define	PVO_PTEGIDX_ISSET(pvo)	((pvo)->pvo_vaddr & PVO_PTEGIDX_VALID)
#define	PVO_PTEGIDX_CLR(pvo)	\
	((void)((pvo)->pvo_vaddr &= ~(PVO_PTEGIDX_VALID|PVO_PTEGIDX_MASK)))
#define	PVO_PTEGIDX_SET(pvo,i)	\
	((void)((pvo)->pvo_vaddr |= (i)|PVO_PTEGIDX_VALID))
#define	PVO_WHERE(pvo,w)	\
	((pvo)->pvo_vaddr &= ~(PVO_WHERE_MASK << PVO_WHERE_SHFT), \
	 (pvo)->pvo_vaddr |= ((PVO_ ## w) << PVO_WHERE_SHFT))

TAILQ_HEAD(pvo_tqhead, pvo_entry);
struct pvo_tqhead *pmap_pvo_table;	/* pvo entries by ptegroup index */

struct pool pmap_pool;		/* pool for pmap structures */
struct pool pmap_pvo_pool;	/* pool for pvo entries */

static void *pmap_pool_alloc(struct pool *, int);
static void pmap_pool_free(struct pool *, void *);

static struct pool_allocator pmap_pool_allocator = {
	.pa_alloc = pmap_pool_alloc,
	.pa_free = pmap_pool_free,
	.pa_pagesz = 0,
};

#if defined(DEBUG) || defined(PMAPCHECK) || defined(DDB)
void pmap_pte_print(volatile struct pte *);
void pmap_pteg_check(void);
void pmap_pteg_dist(void);
void pmap_print_pte(pmap_t, vaddr_t);
void pmap_print_mmuregs(void);
#endif

#if defined(DEBUG) || defined(PMAPCHECK)
#ifdef PMAPCHECK
int pmapcheck = 1;
#else
int pmapcheck = 0;
#endif
void pmap_pvo_verify(void);
static void pmap_pvo_check(const struct pvo_entry *);
#define	PMAP_PVO_CHECK(pvo)	 		\
	do {					\
		if (pmapcheck)			\
			pmap_pvo_check(pvo);	\
	} while (0)
#else
#define	PMAP_PVO_CHECK(pvo)	do { } while (/*CONSTCOND*/0)
#endif
static int pmap_pte_insert(int, struct pte *);
static int pmap_pvo_enter(pmap_t, struct pool *, struct pvo_head *,
	vaddr_t, paddr_t, register_t, int);
static void pmap_pvo_remove(struct pvo_entry *, int, struct pvo_head *);
static void pmap_pvo_free(struct pvo_entry *);
static void pmap_pvo_free_list(struct pvo_head *);
static struct pvo_entry *pmap_pvo_find_va(pmap_t, vaddr_t, int *); 
static volatile struct pte *pmap_pvo_to_pte(const struct pvo_entry *, int);
static struct pvo_entry *pmap_pvo_reclaim(void);
static void pvo_set_exec(struct pvo_entry *);
static void pvo_clear_exec(struct pvo_entry *);

static void tlbia(void);

static void pmap_release(pmap_t);
static paddr_t pmap_boot_find_memory(psize_t, psize_t, int);

static uint32_t pmap_pvo_reclaim_nextidx;
#ifdef DEBUG
static int pmap_pvo_reclaim_debugctr;
#endif

#define	VSID_NBPW	(sizeof(uint32_t) * 8)
static uint32_t pmap_vsid_bitmap[NPMAPS / VSID_NBPW];

static int pmap_initialized;

#if defined(DEBUG) || defined(PMAPDEBUG)
#define	PMAPDEBUG_BOOT		0x0001
#define	PMAPDEBUG_PTE		0x0002
#define	PMAPDEBUG_EXEC		0x0008
#define	PMAPDEBUG_PVOENTER	0x0010
#define	PMAPDEBUG_PVOREMOVE	0x0020
#define	PMAPDEBUG_ACTIVATE	0x0100
#define	PMAPDEBUG_CREATE	0x0200
#define	PMAPDEBUG_ENTER		0x1000
#define	PMAPDEBUG_KENTER	0x2000
#define	PMAPDEBUG_KREMOVE	0x4000
#define	PMAPDEBUG_REMOVE	0x8000

unsigned int pmapdebug = 0;

# define DPRINTF(x, ...)	printf(x, __VA_ARGS__)
# define DPRINTFN(n, x, ...)	do if (pmapdebug & PMAPDEBUG_ ## n) printf(x, __VA_ARGS__); while (0)
#else
# define DPRINTF(x, ...)	do { } while (0)
# define DPRINTFN(n, x, ...)	do { } while (0)
#endif


#ifdef PMAPCOUNTERS
/*
 * From pmap_subr.c
 */
extern struct evcnt pmap_evcnt_mappings;
extern struct evcnt pmap_evcnt_unmappings;

extern struct evcnt pmap_evcnt_kernel_mappings;
extern struct evcnt pmap_evcnt_kernel_unmappings;

extern struct evcnt pmap_evcnt_mappings_replaced;

extern struct evcnt pmap_evcnt_exec_mappings;
extern struct evcnt pmap_evcnt_exec_cached;

extern struct evcnt pmap_evcnt_exec_synced;
extern struct evcnt pmap_evcnt_exec_synced_clear_modify;
extern struct evcnt pmap_evcnt_exec_synced_pvo_remove;

extern struct evcnt pmap_evcnt_exec_uncached_page_protect;
extern struct evcnt pmap_evcnt_exec_uncached_clear_modify;
extern struct evcnt pmap_evcnt_exec_uncached_zero_page;
extern struct evcnt pmap_evcnt_exec_uncached_copy_page;
extern struct evcnt pmap_evcnt_exec_uncached_pvo_remove;

extern struct evcnt pmap_evcnt_updates;
extern struct evcnt pmap_evcnt_collects;
extern struct evcnt pmap_evcnt_copies;

extern struct evcnt pmap_evcnt_ptes_spilled;
extern struct evcnt pmap_evcnt_ptes_unspilled;
extern struct evcnt pmap_evcnt_ptes_evicted;

extern struct evcnt pmap_evcnt_ptes_primary[8];
extern struct evcnt pmap_evcnt_ptes_secondary[8];
extern struct evcnt pmap_evcnt_ptes_removed;
extern struct evcnt pmap_evcnt_ptes_changed;
extern struct evcnt pmap_evcnt_pvos_reclaimed;
extern struct evcnt pmap_evcnt_pvos_failed;

extern struct evcnt pmap_evcnt_zeroed_pages;
extern struct evcnt pmap_evcnt_copied_pages;
extern struct evcnt pmap_evcnt_idlezeroed_pages;

#define	PMAPCOUNT(ev)	((pmap_evcnt_ ## ev).ev_count++)
#define	PMAPCOUNT2(ev)	((ev).ev_count++)
#else
#define	PMAPCOUNT(ev)	((void) 0)
#define	PMAPCOUNT2(ev)	((void) 0)
#endif

#define	TLBIE(va)	__asm volatile("tlbie %0" :: "r"(va) : "memory")

/* XXXSL: this needs to be moved to assembler */
#define	TLBIEL(va)	__asm volatile("tlbie %0" :: "r"(va) : "memory")

#ifdef MD_TLBSYNC
#define TLBSYNC()	MD_TLBSYNC()
#elif defined(PMAP_OEA64_SLB)
/* Hypervisor privileged in a partition, where each hcall() does its own */
#define	TLBSYNC()	do {						\
	if (!PMAP_PAPR_P())						\
		__asm volatile("tlbsync" ::: "memory");			\
} while (0)
#else
#define	TLBSYNC()	__asm volatile("tlbsync" ::: "memory")
#endif
#define	SYNC()		__asm volatile("sync" ::: "memory")
#define	SLBIE(va)	__asm volatile("slbie %0" :: "r"(va) : "memory")
#define	EIEIO()		__asm volatile("eieio" ::: "memory")
#define	DCBST(va)	__asm volatile("dcbst 0,%0" :: "r"(va) : "memory")
#define	MFMSR()		mfmsr()
#define	MTMSR(psl)	mtmsr(psl)
#define	MFPVR()		mfpvr()
#define	MFSRIN(va)	mfsrin(va)
#define	MFTB()		mfrtcltbl()

#if defined(DDB) && !defined(PMAP_OEA64) && !defined(PMAP_OEA64_SLB)
static inline register_t
mfsrin(vaddr_t va)
{
	register_t sr;
	__asm volatile ("mfsrin %0,%1" : "=r"(sr) : "r"(va));
	return sr;
}
#endif	/* DDB && !PMAP_OEA64 && !PMAP_OEA64_SLB */

#if defined (PMAP_OEA64_BRIDGE)
extern void mfmsr64 (register64_t *result);
#endif /* PMAP_OEA64_BRIDGE */

/*
 * The pmap's own lock.  It was the kernel lock, which a CPU can hold
 * while it takes an interrupt: a handler run under it that waited for a
 * spin mutex deadlocked against a CPU that held the mutex and called into
 * the pmap, as a disk driver does with bus_dmamap_load() in its start
 * routine (ld_virtio_start() against lddone()).  This one is taken with
 * external interrupts off and kept so, and its holder runs no handler.
 * Nothing under it may sleep.
 *
 * It is recursive, as the kernel lock was: pool_get() under it comes back
 * through pmap_pool_alloc() to pmap_alloc_unmanaged().  The MSR to return
 * to is the outermost caller's.
 */
static struct {
	__cpu_simple_lock_t	pl_lock;
	struct cpu_info		*pl_owner;
	u_int			pl_depth;
	register_t		pl_msr;
} pmap_lock_s = { .pl_lock = __SIMPLELOCK_UNLOCKED };

static inline void
pmap_lock(void)
{
	const register_t msr = MFMSR();
	struct cpu_info *ci;

	MTMSR(msr & ~PSL_EE);
	ci = curcpu();
	if (pmap_lock_s.pl_owner == ci) {
		pmap_lock_s.pl_depth++;
		return;
	}
	__cpu_simple_lock(&pmap_lock_s.pl_lock);
	pmap_lock_s.pl_owner = ci;
	pmap_lock_s.pl_depth = 1;
	pmap_lock_s.pl_msr = msr;
}

static inline void
pmap_unlock(void)
{
	register_t msr;

	KASSERT(pmap_lock_s.pl_owner == curcpu());
	if (--pmap_lock_s.pl_depth > 0)
		return;
	msr = pmap_lock_s.pl_msr;
	pmap_lock_s.pl_owner = NULL;
	__cpu_simple_unlock(&pmap_lock_s.pl_lock);
	MTMSR(msr);
}

#define	PMAP_LOCK()		pmap_lock()
#define	PMAP_UNLOCK()		pmap_unlock()

static inline register_t
pmap_interrupts_off(void)
{
	register_t msr = MFMSR();
	if (msr & PSL_EE)
		MTMSR(msr & ~PSL_EE);
	return msr;
}

static void
pmap_interrupts_restore(register_t msr)
{
	if (msr & PSL_EE)
		MTMSR(msr);
}

static inline u_int32_t
mfrtcltbl(void)
{
#ifdef PPC_OEA601
	if ((MFPVR() >> 16) == MPC601)
		return (mfrtcl() >> 7);
	else
#endif
		return (mftbl());
}

/*
 * These small routines may have to be replaced,
 * if/when we support processors other that the 604.
 */

void
tlbia(void)
{
	char *i;
	
#if defined(PMAP_OEA64_SLB)
	/*
	 * Nothing to do in a partition: the table was emptied with
	 * H_REMOVE, which invalidates the TLB entry of each PTE it removes
	 * (14.5.4.1.1), and tlbiel would not be allowed anyway.
	 */
	if (PMAP_PAPR_P())
		return;
#endif
	SYNC();
#if defined(PMAP_OEA)
	/*
	 * Why not use "tlbia"?  Because not all processors implement it.
	 *
	 * This needs to be a per-CPU callback to do the appropriate thing
	 * for the CPU. XXX
	 */
	for (i = 0; i < (char *)0x00040000; i += 0x00001000) {
		TLBIE(i);
		EIEIO();
		SYNC();
	}
#elif defined (PMAP_OEA64) || defined (PMAP_OEA64_BRIDGE) || \
      defined (PMAP_OEA64_SLB)
	/* This is specifically for the 970, 970UM v1.6 pp. 140. */
	for (i = 0; i <= (char *)0xFF000; i += 0x00001000) {
		TLBIEL(i);
		EIEIO();
		SYNC();
	}
#endif
	TLBSYNC();
	SYNC();
}

#if defined(PMAP_OEA64) || defined(PMAP_OEA64_SLB)
/*
 * VSID_MAKE keeps SR_KEY_LEN bits of the segment number, which was all
 * of it with sixteen segment registers.  An LP64 effective address has
 * a 36-bit ESID (Book III 2.01, 4.4.1), and two segments of one pmap
 * whose ESIDs agree in their low nine bits were given one VSID, so a
 * store through either reached the same page: kernel_map's first
 * segment at VM_MIN_KERNEL_ADDRESS aliased the direct map's segment 0,
 * and zeroing a new kernel page cleared a pool page at the same offset.
 *
 * The virtual address is at least 65 bits wide ("65 <= n", Storage
 * Control Overview, Book III 2.01 and ISA 2.07 5.7), and the 970FX and
 * the Cell PPE are exactly 65 (970FX UM 5.1, CBE Handbook 4.2.1), so a
 * VSID has 65 - 28 = 37 bits to use: the high-order 80 - n are reserved
 * and must be zero (4.4.1).
 *
 * How those bits are shared out is the operating system's choice, not
 * the architecture's.  Here the pmap's index in pmap_vsid_bitmap sits
 * above 21 bits of segment: 20 bits of ESID, all of a user address
 * below VM_MAXUSER_ADDRESS, and one more for the top of the address
 * space, where the kernel's own segments are.  The direct map starts at
 * 0 and so takes the low half.
 *
 * The segment table generation has the same 36-bit ESID and an 80-bit
 * virtual address, a 52-bit VSID ("The PowerPC Architecture" (1994),
 * 4.4.1), and aliased the same way: kernel_map at VM_MIN_KERNEL_ADDRESS
 * reached segment 0's 1:1 map, and pool structures were written over
 * the interrupt vectors.  The same 37 bits fit there and are used for it.
 */
#define	VSID_SLB_ESID_BITS	20
#define	VSID_SLB_ESIDS		((register_t)1 << VSID_SLB_ESID_BITS)

/*
 * The hash that picks a PTEG uses only the low-order bits of the VSID
 * (VA 11:49 for 256MB segments, ISA 2.07 Book III-S 5.7.7.3.1), as many
 * as HTABSIZE leaves, and the pmap's index above bit 21 never reached
 * them.  Every address space then hashed the same way, ESID by ESID, and
 * two pages that met in one PTEG met there in every process: with the
 * kernel's entries filling most of such a group, a user stack page and
 * the instruction touching it evicted each other forever.
 *
 * So the low 20 bits are mixed: the ESID is multiplied by an odd number,
 * which permutes 20-bit values, and the pmap index, scaled, is XORed in.
 * The index stays above bit 21 as well, so (pmap, ESID) still maps to
 * exactly one VSID.  The constants are this pmap's choice; the
 * architecture names none.
 */
#define	VSID_SLB_ESID_MULT	0x9e3b5
#define	VSID_SLB_PMAP_MULT	0x3b9c7
CTASSERT((VM_MAXUSER_ADDRESS >> ADDR_SR_SHFT) <= VSID_SLB_ESIDS);
CTASSERT(((vaddr_t)USER_ADDR >> ADDR_SR_SHFT | (VSID_SLB_ESIDS - 1)) ==
    (vaddr_t)-1 >> ADDR_SR_SHFT);
CTASSERT((uint64_t)NPMAPS << (VSID_SLB_ESID_BITS + 1) <=
    (uint64_t)1 << (65 - ADDR_SR_SHFT));
#endif

static inline register_t
va_to_vsid(const struct pmap *pm, vaddr_t addr)
{
	/*
	 * Rather than searching the STE groups for the VSID or extracting
	 * it from the SR, we know how we generate that from the ESID and
	 * so do that.
	 *
	 * This makes the code the same for OEA and OEA64, and also allows
	 * us to generate a correct-for-that-address-space VSID even if the
	 * pmap contains a different SR value at any given moment (e.g.
	 * kernel pmap on a 601 that is using I/O segments).
	 */
#if defined(PMAP_OEA64) || defined(PMAP_OEA64_SLB)
	const register_t esid = addr >> ADDR_SR_SHFT;

	/*
	 * The half is chosen by whether the address is past what a user
	 * may map, not by its top bit: an address between there and the
	 * kernel's must not get the VSID of the user segment its low bits
	 * name, or 2^48 + x reaches the page at x.  Nothing is ever
	 * entered for a user pmap in the upper half, so such an address
	 * finds no PTE.
	 */
	const register_t idx = pm->pm_vsid & (NPMAPS - 1);

	return (idx << (VSID_SLB_ESID_BITS + 1)) |
	    ((register_t)(esid >= VSID_SLB_ESIDS) << VSID_SLB_ESID_BITS) |
	    (((esid * VSID_SLB_ESID_MULT) ^ (idx * VSID_SLB_PMAP_MULT)) &
	     (VSID_SLB_ESIDS - 1));
#else
	return VSID_MAKE(addr >> ADDR_SR_SHFT, pm->pm_vsid) >> SR_VSID_SHFT;
#endif
}

/*
 * The PP of a page.  SLB entries stay loaded across the return to user
 * mode, so on PMAP_OEA64_SLB a kernel page is only out of a process's
 * reach if its PP says so: 0b10 and 0b11 grant problem state the access
 * whichever key applies, while 0b000 is read/write under key 0 and no
 * access under key 1, which is what Kp gives it (Power ISA 2.07 Book
 * III-S 5.7.9.2, Figure 32).  That leaves the kernel's read-only pages
 * writable to the kernel.  0b110 would keep them read-only, but the
 * 970 predates that encoding.
 */
static inline register_t
pmap_prot_pp(const struct pmap *pm, vm_prot_t prot)
{
#if defined(PMAP_OEA64_SLB)
	if (pm == pmap_kernel())
		return 0;
#endif
	return (prot & VM_PROT_WRITE) ? PTE_BW : PTE_BR;
}

static inline register_t
va_to_pteg(const struct pmap *pm, vaddr_t addr)
{
	register_t hash;

	hash = va_to_vsid(pm, addr) ^ ((addr & ADDR_PIDX) >> ADDR_PIDX_SHFT);
	return hash & pmap_pteg_mask;
}

#if defined(PMAP_OEA64_SLB)
/*
 * The same hash for a segment mapped with large pages.  Figure 16 feeds
 * the function VPN 13:51 and the 28-p bits of the page number within the
 * segment; at p = 24 that second operand is four bits wide instead of
 * the sixteen a 4KB page gives it.
 */
static __inline int
va_to_pteg_large(const struct pmap *pm, vaddr_t addr)
{
	register_t hash;

	hash = va_to_vsid(pm, addr) ^ ((addr & ADDR_LPIDX) >> ADDR_LPIDX_SHFT);
	return hash & pmap_pteg_mask;
}
#endif /* PMAP_OEA64_SLB */

#if defined(DEBUG) || defined(PMAPCHECK) || defined(DDB)
/*
 * Given a PTE in the page table, calculate the VADDR that hashes to it.
 * The only bit of magic is that the top 4 bits of the address doesn't
 * technically exist in the PTE.  But we know we reserved 4 bits of the
 * VSID for it so that's how we get it.
 */
static vaddr_t
pmap_pte_to_va(volatile const struct pte *pt)
{
	vaddr_t va;
	uintptr_t ptaddr = (uintptr_t) pt;

	if (pt->pte_hi & PTE_HID)
		ptaddr ^= (pmap_pteg_mask * sizeof(struct pteg));

	/* PPC Bits 10-19  PPC64 Bits 42-51 */
#if defined(PMAP_OEA)
	va = ((pt->pte_hi >> PTE_VSID_SHFT) ^ (ptaddr / sizeof(struct pteg))) & 0x3ff;
#elif defined (PMAP_OEA64) || defined (PMAP_OEA64_BRIDGE) || \
      defined (PMAP_OEA64_SLB)
	va = ((pt->pte_hi >> PTE_VSID_SHFT) ^ (ptaddr / sizeof(struct pteg))) & 0x7ff;
#endif
	va <<= ADDR_PIDX_SHFT;

	/* PPC Bits 4-9  PPC64 Bits 36-41 */
	va |= (pt->pte_hi & PTE_API) << ADDR_API_SHFT;

#if defined(PMAP_OEA64) || defined(PMAP_OEA64_SLB)
	/* PPC63 Bits 0-35 */
	/* va |= VSID_TO_SR(pt->pte_hi >> PTE_VSID_SHFT) << ADDR_SR_SHFT; */
#elif defined(PMAP_OEA) || defined(PMAP_OEA64_BRIDGE)
	/* PPC Bits 0-3 */
	va |= VSID_TO_SR(pt->pte_hi >> PTE_VSID_SHFT) << ADDR_SR_SHFT;
#endif

	return va;
}
#endif

static inline struct pvo_head *
pa_to_pvoh(paddr_t pa, struct vm_page **pg_p)
{
	struct vm_page *pg;
	struct vm_page_md *md;
	struct pmap_page *pp;

	pg = PHYS_TO_VM_PAGE(pa);
	if (pg_p != NULL)
		*pg_p = pg;
	if (pg == NULL) {
		if ((pp = pmap_pv_tracked(pa)) != NULL)
			return &pp->pp_pvoh;
		return NULL;
	}
	md = VM_PAGE_TO_MD(pg);
	return &md->mdpg_pvoh;
}

static inline struct pvo_head *
vm_page_to_pvoh(struct vm_page *pg)
{
	struct vm_page_md * const md = VM_PAGE_TO_MD(pg);

	return &md->mdpg_pvoh;
}

static inline void
pmap_pp_attr_clear(struct pmap_page *pp, int ptebit)
{

	pp->pp_attrs &= ~ptebit;
}

static inline void
pmap_attr_clear(struct vm_page *pg, int ptebit)
{
	struct vm_page_md * const md = VM_PAGE_TO_MD(pg);

	pmap_pp_attr_clear(&md->mdpg_pp, ptebit);
}

static inline int
pmap_pp_attr_fetch(struct pmap_page *pp)
{

	return pp->pp_attrs;
}

static inline int
pmap_attr_fetch(struct vm_page *pg)
{
	struct vm_page_md * const md = VM_PAGE_TO_MD(pg);

	return pmap_pp_attr_fetch(&md->mdpg_pp);
}

static inline void
pmap_attr_save(struct vm_page *pg, int ptebit)
{
	struct vm_page_md * const md = VM_PAGE_TO_MD(pg);

	md->mdpg_attrs |= ptebit;
}

static inline int
pmap_pte_compare(const volatile struct pte *pt, const struct pte *pvo_pt)
{
	if (pt->pte_hi == pvo_pt->pte_hi
#if 0
	    && ((pt->pte_lo ^ pvo_pt->pte_lo) &
	        ~(PTE_REF|PTE_CHG)) == 0
#endif
	    )
		return 1;
	return 0;
}

static inline void
pmap_pte_create(struct pte *pt, const struct pmap *pm, vaddr_t va, register_t pte_lo)
{
	/*
	 * Construct the PTE.  Default to IMB initially.  Valid bit
	 * only gets set when the real pte is set in memory.
	 *
	 * Note: Don't set the valid bit for correct operation of tlb update.
	 */
#if defined(PMAP_OEA)
	pt->pte_hi = (va_to_vsid(pm, va) << PTE_VSID_SHFT)
	    | (((va & ADDR_PIDX) >> (ADDR_API_SHFT - PTE_API_SHFT)) & PTE_API);
	pt->pte_lo = pte_lo;
#elif defined (PMAP_OEA64_BRIDGE) || defined (PMAP_OEA64) || \
      defined (PMAP_OEA64_SLB)
	pt->pte_hi = ((u_int64_t)va_to_vsid(pm, va) << PTE_VSID_SHFT)
	    | (((va & ADDR_PIDX) >> (ADDR_API_SHFT - PTE_API_SHFT)) & PTE_API);
	pt->pte_lo = (u_int64_t) pte_lo;
#endif /* PMAP_OEA */
}

#if defined(PMAP_OEA64_SLB)
/*
 * The same PTE for a segment mapped with large pages.  At p = 24 the
 * AVPN field stops at VPN bit 55, so the four bits under the VSID hold
 * EA 36:39 and AVPN bit 56 -- the low bit of what a 4KB page uses as
 * its API -- has to be left zero.
 *
 * The caller owes the other half of it: "If p > 12, the low-order p-12
 * bits of the RPN field must be 0", so pte_lo has to name a 16MB
 * boundary.
 */
static void
pmap_pte_create_large(struct pte *pt, const struct pmap *pm, vaddr_t va,
    register_t pte_lo)
{

	pt->pte_hi = ((u_int64_t)va_to_vsid(pm, va) << PTE_VSID_SHFT)
	    | (((va & ADDR_LPIDX) >> (ADDR_LPIDX_SHFT - PTE_LAPI_SHFT))
	       & PTE_LAPI) | PTE_L;
	pt->pte_lo = (u_int64_t) pte_lo;
}
#endif /* PMAP_OEA64_SLB */

static inline void
pmap_pte_synch(volatile struct pte *pt, struct pte *pvo_pt)
{
#if defined(PMAP_OEA64_SLB)
	if (PMAP_PAPR_P()) {
		register_t out[8];
		long rv;

		if ((pt->pte_hi & PTE_VALID) == 0)
			return;
		rv = pmap_hcall(H_READ, 0, pmap_ptex(pt), 0, 0, out);
		if (rv != H_SUCCESS)
			panic("%s: H_READ %#lx: %ld", __func__,
			    (u_long)pmap_ptex(pt), rv);
		pvo_pt->pte_lo |= out[1] & (PTE_REF|PTE_CHG);
		return;
	}
#endif
	pvo_pt->pte_lo |= pt->pte_lo & (PTE_REF|PTE_CHG);
}

static inline void
pmap_pte_clear(volatile struct pte *pt, vaddr_t va, int ptebit)
{
#if defined(PMAP_OEA64_SLB)
	if (PMAP_PAPR_P()) {
		register_t out[8];
		long rv;

		/* Only R and C can be cleared this way (14.5.4.1.4, .5) */
		KASSERT((ptebit & ~(PTE_REF|PTE_CHG)) == 0);
		pt->pte_lo &= ~ptebit;
		if (ptebit & PTE_REF) {
			rv = pmap_hcall(H_CLEAR_REF, 0, pmap_ptex(pt), 0, 0,
			    out);
			if (rv != H_SUCCESS)
				panic("%s: H_CLEAR_REF %#lx: %ld", __func__,
				    (u_long)pmap_ptex(pt), rv);
		}
		if (ptebit & PTE_CHG) {
			rv = pmap_hcall(H_CLEAR_MOD, 0, pmap_ptex(pt), 0, 0,
			    out);
			if (rv != H_SUCCESS)
				panic("%s: H_CLEAR_MOD %#lx: %ld", __func__,
				    (u_long)pmap_ptex(pt), rv);
		}
		return;
	}
#endif
	/*
	 * As shown in Section 7.6.3.2.3
	 */
	pt->pte_lo &= ~ptebit;
	TLBIE(va);
	SYNC();
	EIEIO();
	TLBSYNC();
	SYNC();
#ifdef MULTIPROCESSOR
	DCBST(pt);
#endif
}

static inline void
pmap_pte_set(volatile struct pte *pt, struct pte *pvo_pt)
{
#if defined(DIAGNOSTIC) || defined(DEBUG) || defined(PMAPCHECK)
	if (pvo_pt->pte_hi & PTE_VALID)
		panic("pte_set: setting an already valid pte %p", pvo_pt);
#endif
	pvo_pt->pte_hi |= PTE_VALID;

#if defined(PMAP_OEA64_SLB)
	if (PMAP_PAPR_P()) {
		register_t out[8];
		long rv;

		/*
		 * H_ENTER takes system memory only as WIMG 0010 and I/O
		 * only as 01** (14.5.4.1.2).  A device page mapped
		 * cacheable -- PMAP_MD_PREFETCHABLE, or anything outside
		 * mem[] without PMAP_NOCACHE -- would be refused, so it is
		 * entered cache inhibited.
		 */
		if ((pvo_pt->pte_lo & (PTE_M|PTE_I)) == 0)
			pvo_pt->pte_lo = (pvo_pt->pte_lo & ~PTE_W) | PTE_I;
		rv = pmap_hcall(H_ENTER, H_EXACT, pmap_ptex(pt),
		    pvo_pt->pte_hi, pvo_pt->pte_lo, out);
		if (rv != H_SUCCESS)
			panic("%s: H_ENTER %#lx: %ld", __func__,
			    (u_long)pmap_ptex(pt), rv);
		pt->pte_lo = pvo_pt->pte_lo;
		pt->pte_hi = pvo_pt->pte_hi;
		pmap_pte_valid++;
		return;
	}
#endif

	/*
	 * Update the PTE as defined in section 7.6.3.1
	 * Note that the REF/CHG bits are from pvo_pt and thus should
	 * have been saved so this routine can restore them (if desired).
	 */
	pt->pte_lo = pvo_pt->pte_lo;
	EIEIO();
	pt->pte_hi = pvo_pt->pte_hi;
	TLBSYNC();
	SYNC();
#ifdef MULTIPROCESSOR
	DCBST(pt);
#endif
	pmap_pte_valid++;
}

static inline void
pmap_pte_unset(volatile struct pte *pt, struct pte *pvo_pt, vaddr_t va)
{
#if defined(DIAGNOSTIC) || defined(DEBUG) || defined(PMAPCHECK)
	if ((pvo_pt->pte_hi & PTE_VALID) == 0)
		panic("pte_unset: attempt to unset an inactive pte#1 %p/%p", pvo_pt, pt);
	if ((pt->pte_hi & PTE_VALID) == 0)
		panic("pte_unset: attempt to unset an inactive pte#2 %p/%p", pvo_pt, pt);
#endif

	pvo_pt->pte_hi &= ~PTE_VALID;
#if defined(PMAP_OEA64_SLB)
	if (PMAP_PAPR_P()) {
		register_t out[8];
		long rv;

		/* The old entry, R and C included, comes back in r4/r5 */
		rv = pmap_hcall(H_REMOVE, 0, pmap_ptex(pt), 0, 0, out);
		if (rv != H_SUCCESS)
			panic("%s: H_REMOVE %#lx: %ld", __func__,
			    (u_long)pmap_ptex(pt), rv);
		pt->pte_hi &= ~PTE_VALID;
		pvo_pt->pte_lo |= out[1] & (PTE_REF|PTE_CHG);
		pmap_pte_valid--;
		return;
	}
#endif
	/*
	 * Force the ref & chg bits back into the PTEs.
	 */
	SYNC();
	/*
	 * Invalidate the pte ... (Section 7.6.3.3)
	 */
	pt->pte_hi &= ~PTE_VALID;
	SYNC();
	TLBIE(va);
	SYNC();
	EIEIO();
	TLBSYNC();
	SYNC();
	/*
	 * Save the ref & chg bits ...
	 */
	pmap_pte_synch(pt, pvo_pt);
	pmap_pte_valid--;
}

static inline void
pmap_pte_change(volatile struct pte *pt, struct pte *pvo_pt, vaddr_t va)
{
	/*
	 * Invalidate the PTE
	 */
	pmap_pte_unset(pt, pvo_pt, va);
	pmap_pte_set(pt, pvo_pt);
}

/*
 * Try to insert the PTE @ *pvo_pt into the pmap_pteg_table at ptegidx
 * (either primary or secondary location).
 *
 * Note: both the destination and source PTEs must not have PTE_VALID set.
 */

static int
pmap_pte_insert(int ptegidx, struct pte *pvo_pt)
{
	volatile struct pte *pt;
	int i;
	
#if defined(DEBUG)
	DPRINTFN(PTE, "pmap_pte_insert: idx %#x, pte %#" _PRIxpte " %#" _PRIxpte "\n",
		ptegidx, pvo_pt->pte_hi, pvo_pt->pte_lo);
#endif
	/*
	 * First try primary hash.
	 */
	for (pt = pmap_pteg_table[ptegidx].pt, i = 0; i < 8; i++, pt++) {
		if ((pt->pte_hi & PTE_VALID) == 0) {
			pvo_pt->pte_hi &= ~PTE_HID;
			pmap_pte_set(pt, pvo_pt);
			return i;
		}
	}

	/*
	 * Now try secondary hash.
	 */
	ptegidx ^= pmap_pteg_mask;
	for (pt = pmap_pteg_table[ptegidx].pt, i = 0; i < 8; i++, pt++) {
		if ((pt->pte_hi & PTE_VALID) == 0) {
			pvo_pt->pte_hi |= PTE_HID;
			pmap_pte_set(pt, pvo_pt);
			return i;
		}
	}
	return -1;
}

#if defined(PMAP_OEA64)
#define	USER_WINDOW_ESID \
	((register_t)((vaddr_t)USER_ADDR >> ADDR_SR_SHFT) << STE_ESID_SHFT)

/*
 * Each processor has a segment table of its own, and its ASR points at
 * it from pmap_bootstrap() or cpu_hatch() on.  Nothing moves the ASR
 * after that but openfirmware(), for the length of a call.  The table
 * is to this generation what the SLB shadow is to the next: a cache of
 * the segments this processor is using, which pmap_activate() empties
 * of the address space being left and pmap_ste_spill() refills on a
 * miss, entering each segment with the VSID of the pmap it belongs to.
 *
 * With a table per pmap the ASR was loaded by cpu_switchto() and again
 * on every trap, and which table was current depended on how the
 * processor had got there.  The copy window went into the user's table
 * while traps ran on the kernel's, two LWPs of one process on two
 * processors shared the one window entry in it, and a kernel segment
 * spilled into the kernel's table was missing from the user's that
 * cpu_switchto() had loaded, so a load there read whatever the stale
 * translation found.
 *
 * The kernel's segments are the same in every address space, and are
 * kept in every table: pmap_ste_spill() enters one in all of them at
 * once, and neither pmap_steg_flush() nor an eviction removes one.  A
 * miss on a kernel segment is taken by the DSI vector, which saves
 * state on the kernel stack it interrupted; were the segment of that
 * stack missing -- after a switch to an LWP whose stack this processor
 * had not touched, or after its entry was evicted -- the handler's own
 * stores would miss again and the processor never got out.  Only the
 * user segments are this processor's own.
 *
 * Who holds which table is the operating system's business.  The
 * architecture describes the table and its search, not how many there
 * are or whose they are.
 */

/*
 * The kernel's own segments, up to the end of the tables the miss
 * handler walks, are entered in every table as it is made, so that no
 * miss is taken in the code that handles one.  pmap_bootstrap() works
 * out how far up they go once it has taken the memory it needs.
 */
static register_t pmap_steg_bolted;

/*
 * An entry the kernel put there for itself in pmap_steg_bolt(), which no
 * eviction may take: the code doing the evicting is running in it.
 */
static bool
pmap_ste_bolted_p(volatile struct ste *ste)
{
	return ((ste->ste_hi & STE_ESID) >> STE_ESID_SHFT) <=
	    pmap_steg_bolted;
}

/*
 * A segment every table keeps: the bolted ones, and everything from
 * VM_MIN_KERNEL_ADDRESS up.  The window sits just below that and is a
 * user segment's VSID, so it is not one of them.
 */
static bool
pmap_ste_kernel_p(volatile struct ste *ste)
{
	const register_t esid = (ste->ste_hi & STE_ESID) >> STE_ESID_SHFT;

	return esid <= pmap_steg_bolted ||
	    esid >= (VM_MIN_KERNEL_ADDRESS >> ADDR_SR_SHFT);
}

/*
 * The primary group is selected by the low five bits of the ESID and
 * the secondary by their complement (12.4.1.3).
 */
static volatile struct ste *
pmap_steg(struct steg *table, register_t esid, unsigned int group)
{
	const unsigned int idx =
	    (group == 0 ? esid : ~esid) & STE_ESID_MASK;

	return &table[idx].st[0];
}

/*
 * The copy window's entry is the last of its primary group, and nothing
 * else is put there: a miss taken during a copy cannot then choose it
 * and pull the window out from under the copy.  SLB_WINDOW, for the
 * same reason, in the generation after.
 */
#define	STE_WINDOW_SLOT	7

static volatile struct ste *
pmap_ste_window(struct steg *table)
{

	return pmap_steg(table, USER_WINDOW_ESID >> STE_ESID_SHFT, 0) +
	    STE_WINDOW_SLOT;
}

/*
 * 12.12.2.1: everything but the valid bit, then a sync, then the bit.
 *
 * Both words are assigned, never or-ed into.  12.12.2.2 says the fields
 * are set to their new values and says nothing about the old ones, so a
 * read-modify-write reads as faithful -- and leaves the keys of whoever
 * had the entry before.  That is not hypothetical: it shipped elsewhere
 * and had to be fixed, with Ks left set on a kernel segment.
 */
static void
pmap_ste_enter(volatile struct ste *ste, register_t ste_hi, register_t vsid)
{

	ste->ste_hi = ste_hi;
	ste->ste_lo = vsid << STE_VSID_SHFT;
	SYNC();
	ste->ste_hi = ste_hi | STE_VALID;
}

/* 12.12.2.3: clear the valid bit, then flush the entry from the SLB. */
static void
pmap_ste_remove(volatile struct ste *ste)
{
	const register_t esid = (ste->ste_hi & STE_ESID) >> STE_ESID_SHFT;

	ste->ste_hi &= ~STE_VALID;
	SYNC();
	SLBIE(esid << ADDR_SR_SHFT);
	SYNC();
}

/*
 * Map the user segment the pcb names at the window.  This is the one
 * entry whose VSID does not belong to the ESID it carries.  Any other
 * entry for the window's ESID goes first -- a miss on the window while
 * it was down could have entered it like any segment -- because the
 * Segment Table search stops at the first STE that matches (1994,
 * 4.4.1), and two would leave it to the order of the group which one
 * translates.
 */
static void
pmap_ste_window_enter(struct steg *table, struct pcb *pcb)
{
	volatile struct ste * const win = pmap_ste_window(table);
	volatile struct ste *ste;
	unsigned int group, i;

	for (group = 0; group < 2; group++) {
		ste = pmap_steg(table, USER_WINDOW_ESID >> STE_ESID_SHFT,
		    group);
		for (i = 0; i < 8; i++, ste++) {
			if ((ste->ste_hi & STE_VALID) != 0 &&
			    (ste->ste_hi & STE_ESID) == USER_WINDOW_ESID)
				pmap_ste_remove(ste);
		}
	}
	pmap_ste_enter(win, USER_WINDOW_ESID | STE_PRKEY,
	    va_to_vsid(pcb->pcb_pm, pcb->pcb_umapsr << ADDR_SR_SHFT));
}

static void
pmap_ste_window_remove(struct steg *table)
{
	volatile struct ste * const win = pmap_ste_window(table);

	if ((win->ste_hi & STE_VALID) != 0)
		pmap_ste_remove(win);
}

/*
 * Enter (esid, vsid) in table.  Primary group first, then secondary; an
 * invalid entry in either can just be filled in (12.12.2.1).  When both
 * groups are full one entry has to go, and it is a user segment's:
 * never the window, which a copy may be using, nor a kernel segment
 * (see above).  Rotating on a count gives each a turn without any state
 * of its own.
 */
static void
pmap_ste_insert(struct steg *table, register_t esid, register_t ste_hi,
    register_t vsid)
{
	volatile struct ste * const win = pmap_ste_window(table);
	volatile struct ste *ste;
	unsigned int group, i;

	/*
	 * Another processor's miss on a kernel segment may have entered it
	 * here while this one waited for the lock.  The search stops at the
	 * first match (1994, 4.4.1), so a second copy would only take a slot.
	 */
	for (group = 0; group < 2; group++) {
		ste = pmap_steg(table, esid, group);
		for (i = 0; i < 8; i++, ste++)
			if (ste != win && (ste->ste_hi & STE_VALID) != 0 &&
			    (ste->ste_hi & STE_ESID) == (ste_hi & STE_ESID))
				return;
	}

	for (group = 0; group < 2; group++) {
		ste = pmap_steg(table, esid, group);
		for (i = 0; i < 8; i++, ste++) {
			if (ste == win || (ste->ste_hi & STE_VALID) != 0)
				continue;
			pmap_ste_enter(ste, ste_hi, vsid);
			return;
		}
	}

	for (i = 0; i < 16; i++) {
		const unsigned int slot = (curcpu()->ci_ste_next + i) & 0xf;

		ste = pmap_steg(table, esid, slot >> 3) + (slot & 7);
		if (ste != win && !pmap_ste_kernel_p(ste))
			break;
	}
	if (i == 16)
		panic("pmap_ste_spill: both groups for ESID %#lx are "
		    "kernel segments", (unsigned long)esid);
	curcpu()->ci_ste_next++;

	pmap_ste_remove(ste);
	pmap_ste_enter(ste, ste_hi, vsid);
}

/*
 * Segment table spill handler.
 *
 * A segment table miss raises an ISI with SRR1 bit 42 set, or a DSI with
 * DSISR bit 10 (DSISR_SEGMENT), and leaves it to us to enter the segment
 * ("The PowerPC Architecture" (1994) 5.5.3 and 5.5.4).  The groups the
 * hardware will search, and the order an entry may be written in, are
 * fixed by the architecture; see 12.4.1.3 and 12.12.2 of "PowerPC
 * Architecture" (First Edition, May 1993).  Which entry to sacrifice
 * when both groups are full is not -- the First Edition says nothing
 * about replacing an entry -- and is chosen here.
 *
 * pm gives the VSID.  A user segment goes into this processor's table,
 * a kernel segment into every processor's.
 */
int
pmap_ste_spill(struct pmap *pm, vaddr_t addr, bool isi_p)
{
	struct cpu_info *ci;
	CPU_INFO_ITERATOR cii;
	register_t esid, vsid, ste_hi, msr;
	int done = 0;

	esid = addr >> ADDR_SR_SHFT;

	PMAP_LOCK();
	msr = pmap_interrupts_off();

	if ((esid << STE_ESID_SHFT) == USER_WINDOW_ESID) {
		/*
		 * The window, missing because a switch or an eviction took
		 * it while a copy was using it.  Put it back from the pcb;
		 * with no copy in progress there is nothing the kernel may
		 * reach at this address, and the fault stands.
		 */
		struct pcb * const pcb = curpcb;

		if (pcb->pcb_kmapsr != 0) {
			pmap_ste_window_enter(curcpu()->ci_steg, pcb);
			done = 1;
		}
		goto out;
	}

	vsid = va_to_vsid(pm, addr);

	/*
	 * Kp only, as pmap_slb_set() has it.  The key is
	 *	Key <- (Kp & MSR_PR) | (Ks & ~MSR_PR)
	 * ("The PowerPC Architecture" (1994) 4.10.1), and Figure 79 reads
	 * PP 10 and 11 the same under either key, which is all the kernel
	 * enters with pmap_enter().  The two differ only for PP 00 and 01,
	 * and PP 00 is what pmap_setup_segment0_map() maps the kernel's own
	 * segment with: no access under Key 1, so with Ks set the processor
	 * refused to fetch the kernel's text.
	 */
	/*
	 * Figure 53 gives an STE V, T, Ks and Kp and says the rest is
	 * reserved, so there is no no-execute here to set: a segment
	 * table machine leaves execute permission to the page.  The
	 * tree defines STE_NOEXEC at bit 60, which is where the later
	 * SLB entry puts N, but the First Edition does not, and psim
	 * reading it that way is not a second source -- it is the
	 * simulator this port was tested against.
	 */
	ste_hi = (esid << STE_ESID_SHFT) | STE_PRKEY;

	if (pm == pmap_kernel()) {
		for (CPU_INFO_FOREACH(cii, ci))
			if (ci->ci_steg != NULL)
				pmap_ste_insert(ci->ci_steg, esid, ste_hi,
				    vsid);
	} else
		pmap_ste_insert(curcpu()->ci_steg, esid, ste_hi, vsid);
	done = 1;

 out:
	pmap_interrupts_restore(msr);
	PMAP_UNLOCK();

	return done;
}

/*
 * Map the segment holding uva where the kernel can reach it, for
 * copyin() and copyout().  Reaching another address space this way is
 * the operating system's business; the architecture describes no such
 * window.  With segment registers one of them is reserved for it; here
 * the window is an entry of its own in this processor's table, which
 * pmap_activate() puts back after a switch and pmap_ste_spill() after
 * anything else took it.
 */
vaddr_t
pmap_setusr(vaddr_t uva)
{
	struct pcb * const pcb = curpcb;
	register_t msr;

	KASSERT(pcb->pcb_kmapsr == 0);

	PMAP_LOCK();
	msr = pmap_interrupts_off();

	pcb->pcb_kmapsr = (vaddr_t)USER_ADDR >> ADDR_SR_SHFT;
	pcb->pcb_umapsr = uva >> ADDR_SR_SHFT;
	pmap_ste_window_enter(curcpu()->ci_steg, pcb);

	pmap_interrupts_restore(msr);
	PMAP_UNLOCK();

	return (vaddr_t)USER_ADDR;
}

vaddr_t
pmap_unsetusr(void)
{
	struct pcb * const pcb = curpcb;
	register_t msr;

	PMAP_LOCK();
	msr = pmap_interrupts_off();

	pmap_ste_window_remove(curcpu()->ci_steg);
	pcb->pcb_kmapsr = 0;
	pcb->pcb_umapsr = 0;

	pmap_interrupts_restore(msr);
	PMAP_UNLOCK();

	return 0;
}

/*
 * After uvm_fault() in a copy: the fault may have slept, and the window
 * gone with the switch.  pmap_ste_spill() puts it back on the next miss
 * as well; this saves the miss, as pmap_setusr_refresh() does for the
 * SLB.
 */
void
pmap_setusr_refresh(void)
{
	struct pcb * const pcb = curpcb;
	register_t msr;

	if (pcb->pcb_kmapsr == 0)
		return;

	PMAP_LOCK();
	msr = pmap_interrupts_off();
	pmap_ste_window_enter(curcpu()->ci_steg, pcb);
	pmap_interrupts_restore(msr);
	PMAP_UNLOCK();
}

static void
pmap_steg_bolt(struct steg *table)
{
	volatile struct ste * const win = pmap_ste_window(table);
	register_t esid;

	for (esid = 0; esid <= pmap_steg_bolted; esid++) {
		volatile struct ste *ste = pmap_steg(table, esid, 0);
		unsigned int i;

		for (i = 0; i < 8; i++, ste++) {
			if (ste == win || (ste->ste_hi & STE_VALID) != 0)
				continue;
			/* Kp only; see pmap_ste_spill(). */
			pmap_ste_enter(ste,
			    (esid << STE_ESID_SHFT) | STE_PRKEY,
			    va_to_vsid(pmap_kernel(), esid << ADDR_SR_SHFT));
			break;
		}
		if (i == 8)
			panic("pmap_steg_bolt: primary group for ESID %#lx "
			    "is full", (unsigned long)esid);
	}
}

/*
 * A table with the kernel's bolted segments in it and nothing else.
 * pmap_pool_alloc() takes a page from the direct mapped freelist, so
 * what it returns is also the real address the ASR wants; that
 * freelist starts above the vector pages 12.4.1.1 keeps the table off.
 */
static struct steg *
pmap_steg_new(void)
{
	struct steg * const table = pmap_pool_alloc(NULL, PR_WAITOK);

	memset(table, 0, PAGE_SIZE);
	pmap_steg_bolt(table);
	return table;
}

/*
 * The table cpu_hatch() loads into a secondary processor's ASR, with
 * every kernel segment the boot processor's has: this one has never
 * missed on any of them, and the first switch to an LWP whose stack is
 * in one must not be its first miss there.  pmap_ste_spill() keeps them
 * in step from here on.
 */
register_t
pmap_steg_cpu_init(struct cpu_info *ci)
{
	struct steg * const table = pmap_steg_new();
	struct steg * const boot = cpu_info[0].ci_steg;
	register_t msr;
	unsigned int i, j;

	PMAP_LOCK();
	msr = pmap_interrupts_off();
	for (i = 0; i < PAGE_SIZE / sizeof(struct steg); i++) {
		for (j = 0; j < 8; j++) {
			volatile struct ste * const ste = &boot[i].st[j];

			if ((ste->ste_hi & STE_VALID) == 0 ||
			    pmap_ste_bolted_p(ste) || !pmap_ste_kernel_p(ste))
				continue;
			pmap_ste_insert(table,
			    (ste->ste_hi & STE_ESID) >> STE_ESID_SHFT,
			    ste->ste_hi & ~STE_VALID,
			    ste->ste_lo >> STE_VSID_SHFT);
		}
	}
	ci->ci_steg = table;
	pmap_interrupts_restore(msr);
	PMAP_UNLOCK();

	return (uintptr_t)table | 1;	/* ASR[63]: search it */
}

/*
 * A table of an address space's own, for openfirmware() to load for the
 * length of a call.  Only ofw_pmap has one.
 */
void
pmap_steg_create(struct pmap *pm)
{

	pm->pm_steg_table = pmap_steg_new();
}

/*
 * Empty this processor's table of the user segments, the window among
 * them, as cpu_switchto() empties the SLB in the generation after; the
 * kernel's stay (see above).  12.12.2.3
 * has each entry's valid bit cleared and the entry flushed from the
 * SLB; one slbia after them all flushes every one.
 */
static void
pmap_steg_flush(struct steg *table)
{
	unsigned int i, j;

	for (i = 0; i < PAGE_SIZE / sizeof(struct steg); i++) {
		for (j = 0; j < 8; j++) {
			volatile struct ste * const ste = &table[i].st[j];

			if ((ste->ste_hi & STE_VALID) == 0 ||
			    pmap_ste_kernel_p(ste))
				continue;
			ste->ste_hi &= ~STE_VALID;
		}
	}
	SYNC();
	__asm volatile("slbia; sync; isync" ::: "memory");
}

/*
 * The address space l runs in becomes this processor's.  Its segments
 * come back through misses; the window, if l is in the middle of a
 * copy, is put back here.
 */
static void
pmap_steg_activate(struct lwp *l)
{
	struct pcb * const pcb = lwp_getpcb(l);
	struct pmap * const pm = pcb->pcb_pm;
	struct cpu_info *ci;
	register_t msr;

	msr = pmap_interrupts_off();
	ci = curcpu();
	if (pm != pmap_kernel() && pm != ci->ci_stegpm) {
		pmap_steg_flush(ci->ci_steg);
		ci->ci_stegpm = pm;
	}
	if (pcb->pcb_kmapsr != 0)
		pmap_ste_window_enter(ci->ci_steg, pcb);
	else
		pmap_ste_window_remove(ci->ci_steg);
	pmap_interrupts_restore(msr);
}
#endif /* PMAP_OEA64 */

#if defined(PMAP_OEA64_SLB)
/*
 * From POWER4 and the 970 on, the processor does not reload the SLB from
 * a table in memory; a miss raises an Instruction or Data Segment
 * interrupt and software writes the entry with slbmte (4.4.2).
 *
 * 4.4.1 guarantees at least 32 entries and says the real number is
 * implementation dependent.  Using only what is guaranteed costs a few
 * entries on a machine that has more and is right on every machine.
 *
 * Entry 0 is the one slbia leaves alone, and the note on slbia says to
 * put the slbia and the instruction after it in the segment that entry
 * maps; so it holds the kernel and nothing else is allocated there.  The
 * window copyin() maps user memory through takes the last entry, where a
 * kernel miss cannot evict it mid-copy.
 */
#define	SLB_KERNEL	0
#define	SLB_WINDOW	(SLB_NENTRIES - 1)

/*
 * What the SLB should contain, so that a context switch can put it back
 * without faulting each segment in again.  The kernel's copy is per-CPU
 * because it describes the mappings that CPU is running on; a pmap's is
 * per-pmap because it describes that address space.
 */
extern struct slb cpu_slb[][SLB_NENTRIES];
/*
 * Which entry to take next when none is free.  Unlike the shadow this
 * is not per-CPU, and does not need to be: two processors reaching it
 * at once pick the same number and each writes that entry of its own
 * SLB, which is a worse choice of victim -- so long as what each reads
 * is kept in range, which pmap_slb_fault() sees to.  Which entry
 * to sacrifice is not in the architecture at all -- 4.4.1 says only
 * that the entries exist -- so any answer is allowed to be a poor one.
 */
static unsigned int pmap_slb_next = SLB_KERNEL + 1;

/*
 * Build the two registers slbmte takes (Figure 25).  Figure 15 gives
 * five fields besides the VSID, and this sets two of them:
 *
 *	Ks, Kp	the protection keys; 12.10.1 builds the key the
 *		access is judged by out of them and MSR_PR
 *	N	clear, as the segment table generation leaves its
 *		STE_NOEXEC clear.  The per-segment accounting that
 *		would set this one -- pvo_set_exec() and
 *		pvo_clear_exec(), raising and lowering SR_NOEXEC --
 *		is compiled only for the generations that have
 *		segment registers, so no 64-bit kernel enforces
 *		no-execute today.  That is the state of the tree,
 *		not a decision taken here.  The page has an N of
 *		its own as well (Figure 17, bit 61 of the second
 *		doubleword), which this tree does not define; a
 *		per-page answer would go there rather than here
 *	L	clear, meaning 4KB virtual pages.  4.4.1 requires
 *		the same value of L in every entry carrying a given
 *		VSID, which holds trivially while nothing sets it;
 *		large pages would have to change that together with
 *		the page table
 *	C	clear.  slbie has to be given the same class the
 *		entry was made with or the processor may not
 *		invalidate what it was asked to, and there is
 *		nothing to gain here from telling entries apart
 */
static void
pmap_slb_set(struct slb *slb, register_t vsid, register_t esid,
    unsigned int index, bool kernel)
{
	register_t v;

	v = vsid << SLBV_VSID_SHFT;

	/*
	 * Kp keeps problem state out of the kernel's segments; where the
	 * page's PP does grant user access it is 0b10 or 0b11, which 4.10
	 * reads the same way whichever key applies, so setting it always
	 * costs the user segments nothing.
	 *
	 * Ks is not "the kernel's key" -- it selects which column of the
	 * 4.10 protection table supervisor accesses are judged by, and the
	 * restrictive column denies PP=0b00 outright.  pmap_setup_segment0_map
	 * builds the 1:1 kernel mapping with PP=0b00 ("Supervisor RW, no user
	 * access"), which is only that with the key clear, so setting Ks here
	 * made the processor refuse to fetch the kernel's own text.
	 */
	v |= SLBV_PRKEY;

	/*
	 * The segments pmap_setup_segment0_map() laid down with 16MB
	 * pages have to say so here; nothing in the PTE records a size,
	 * so this bit is the only thing that tells the processor how to
	 * read them.  pmap_dmap_end is zero until those entries
	 * exist, so this cannot fire early.  Only the kernel's: a user
	 * segment at the same ESID is mapped in 4KB pages under its own
	 * VSID, and marking it large made every fetch from it miss.
	 */
	if (kernel && pmap_dmap_large_p(esid << ADDR_SR_SHFT))
		v |= SLBV_LARGE;

	slb->slb_v = v;
	slb->slb_e = (esid << SLBE_ESID_SHFT) | SLBE_VALID | index;
}

/*
 * The ordinary case, where the entry describes the address space it
 * belongs to and the VSID comes from the ESID being mapped.
 */
static void
pmap_slb_make(struct slb *slb, struct pmap *pm, register_t esid,
    unsigned int index)
{

	pmap_slb_set(slb, va_to_vsid(pm, esid << ADDR_SR_SHFT), esid, index,
	    pm == pmap_kernel());
}

/*
 * Install one.  Chapter 7 note 13: an slbmte that changes the mapping of
 * an ESID must be preceded by an slbie, and that holds even when the SLB
 * no longer has the entry, because the translation may still be in
 * lookaside information the architecture does not name.  Nothing is
 * needed between the two, but Table 1 wants a context synchronizing
 * instruction on either side of both, so the pair carries its own.
 */
static void
pmap_slb_enter(const struct slb *slb, register_t old_e)
{
#if defined(DIAGNOSTIC) || defined(DEBUG) || defined(PMAPCHECK)
	register_t was;

	/*
	 * The shadow says what the entry held; ask the processor and
	 * make sure.  Nothing else notices when the two drift apart --
	 * the slbie below would then be aimed at the wrong segment --
	 * and this is the only place the answer is known.
	 */
	__asm volatile("slbmfee %0,%1" : "=r"(was)
	    : "r"(slb->slb_e & SLBE_INDEX));

	/*
	 * slbmfee hands back the ESID and V, and nothing else -- not the
	 * index, which only slbmte's RB carries.  For an invalid entry V
	 * reads 0 and the ESID bits are undefined (Book III 2.01,
	 * 4.11.3.1, Figure 27); qemu returns the ESID the entry used to
	 * hold, so an emptied slot compared whole looks like a live one
	 * that moved.  V is the only thing that says whether there is an
	 * entry at all, so reduce both sides to that before comparing.
	 */
#define	SLBE_LIVE(e)	((e) & SLBE_VALID ? (e) & (SLBE_ESID | SLBE_VALID) : 0)
	if (SLBE_LIVE(was) != SLBE_LIVE(old_e))
		panic("pmap_slb_enter: entry %u holds %#lx, not %#lx",
		    (unsigned int)(slb->slb_e & SLBE_INDEX),
		    (unsigned long)was, (unsigned long)old_e);
#undef	SLBE_LIVE
#endif

	__asm volatile("isync" ::: "memory");
	if (old_e & SLBE_VALID) {
		/*
		 * slbie takes the ESID in 0:35 and the class in 36, and
		 * the class must match the one the entry was made with.
		 * Masking with SLBE_ESID drops the valid bit, which sits
		 * where the class does, so this asks for class 0 -- which
		 * is what every entry here is made with.  Start using the
		 * class and this line has to change with it.
		 */
		__asm volatile("slbie %0" :: "r"(old_e & SLBE_ESID)
		    : "memory");
	}
	__asm volatile("slbmte %0,%1" :: "r"(slb->slb_v), "r"(slb->slb_e)
	    : "memory");
	__asm volatile("isync" ::: "memory");
}

/*
 * What this processor's SLB holds.  It does not depend on the pmap:
 * there is one SLB, whatever address space is current, and a switch
 * empties it rather than swapping it.
 */
static struct slb *
pmap_slb_shadow(void)
{

	return cpu_slb[cpu_number()];
}

/*
 * Leaving an address space.  slbia invalidates every entry except entry
 * 0 and leaves their other fields undefined, so the shadow has to be
 * emptied with it; what the next address space needs will fault in.
 *
 * Entry 0 survives, and has to: the Programming Note on slbia says that
 * with MSR_IR set, software keeps the instruction after the slbia from
 * taking an Instruction Segment interrupt by placing both in the segment
 * entry 0 maps.  That is the kernel's segment, which is why entry 0 is
 * reserved for it.
 *
 * Table 1 asks for a context synchronizing instruction before and after
 * slbia, Table 2 for one after; isync on both sides satisfies each.
 */
static void
pmap_slb_switch(void)
{
	struct slb * const shadow = pmap_slb_shadow();
	register_t msr;
	unsigned int i;

	/*
	 * A segment interrupt taken between the slbia and the shadow
	 * being emptied would read a shadow that no longer describes the
	 * SLB.  The handler runs with interrupts already off, so this is
	 * the only caller that has to turn them off itself.
	 */
	msr = pmap_interrupts_off();

	__asm volatile("isync" ::: "memory");
	__asm volatile("slbia" ::: "memory");
	__asm volatile("isync" ::: "memory");

	for (i = SLB_KERNEL + 1; i < SLB_NENTRIES; i++)
		shadow[i].slb_e = 0;
	pmap_slb_next = SLB_KERNEL + 1;

	pmap_interrupts_restore(msr);
}

/*
 * Answer a segment fault: work out the mapping, choose an entry, and
 * write it.
 *
 * 4.4.1 requires that no two entries translate the same effective
 * address, so the search for an entry already holding this ESID covers
 * every slot before a free one is considered.  Stopping at the first
 * free slot would leave a second copy behind it.
 *
 * Entry 0 and the copyin window are never chosen; the rest are taken in
 * turn.  Which one to sacrifice is not in the architecture, so this is a
 * choice, not a rule -- round robin needs no state beyond the cursor and
 * gives every entry a turn.
 */
#define	USER_WINDOW_ESID	((register_t)((vaddr_t)USER_ADDR >> ADDR_SR_SHFT))

int
pmap_slb_fault(struct pmap *pm, vaddr_t va)
{
	struct slb * const shadow = pmap_slb_shadow();
	const register_t esid = va >> ADDR_SR_SHFT;
	const register_t want = esid << SLBE_ESID_SHFT;
	unsigned int i, index = SLB_NENTRIES;
	register_t old_e;

	/*
	 * The kernel's addresses are the kernel's whoever missed on one.
	 * Made from a process's pmap, the entry would still be there when
	 * the kernel next used the segment, and translate it to a VSID
	 * with nothing in it.  The process gets no further this way: the
	 * pages are PP 0b000, which its key denies.
	 */
	if ((esid | (VSID_SLB_ESIDS - 1)) == (register_t)-1 >> ADDR_SR_SHFT)
		pm = pmap_kernel();

	/*
	 * Every entry, including the two that are reserved: 4.4.1 is
	 * about what the SLB holds, not about which entries this code
	 * is willing to take.  An ESID that entry 0 or the window
	 * already translates must be refreshed where it is.
	 */
	for (i = 0; i < SLB_NENTRIES; i++) {
		if ((shadow[i].slb_e & SLBE_VALID) == 0)
			continue;
		if ((shadow[i].slb_e & SLBE_ESID) == want) {
			index = i;		/* ours already; refresh it */
			break;
		}
	}

	/*
	 * The window's ESID goes in the window's entry, where
	 * pmap_setusr() will replace it, never in a second one.
	 */
	if (index == SLB_NENTRIES && esid == USER_WINDOW_ESID)
		index = SLB_WINDOW;

	/* A free one, from the entries that may be taken. */
	if (index == SLB_NENTRIES) {
		for (i = SLB_KERNEL + 1; i < SLB_WINDOW; i++) {
			if ((shadow[i].slb_e & SLBE_VALID) == 0) {
				index = i;
				break;
			}
		}
	}

	if (index == SLB_NENTRIES) {
		/*
		 * Read once and bound what was read: with more than one
		 * processor here the shared cursor can be stepped past
		 * SLB_WINDOW between another's increment and its wrap, and
		 * an equality test would then never wrap it again.
		 */
		index = pmap_slb_next;
		if (index <= SLB_KERNEL || index >= SLB_WINDOW)
			index = SLB_KERNEL + 1;
		pmap_slb_next = index + 1;
	}

	old_e = shadow[index].slb_e;
	pmap_slb_make(&shadow[index], pm, esid, index);
	pmap_slb_enter(&shadow[index], old_e);

	return 1;
}

/*
 * Map one user segment where the kernel can reach it, for copyin() and
 * copyout().  USER_ADDR is the effective address set aside for it, and
 * SLB_WINDOW the entry: reserved, so that a segment fault taken during
 * the copy cannot choose it as its victim and pull the window out from
 * under the copy.
 *
 * This is the one entry whose VSID does not belong to the ESID it
 * carries.  That is what a window is.
 */
vaddr_t
pmap_setusr(vaddr_t uva)
{
	struct pcb * const pcb = curpcb;
	struct pmap * const pm = pcb->pcb_pm;
	struct slb * const shadow = pmap_slb_shadow();
	register_t msr, old_e;

	KASSERT(pcb->pcb_kmapsr == 0);

	PMAP_LOCK();
	msr = pmap_interrupts_off();

	old_e = shadow[SLB_WINDOW].slb_e;
	pmap_slb_set(&shadow[SLB_WINDOW], va_to_vsid(pm, uva),
	    USER_WINDOW_ESID, SLB_WINDOW, false);
	pmap_slb_enter(&shadow[SLB_WINDOW], old_e);

	pcb->pcb_kmapsr = USER_WINDOW_ESID;
	pcb->pcb_umapsr = uva >> ADDR_SR_SHFT;

	pmap_interrupts_restore(msr);
	PMAP_UNLOCK();

	return (vaddr_t)USER_ADDR;
}

/*
 * Put the window back after something took it down under a copy that is
 * still using it.  cpu_switchto() and pmap_slb_switch() empty the SLB of
 * everything but entry 0, and a copyin() or copyout() that sleeps in
 * uvm_fault(), or is preempted, comes back without it.  Its next access
 * takes a segment fault, which runs with translation off, cannot see the
 * pcb, and fills in the ESID as an ordinary kernel segment; the page is
 * then not found under that VSID, the DSI handler resolves the fault
 * against the user map, and without this the access retried forever.
 *
 * The 32-bit window is a segment register, which cpu_switchto() reloads
 * from the switchframe; the SLB has nothing equivalent, so the DSI
 * handler calls this instead.  An entry the segment fault made for the
 * window's ESID is removed first: 4.4.1 allows no two entries to
 * translate the same address.
 */
void
pmap_setusr_refresh(void)
{
	struct pcb * const pcb = curpcb;
	struct slb * const shadow = pmap_slb_shadow();
	const register_t want = USER_WINDOW_ESID << SLBE_ESID_SHFT;
	register_t msr, old_e;
	unsigned int i;

	if (pcb->pcb_kmapsr != USER_WINDOW_ESID)
		return;

	PMAP_LOCK();
	msr = pmap_interrupts_off();

	for (i = SLB_KERNEL + 1; i < SLB_WINDOW; i++) {
		if ((shadow[i].slb_e & SLBE_VALID) == 0 ||
		    (shadow[i].slb_e & SLBE_ESID) != want)
			continue;
		__asm volatile("isync" ::: "memory");
		__asm volatile("slbie %0" :: "r"(shadow[i].slb_e & SLBE_ESID)
		    : "memory");
		__asm volatile("isync" ::: "memory");
		shadow[i].slb_e = 0;
	}

	old_e = shadow[SLB_WINDOW].slb_e;
	pmap_slb_set(&shadow[SLB_WINDOW],
	    va_to_vsid(pcb->pcb_pm, pcb->pcb_umapsr << ADDR_SR_SHFT),
	    USER_WINDOW_ESID, SLB_WINDOW, false);
	pmap_slb_enter(&shadow[SLB_WINDOW], old_e);

	pmap_interrupts_restore(msr);
	PMAP_UNLOCK();
}

/*
 * Take it down again.  slbie, not just a clear shadow: slbmte does not
 * reach the lookaside information the implementation may be keeping
 * (Chapter 4, the Programming Note on slbmte), so the entry has to be
 * invalidated properly for the segment to stop translating.  Table 1
 * asks for a context synchronizing instruction on either side.
 */
vaddr_t
pmap_unsetusr(void)
{
	struct pcb * const pcb = curpcb;
	struct slb * const shadow = pmap_slb_shadow();
	register_t msr, old_e;

	PMAP_LOCK();
	msr = pmap_interrupts_off();

	old_e = shadow[SLB_WINDOW].slb_e;
	if (old_e & SLBE_VALID) {
		__asm volatile("isync" ::: "memory");
		__asm volatile("slbie %0" :: "r"(old_e & SLBE_ESID)
		    : "memory");
		__asm volatile("isync" ::: "memory");
	}
	shadow[SLB_WINDOW].slb_e = 0;
	pcb->pcb_kmapsr = 0;

	pmap_interrupts_restore(msr);
	PMAP_UNLOCK();

	return 0;
}
#endif /* PMAP_OEA64_SLB */

/*
 * Spill handler.
 *
 * Tries to spill a page table entry from the overflow area.
 * This runs in either real mode (if dealing with a exception spill)
 * or virtual mode when dealing with manually spilling one of the
 * kernel's pte entries.
 */

int
pmap_pte_spill(struct pmap *pm, vaddr_t addr, bool isi_p)
{
	struct pvo_tqhead *spvoh, *vpvoh;
	struct pvo_entry *pvo, *source_pvo, *victim_pvo;
	volatile struct pteg *pteg;
	volatile struct pte *pt;
	register_t msr, vsid;
#if !defined(PMAP_OEA64_SLB)
	register_t hash;
#endif
	int ptegidx, hid, i, j;
	int done = 0;

	PMAP_LOCK();
	msr = pmap_interrupts_off();

	/* XXXRO paranoid? */
	if (pm->pm_evictions == 0)
		goto out;

	ptegidx = va_to_pteg(pm, addr);

	/*
	 * Find source pvo.
	 */
	spvoh = &pmap_pvo_table[ptegidx];
	source_pvo = NULL;
	TAILQ_FOREACH(pvo, spvoh, pvo_olink) {
		/*
		 * We need to find pvo entry for this address...
		 */
		PMAP_PVO_CHECK(pvo);		/* sanity check */

		/*
		 * If we haven't found the source and we come to a PVO with
		 * a valid PTE, then we know we can't find it because all
		 * evicted PVOs always are first in the list.
		 */
		if ((pvo->pvo_pte.pte_hi & PTE_VALID) != 0)
			break;

		if (pm == pvo->pvo_pmap && addr == PVO_VADDR(pvo)) {
			if (isi_p) {
				if (!PVO_EXECUTABLE_P(pvo))
					goto out;
#if defined(PMAP_OEA) || defined(PMAP_OEA64_BRIDGE)
				int sr __diagused =
				    PVO_VADDR(pvo) >> ADDR_SR_SHFT;
				KASSERT((pm->pm_sr[sr] & SR_NOEXEC) == 0);
#endif
			}
			KASSERT(!PVO_PTEGIDX_ISSET(pvo));
			/* XXXRO where check */
			source_pvo = pvo;
			break;
		}
	}
	if (source_pvo == NULL) {
		PMAPCOUNT(ptes_unspilled);
		goto out;
	}

	/*
	 * Now we have found the entry to be spilled into the
	 * pteg.  Attempt to insert it into the page table.
	 */
	i = pmap_pte_insert(ptegidx, &pvo->pvo_pte);
	if (i >= 0) {
		PVO_PTEGIDX_SET(pvo, i);
		PMAP_PVO_CHECK(pvo);	/* sanity check */
		PVO_WHERE(pvo, SPILL_INSERT);
		pvo->pvo_pmap->pm_evictions--;
		PMAPCOUNT(ptes_spilled);
		PMAPCOUNT2(((pvo->pvo_pte.pte_hi & PTE_HID) != 0
		    ? pmap_evcnt_ptes_secondary
		    : pmap_evcnt_ptes_primary)[i]);

		TAILQ_REMOVE(spvoh, pvo, pvo_olink);
		TAILQ_INSERT_TAIL(spvoh, pvo, pvo_olink);

		done = 1;
		goto out;
	}

	/*
	 * Have to substitute some entry. Use the primary hash for this.
	 * Use low bits of timebase as random generator.
	 *
	 * XXX:
	 * Make sure we are not picking a kernel pte for replacement.
	 */
	hid = 0;
	i = MFTB() & 7;
	pteg = &pmap_pteg_table[ptegidx];
 retry:
	for (j = 0; j < 8; j++, i = (i + 1) & 7) {
		pt = &pteg->pt[i];

		if ((pt->pte_hi & PTE_VALID) == 0)
			break;

#if defined(PMAP_OEA64_SLB)
		/* The platform's, with no pvo; never a victim */
		if (pt->pte_hi & PTE_PAPR_BOLTED)
			continue;
#endif

		vsid = (pt->pte_hi & PTE_VSID) >> PTE_VSID_SHFT;
#if defined(PMAP_OEA64_SLB)
		/* va_to_vsid() puts the pmap above the segment */
		if ((vsid >> (VSID_SLB_ESID_BITS + 1)) !=
		    (KERNEL_VSIDBITS & (NPMAPS - 1)))
			break;
#else
		hash = VSID_TO_HASH(vsid);
		if (hash < PHYSMAP_VSIDBITS)
			break;
#endif
	}
	if (j == 8) {
		if (hid != 0)
			panic("%s: no victim\n", __func__);
		hid = PTE_HID;
		pteg = &pmap_pteg_table[ptegidx ^ pmap_pteg_mask];
		goto retry;
	}

	/*
	 * We also need the pvo entry of the victim we are replacing
	 * so save the R & C bits of the PTE.
	 */
	if ((pt->pte_hi & PTE_HID) == hid)
		vpvoh = spvoh;
	else
		vpvoh = &pmap_pvo_table[ptegidx ^ pmap_pteg_mask];
	victim_pvo = NULL;
	TAILQ_FOREACH(pvo, vpvoh, pvo_olink) {
		PMAP_PVO_CHECK(pvo);		/* sanity check */

		if ((pvo->pvo_pte.pte_hi & PTE_VALID) == 0)
			continue;

		if (pmap_pte_compare(pt, &pvo->pvo_pte)) {
			victim_pvo = pvo;
			break;
		}
	}
	if (victim_pvo == NULL) {
		panic("%s: victim p-pte (%p) has no pvo entry!",
		    __func__, pt);
	}

	/*
	 * The victim should be not be a kernel PVO/PTE entry.
	 */
	KASSERT(victim_pvo->pvo_pmap != pmap_kernel());
	KASSERT(PVO_PTEGIDX_ISSET(victim_pvo));
	KASSERT(PVO_PTEGIDX_GET(victim_pvo) == i);

	/*
	 * We are invalidating the TLB entry for the EA for the
	 * we are replacing even though its valid; If we don't
	 * we lose any ref/chg bit changes contained in the TLB
	 * entry.
	 */
	if (hid == 0)
		source_pvo->pvo_pte.pte_hi &= ~PTE_HID;
	else
		source_pvo->pvo_pte.pte_hi |= PTE_HID;

	/*
	 * To enforce the PVO list ordering constraint that all
	 * evicted entries should come before all valid entries,
	 * move the source PVO to the tail of its list and the
	 * victim PVO to the head of its list (which might not be
	 * the same list, if the victim was using the secondary hash).
	 */
	TAILQ_REMOVE(spvoh, source_pvo, pvo_olink);
	TAILQ_INSERT_TAIL(spvoh, source_pvo, pvo_olink);
	TAILQ_REMOVE(vpvoh, victim_pvo, pvo_olink);
	TAILQ_INSERT_HEAD(vpvoh, victim_pvo, pvo_olink);
	pmap_pte_unset(pt, &victim_pvo->pvo_pte, victim_pvo->pvo_vaddr);
	pmap_pte_set(pt, &source_pvo->pvo_pte);
	victim_pvo->pvo_pmap->pm_evictions++;
	source_pvo->pvo_pmap->pm_evictions--;
	PVO_WHERE(victim_pvo, SPILL_UNSET);
	PVO_WHERE(source_pvo, SPILL_SET);

	PVO_PTEGIDX_CLR(victim_pvo);
	PVO_PTEGIDX_SET(source_pvo, i);
	PMAPCOUNT2(pmap_evcnt_ptes_primary[i]);
	PMAPCOUNT(ptes_spilled);
	PMAPCOUNT(ptes_evicted);
	PMAPCOUNT(ptes_removed);

	PMAP_PVO_CHECK(victim_pvo);
	PMAP_PVO_CHECK(source_pvo);

	done = 1;

 out:
	pmap_interrupts_restore(msr);
	PMAP_UNLOCK();
	return done;
}

/*
 * Restrict given range to physical memory
 */
void
pmap_real_memory(paddr_t *start, psize_t *size)
{
	struct mem_region *mp;
	
	for (mp = mem; mp->size; mp++) {
		if (*start + *size > mp->start
		    && *start < mp->start + mp->size) {
			if (*start < mp->start) {
				*size -= mp->start - *start;
				*start = mp->start;
			}
			if (*start + *size > mp->start + mp->size)
				*size = mp->start + mp->size - *start;
			return;
		}
	}
	*size = 0;
}

/*
 * Initialize anything else for pmap handling.
 * Called during vm_init().
 */
void
pmap_init(void)
{

	pmap_initialized = 1;
}

/*
 * How much virtual space does the kernel get?
 */
void
pmap_virtual_space(vaddr_t *start, vaddr_t *end)
{
	/*
	 * For now, reserve one segment (minus some overhead) for kernel
	 * virtual memory
	 */
	*start = VM_MIN_KERNEL_ADDRESS;
	*end = VM_MAX_KERNEL_ADDRESS;
}

/*
 * Allocate, initialize, and return a new physical map.
 */
pmap_t
pmap_create(void)
{
	pmap_t pm;

	pm = pool_get(&pmap_pool, PR_WAITOK | PR_ZERO);
	KASSERT((vaddr_t)pm < PMAP_DIRECT_MAPPED_LEN);
	pmap_pinit(pm);
	
	DPRINTFN(CREATE, "pmap_create: pm %p:\n"
	    "\t%#" _PRIsr " %#" _PRIsr " %#" _PRIsr " %#" _PRIsr
	    "    %#" _PRIsr " %#" _PRIsr " %#" _PRIsr " %#" _PRIsr "\n"
	    "\t%#" _PRIsr " %#" _PRIsr " %#" _PRIsr " %#" _PRIsr
	    "    %#" _PRIsr " %#" _PRIsr " %#" _PRIsr " %#" _PRIsr "\n",
	    pm,
	    pm->pm_sr[0], pm->pm_sr[1],
	    pm->pm_sr[2], pm->pm_sr[3], 
	    pm->pm_sr[4], pm->pm_sr[5],
	    pm->pm_sr[6], pm->pm_sr[7],
	    pm->pm_sr[8], pm->pm_sr[9],
	    pm->pm_sr[10], pm->pm_sr[11], 
	    pm->pm_sr[12], pm->pm_sr[13],
	    pm->pm_sr[14], pm->pm_sr[15]);
	return pm;
}

/*
 * Initialize a preallocated and zeroed pmap structure.
 */
void
pmap_pinit(pmap_t pm)
{
	register_t entropy = MFTB();
	register_t mask;
	int i;

	/*
	 * Allocate some segment registers for this pmap.
	 */
	pm->pm_refs = 1;
	PMAP_LOCK();
	for (i = 0; i < NPMAPS; i += VSID_NBPW) {
		static register_t pmap_vsidcontext;
		register_t hash;
		unsigned int n;

		/* Create a new value by multiplying by a prime adding in
		 * entropy from the timebase register.  This is to make the
		 * VSID more random so that the PT Hash function collides
		 * less often. (note that the prime causes gcc to do shifts
		 * instead of a multiply)
		 */
		pmap_vsidcontext = (pmap_vsidcontext * 0x1105) + entropy;
		hash = pmap_vsidcontext & (NPMAPS - 1);
		if (hash == 0) {		/* 0 is special, avoid it */
			entropy += 0xbadf00d;
			continue;
		}
		n = hash >> 5;
		mask = 1L << (hash & (VSID_NBPW-1));
		hash = pmap_vsidcontext;
		if (pmap_vsid_bitmap[n] & mask) {	/* collision? */
			/* anything free in this bucket? */
			if (~pmap_vsid_bitmap[n] == 0) {
				entropy = hash ^ (hash >> 16);
				continue;
			}
			i = ffs(~pmap_vsid_bitmap[n]) - 1;
			mask = 1L << i;
			hash &= ~(VSID_NBPW-1);
			hash |= i;
		}
		hash &= PTE_VSID >> PTE_VSID_SHFT;
		pmap_vsid_bitmap[n] |= mask;
		pm->pm_vsid = hash;
#if defined (PMAP_OEA) || defined (PMAP_OEA64_BRIDGE)
		for (i = 0; i < 16; i++)
			pm->pm_sr[i] = VSID_MAKE(i, hash) | SR_PRKEY |
			    SR_NOEXEC;
#endif
		PMAP_UNLOCK();
		return;
	}
	PMAP_UNLOCK();
	panic("pmap_pinit: out of segments");
}

/*
 * Add a reference to the given pmap.
 */
void
pmap_reference(pmap_t pm)
{
	atomic_inc_uint(&pm->pm_refs);
}

/*
 * Retire the given pmap from service.
 * Should only be called if the map contains no valid mappings.
 */
void
pmap_destroy(pmap_t pm)
{
	membar_release();
	if (atomic_dec_uint_nv(&pm->pm_refs) == 0) {
		membar_acquire();
		pmap_release(pm);
		pool_put(&pmap_pool, pm);
	}
}

/*
 * Release any resources held by the given physical map.
 * Called when a pmap initialized by pmap_pinit is being released.
 */
void
pmap_release(pmap_t pm)
{
	int idx, mask;

	KASSERT(pm->pm_stats.resident_count == 0);
	KASSERT(pm->pm_stats.wired_count == 0);
	
	PMAP_LOCK();
#if defined(PMAP_OEA64) || defined(PMAP_OEA64_SLB)
	if (pm->pm_vsid == 0)
#else
	if (pm->pm_sr[0] == 0)
#endif
		panic("pmap_release");
	idx = pm->pm_vsid & (NPMAPS-1);
	mask = 1 << (idx % VSID_NBPW);
	idx /= VSID_NBPW;

	KASSERT(pmap_vsid_bitmap[idx] & mask);
	pmap_vsid_bitmap[idx] &= ~mask;
	PMAP_UNLOCK();
#if defined(PMAP_OEA64)
	if (pm->pm_steg_table != NULL) {
		pmap_pool_free(NULL, pm->pm_steg_table);
		pm->pm_steg_table = NULL;
	}
	/*
	 * A processor whose table still holds this pmap's segments must
	 * not take a new pmap at the same address for it.
	 */
	{
		struct cpu_info *ci;
		CPU_INFO_ITERATOR cii;

		for (CPU_INFO_FOREACH(cii, ci))
			if (ci->ci_stegpm == pm)
				ci->ci_stegpm = NULL;
	}
#endif
}

/*
 * Copy the range specified by src_addr/len
 * from the source map to the range dst_addr/len
 * in the destination map.
 *
 * This routine is only advisory and need not do anything.
 */
void
pmap_copy(pmap_t dst_pmap, pmap_t src_pmap, vaddr_t dst_addr,
	vsize_t len, vaddr_t src_addr)
{
	PMAPCOUNT(copies);
}

/*
 * Require that all active physical maps contain no
 * incorrect entries NOW.
 */
void
pmap_update(struct pmap *pmap)
{
	PMAPCOUNT(updates);
	TLBSYNC();
}

static inline int
pmap_pvo_pte_index(const struct pvo_entry *pvo, int ptegidx)
{
	int pteidx;
	/*
	 * We can find the actual pte entry without searching by
	 * grabbing the PTEG index from 3 unused bits in pte_lo[11:9]
	 * and by noticing the HID bit.
	 */
	pteidx = ptegidx * 8 + PVO_PTEGIDX_GET(pvo);
	if (pvo->pvo_pte.pte_hi & PTE_HID)
		pteidx ^= pmap_pteg_mask * 8;
	return pteidx;
}

volatile struct pte *
pmap_pvo_to_pte(const struct pvo_entry *pvo, int pteidx)
{
	volatile struct pte *pt;

#if !defined(DIAGNOSTIC) && !defined(DEBUG) && !defined(PMAPCHECK)
	if ((pvo->pvo_pte.pte_hi & PTE_VALID) == 0)
		return NULL;
#endif

	/*
	 * If we haven't been supplied the ptegidx, calculate it.
	 */
	if (pteidx == -1) {
		int ptegidx;
		ptegidx = va_to_pteg(pvo->pvo_pmap, pvo->pvo_vaddr);
		pteidx = pmap_pvo_pte_index(pvo, ptegidx);
	}

	pt = &pmap_pteg_table[pteidx >> 3].pt[pteidx & 7];

#if !defined(DIAGNOSTIC) && !defined(DEBUG) && !defined(PMAPCHECK)
	return pt;
#else
	if ((pvo->pvo_pte.pte_hi & PTE_VALID) && !PVO_PTEGIDX_ISSET(pvo)) {
		panic("pmap_pvo_to_pte: pvo %p: has valid pte in "
		    "pvo but no valid pte index", pvo);
	}
	if ((pvo->pvo_pte.pte_hi & PTE_VALID) == 0 && PVO_PTEGIDX_ISSET(pvo)) {
		panic("pmap_pvo_to_pte: pvo %p: has valid pte index in "
		    "pvo but no valid pte", pvo);
	}

	if ((pt->pte_hi ^ (pvo->pvo_pte.pte_hi & ~PTE_VALID)) == PTE_VALID) {
		if ((pvo->pvo_pte.pte_hi & PTE_VALID) == 0) {
#if defined(DEBUG) || defined(PMAPCHECK)
			pmap_pte_print(pt);
#endif
			panic("pmap_pvo_to_pte: pvo %p: has valid pte in "
			    "pmap_pteg_table %p but invalid in pvo",
			    pvo, pt);
		}
		if (((pt->pte_lo ^ pvo->pvo_pte.pte_lo) & ~(PTE_CHG|PTE_REF)) != 0) {
#if defined(DEBUG) || defined(PMAPCHECK)
			pmap_pte_print(pt);
#endif
			panic("pmap_pvo_to_pte: pvo %p: pvo pte does "
			    "not match pte %p in pmap_pteg_table",
			    pvo, pt);
		}
		return pt;
	}

	if (pvo->pvo_pte.pte_hi & PTE_VALID) {
#if defined(DEBUG) || defined(PMAPCHECK)
		pmap_pte_print(pt);
#endif
		panic("pmap_pvo_to_pte: pvo %p: has nomatching pte %p in "
		    "pmap_pteg_table but valid in pvo", pvo, pt);
	}
	return NULL;
#endif	/* !(!DIAGNOSTIC && !DEBUG && !PMAPCHECK) */
}

struct pvo_entry *
pmap_pvo_find_va(pmap_t pm, vaddr_t va, int *pteidx_p)
{
	struct pvo_entry *pvo;
	int ptegidx;

	va &= ~ADDR_POFF;
	ptegidx = va_to_pteg(pm, va);

	TAILQ_FOREACH(pvo, &pmap_pvo_table[ptegidx], pvo_olink) {
#if defined(DIAGNOSTIC) || defined(DEBUG) || defined(PMAPCHECK)
		if ((uintptr_t) pvo >= PMAP_DIRECT_MAPPED_LEN)
			panic("pmap_pvo_find_va: invalid pvo %p on "
			    "list %#x (%p)", pvo, ptegidx,
			     &pmap_pvo_table[ptegidx]);
#endif
		if (pvo->pvo_pmap == pm && PVO_VADDR(pvo) == va) {
			if (pteidx_p)
				*pteidx_p = pmap_pvo_pte_index(pvo, ptegidx);
			return pvo;
		}
	}
	if ((pm == pmap_kernel()) && (va < PMAP_DIRECT_MAPPED_LEN))
		panic("%s: returning NULL for %s pmap, va: %#" _PRIxva "\n",
		    __func__, (pm == pmap_kernel() ? "kernel" : "user"), va);
	return NULL;
}

#if defined(DEBUG) || defined(PMAPCHECK)
void
pmap_pvo_check(const struct pvo_entry *pvo)
{
	struct pvo_head *pvo_head;
	struct pvo_entry *pvo0;
	volatile struct pte *pt;
	int failed = 0;

	PMAP_LOCK();

	if ((uintptr_t)(pvo+1) >= PMAP_DIRECT_MAPPED_LEN)
		panic("pmap_pvo_check: pvo %p: invalid address", pvo);

	if ((uintptr_t)(pvo->pvo_pmap+1) >= PMAP_DIRECT_MAPPED_LEN) {
		printf("pmap_pvo_check: pvo %p: invalid pmap address %p\n",
		    pvo, pvo->pvo_pmap);
		failed = 1;
	}

	if ((uintptr_t)TAILQ_NEXT(pvo, pvo_olink) >= PMAP_DIRECT_MAPPED_LEN ||
	    (((uintptr_t)TAILQ_NEXT(pvo, pvo_olink)) & 0x1f) != 0) {
		printf("pmap_pvo_check: pvo %p: invalid ovlink address %p\n",
		    pvo, TAILQ_NEXT(pvo, pvo_olink));
		failed = 1;
	}

	if ((uintptr_t)LIST_NEXT(pvo, pvo_vlink) >= PMAP_DIRECT_MAPPED_LEN ||
	    (((uintptr_t)LIST_NEXT(pvo, pvo_vlink)) & 0x1f) != 0) {
		printf("pmap_pvo_check: pvo %p: invalid ovlink address %p\n",
		    pvo, LIST_NEXT(pvo, pvo_vlink));
		failed = 1;
	}

	if (PVO_MANAGED_P(pvo)) {
		pvo_head = pa_to_pvoh(pvo->pvo_pte.pte_lo & PTE_RPGN, NULL);
		LIST_FOREACH(pvo0, pvo_head, pvo_vlink) {
			if (pvo0 == pvo)
				break;
		}
		if (pvo0 == NULL) {
			printf("pmap_pvo_check: pvo %p: not present "
			       "on its vlist head %p\n", pvo, pvo_head);
			failed = 1;
		}
	} else {
		KASSERT(pvo->pvo_vaddr >= VM_MIN_KERNEL_ADDRESS);
		if (__predict_false(pvo->pvo_vaddr < VM_MIN_KERNEL_ADDRESS))
			failed = 1;
	}
	if (pvo != pmap_pvo_find_va(pvo->pvo_pmap, pvo->pvo_vaddr, NULL)) {
		printf("pmap_pvo_check: pvo %p: not present "
		    "on its olist head\n", pvo);
		failed = 1;
	}
	pt = pmap_pvo_to_pte(pvo, -1);
	if (pt == NULL) {
		if (pvo->pvo_pte.pte_hi & PTE_VALID) {
			printf("pmap_pvo_check: pvo %p: pte_hi VALID but "
			    "no PTE\n", pvo);
			failed = 1;
		}
	} else {
		if ((uintptr_t) pt < (uintptr_t) &pmap_pteg_table[0] ||
		    (uintptr_t) pt >=
		    (uintptr_t) &pmap_pteg_table[pmap_pteg_cnt]) {
			printf("pmap_pvo_check: pvo %p: pte %p not in "
			    "pteg table\n", pvo, pt);
			failed = 1;
		}
		if (((((uintptr_t) pt) >> 3) & 7) != PVO_PTEGIDX_GET(pvo)) {
			printf("pmap_pvo_check: pvo %p: pte_hi VALID but "
			    "no PTE\n", pvo);
			failed = 1;
		}
		if (pvo->pvo_pte.pte_hi != pt->pte_hi) {
			printf("pmap_pvo_check: pvo %p: pte_hi differ: "
			    "%#" _PRIxpte "/%#" _PRIxpte "\n", pvo,
			    pvo->pvo_pte.pte_hi,
			    pt->pte_hi);
			failed = 1;
		}
		if (((pvo->pvo_pte.pte_lo ^ pt->pte_lo) &
		    (PTE_PP|PTE_WIMG|PTE_RPGN)) != 0) {
			printf("pmap_pvo_check: pvo %p: pte_lo differ: "
			    "%#" _PRIxpte "/%#" _PRIxpte "\n", pvo,
			    (pvo->pvo_pte.pte_lo & (PTE_PP|PTE_WIMG|PTE_RPGN)),
			    (pt->pte_lo & (PTE_PP|PTE_WIMG|PTE_RPGN)));
			failed = 1;
		}
		if ((pmap_pte_to_va(pt) ^ PVO_VADDR(pvo)) & 0x0fffffff) {
			printf("pmap_pvo_check: pvo %p: PTE %p derived VA %#" _PRIxva ""
			    " doesn't not match PVO's VA %#" _PRIxva "\n",
			    pvo, pt, pmap_pte_to_va(pt), PVO_VADDR(pvo));
			failed = 1;
		}
		if (failed)
			pmap_pte_print(pt);
	}
	if (failed)
		panic("pmap_pvo_check: pvo %p, pm %p: bugcheck!", pvo,
		    pvo->pvo_pmap);

	PMAP_UNLOCK();
}
#endif /* DEBUG || PMAPCHECK */

/*
 * Search the PVO table looking for a non-wired entry.
 * If we find one, remove it and return it.
 */

struct pvo_entry *
pmap_pvo_reclaim(void)
{
	struct pvo_tqhead *pvoh;
	struct pvo_entry *pvo;
	uint32_t idx, endidx;

	endidx = pmap_pvo_reclaim_nextidx;
	for (idx = (endidx + 1) & pmap_pteg_mask; idx != endidx;
	     idx = (idx + 1) & pmap_pteg_mask) {
		pvoh = &pmap_pvo_table[idx];
		TAILQ_FOREACH(pvo, pvoh, pvo_olink) {
			if (!PVO_WIRED_P(pvo)) {
				pmap_pvo_remove(pvo, -1, NULL);
				pmap_pvo_reclaim_nextidx = idx;
				PMAPCOUNT(pvos_reclaimed);
				return pvo;
			}
		}
	}
	return NULL;
}

/*
 * This returns whether this is the first mapping of a page.
 */
int
pmap_pvo_enter(pmap_t pm, struct pool *pl, struct pvo_head *pvo_head,
	vaddr_t va, paddr_t pa, register_t pte_lo, int flags)
{
	struct pvo_entry *pvo;
	struct pvo_tqhead *pvoh;
	register_t msr;
	int ptegidx;
	int i;
	int poolflags = PR_NOWAIT;

	/*
	 * Compute the PTE Group index.
	 */
	va &= ~ADDR_POFF;
	ptegidx = va_to_pteg(pm, va);

	msr = pmap_interrupts_off();

#if defined(DIAGNOSTIC) || defined(DEBUG) || defined(PMAPCHECK)
	if (pmap_pvo_remove_depth > 0)
		panic("pmap_pvo_enter: called while pmap_pvo_remove active!");
	if (++pmap_pvo_enter_depth > 1)
		panic("pmap_pvo_enter: called recursively!");
#endif

	/*
	 * Remove any existing mapping for this page.  Reuse the
	 * pvo entry if there a mapping.
	 */
	TAILQ_FOREACH(pvo, &pmap_pvo_table[ptegidx], pvo_olink) {
		if (pvo->pvo_pmap == pm && PVO_VADDR(pvo) == va) {
#ifdef DEBUG
			if ((pmapdebug & PMAPDEBUG_PVOENTER) &&
			    ((pvo->pvo_pte.pte_lo ^ (pa|pte_lo)) &
			    ~(PTE_REF|PTE_CHG)) == 0 &&
			   va < VM_MIN_KERNEL_ADDRESS) {
				printf("pmap_pvo_enter: pvo %p: dup %#" _PRIxpte "/%#" _PRIxpa "\n",
				    pvo, pvo->pvo_pte.pte_lo, pte_lo|pa);
				printf("pmap_pvo_enter: pte_hi=%#" _PRIxpte " sr=%#" _PRIsr "\n",
				    pvo->pvo_pte.pte_hi,
				    pm->pm_sr[va >> ADDR_SR_SHFT]);
				pmap_pte_print(pmap_pvo_to_pte(pvo, -1));
#ifdef DDBX
				Debugger();
#endif
			}
#endif
			PMAPCOUNT(mappings_replaced);
			pmap_pvo_remove(pvo, -1, NULL);
			break;
		}
	}

	/*
	 * If we aren't overwriting an mapping, try to allocate
	 */
#if defined(DIAGNOSTIC) || defined(DEBUG) || defined(PMAPCHECK)
	--pmap_pvo_enter_depth;
#endif
	pmap_interrupts_restore(msr);
	if (pvo == NULL) {
		pvo = pool_get(pl, poolflags);
	}
	KASSERT((vaddr_t)pvo < VM_MIN_KERNEL_ADDRESS);

#ifdef DEBUG
	/*
	 * Exercise pmap_pvo_reclaim() a little.
	 */
	if (pvo && (flags & PMAP_CANFAIL) != 0 &&
	    pmap_pvo_reclaim_debugctr++ > 0x1000 &&
	    (pmap_pvo_reclaim_debugctr & 0xff) == 0) {
		pool_put(pl, pvo);
		pvo = NULL;
	}
#endif

	msr = pmap_interrupts_off();
#if defined(DIAGNOSTIC) || defined(DEBUG) || defined(PMAPCHECK)
	++pmap_pvo_enter_depth;
#endif
	if (pvo == NULL) {
		pvo = pmap_pvo_reclaim();
		if (pvo == NULL) {
			if ((flags & PMAP_CANFAIL) == 0)
				panic("pmap_pvo_enter: failed");
#if defined(DIAGNOSTIC) || defined(DEBUG) || defined(PMAPCHECK)
			pmap_pvo_enter_depth--;
#endif
			PMAPCOUNT(pvos_failed);
			pmap_interrupts_restore(msr);
			return ENOMEM;
		}
	}

	pvo->pvo_vaddr = va;
	pvo->pvo_pmap = pm;
	pvo->pvo_vaddr &= ~ADDR_POFF;
	if (flags & VM_PROT_EXECUTE) {
		PMAPCOUNT(exec_mappings);
		pvo_set_exec(pvo);
	}
	if (flags & PMAP_WIRED)
		pvo->pvo_vaddr |= PVO_WIRED;
	if (pvo_head != NULL) {
		pvo->pvo_vaddr |= PVO_MANAGED; 
		PMAPCOUNT(mappings);
	} else {
		PMAPCOUNT(kernel_mappings);
	}
	pmap_pte_create(&pvo->pvo_pte, pm, va, pa | pte_lo);

	if (pvo_head != NULL)
		LIST_INSERT_HEAD(pvo_head, pvo, pvo_vlink);
	if (PVO_WIRED_P(pvo))
		pvo->pvo_pmap->pm_stats.wired_count++;
	pvo->pvo_pmap->pm_stats.resident_count++;
#if defined(DEBUG)
/*	if (pm != pmap_kernel() && va < VM_MIN_KERNEL_ADDRESS) */
		DPRINTFN(PVOENTER,
		    "pmap_pvo_enter: pvo %p: pm %p va %#" _PRIxva " pa %#" _PRIxpa "\n",
		    pvo, pm, va, pa);
#endif

	/*
	 * We hope this succeeds but it isn't required.
	 */
	pvoh = &pmap_pvo_table[ptegidx];
	i = pmap_pte_insert(ptegidx, &pvo->pvo_pte);
	if (i >= 0) {
		PVO_PTEGIDX_SET(pvo, i);
		PVO_WHERE(pvo, ENTER_INSERT);
		PMAPCOUNT2(((pvo->pvo_pte.pte_hi & PTE_HID)
		    ? pmap_evcnt_ptes_secondary : pmap_evcnt_ptes_primary)[i]);
		TAILQ_INSERT_TAIL(pvoh, pvo, pvo_olink);

	} else {
		/*
		 * Since we didn't have room for this entry (which makes it
		 * and evicted entry), place it at the head of the list.
		 */
		TAILQ_INSERT_HEAD(pvoh, pvo, pvo_olink);
		PMAPCOUNT(ptes_evicted);
		pm->pm_evictions++;
		/*
		 * If this is a kernel page, make sure it's active.
		 */
		if (pm == pmap_kernel()) {
			i = pmap_pte_spill(pm, va, false);
			KASSERT(i);
		}
	}
	PMAP_PVO_CHECK(pvo);		/* sanity check */
#if defined(DIAGNOSTIC) || defined(DEBUG) || defined(PMAPCHECK)
	pmap_pvo_enter_depth--;
#endif
	pmap_interrupts_restore(msr);
	return 0;
}

static void
pmap_pvo_remove(struct pvo_entry *pvo, int pteidx, struct pvo_head *pvol)
{
	volatile struct pte *pt;
	int ptegidx;

#if defined(DIAGNOSTIC) || defined(DEBUG) || defined(PMAPCHECK)
	if (++pmap_pvo_remove_depth > 1)
		panic("pmap_pvo_remove: called recursively!");
#endif

	/*
	 * If we haven't been supplied the ptegidx, calculate it.
	 */
	if (pteidx == -1) {
		ptegidx = va_to_pteg(pvo->pvo_pmap, pvo->pvo_vaddr);
		pteidx = pmap_pvo_pte_index(pvo, ptegidx);
	} else {
		ptegidx = pteidx >> 3;
		if (pvo->pvo_pte.pte_hi & PTE_HID)
			ptegidx ^= pmap_pteg_mask;
	}
	PMAP_PVO_CHECK(pvo);		/* sanity check */

	/* 
	 * If there is an active pte entry, we need to deactivate it
	 * (and save the ref & chg bits).
	 */
	pt = pmap_pvo_to_pte(pvo, pteidx);
	if (pt != NULL) {
		pmap_pte_unset(pt, &pvo->pvo_pte, pvo->pvo_vaddr);
		PVO_WHERE(pvo, REMOVE);
		PVO_PTEGIDX_CLR(pvo);
		PMAPCOUNT(ptes_removed);
	} else {
		KASSERT(pvo->pvo_pmap->pm_evictions > 0);
		pvo->pvo_pmap->pm_evictions--;
	}

	/*
	 * Account for executable mappings.
	 */
	if (PVO_EXECUTABLE_P(pvo))
		pvo_clear_exec(pvo);

	/*
	 * Update our statistics.
	 */
	pvo->pvo_pmap->pm_stats.resident_count--;
	if (PVO_WIRED_P(pvo))
		pvo->pvo_pmap->pm_stats.wired_count--;

	/*
	 * If the page is managed:
	 * Save the REF/CHG bits into their cache.
	 * Remove the PVO from the P/V list.
	 */
	if (PVO_MANAGED_P(pvo)) {
		register_t ptelo = pvo->pvo_pte.pte_lo;
		struct vm_page *pg = PHYS_TO_VM_PAGE(ptelo & PTE_RPGN);

		if (pg != NULL) {
			/*
			 * If this page was changed and it is mapped exec,
			 * invalidate it.
			 */
			if ((ptelo & PTE_CHG) &&
			    (pmap_attr_fetch(pg) & PTE_EXEC)) {
				struct pvo_head *pvoh = vm_page_to_pvoh(pg);
				if (LIST_EMPTY(pvoh)) {
					DPRINTFN(EXEC, "[pmap_pvo_remove: "
					    "%#" _PRIxpa ": clear-exec]\n",
					    VM_PAGE_TO_PHYS(pg));
					pmap_attr_clear(pg, PTE_EXEC);
					PMAPCOUNT(exec_uncached_pvo_remove);
				} else {
					DPRINTFN(EXEC, "[pmap_pvo_remove: "
					    "%#" _PRIxpa ": syncicache]\n",
					    VM_PAGE_TO_PHYS(pg));
					pmap_syncicache(VM_PAGE_TO_PHYS(pg),
					    PAGE_SIZE);
					PMAPCOUNT(exec_synced_pvo_remove);
				}
			}

			pmap_attr_save(pg, ptelo & (PTE_REF|PTE_CHG));
		}
		LIST_REMOVE(pvo, pvo_vlink);
		PMAPCOUNT(unmappings);
	} else {
		PMAPCOUNT(kernel_unmappings);
	}

	/*
	 * Remove the PVO from its list and return it to the pool.
	 */
	TAILQ_REMOVE(&pmap_pvo_table[ptegidx], pvo, pvo_olink);
	if (pvol) {
		LIST_INSERT_HEAD(pvol, pvo, pvo_vlink);
	}
#if defined(DIAGNOSTIC) || defined(DEBUG) || defined(PMAPCHECK)
	pmap_pvo_remove_depth--;
#endif
}

void
pmap_pvo_free(struct pvo_entry *pvo)
{

	pool_put(&pmap_pvo_pool, pvo);
}

void
pmap_pvo_free_list(struct pvo_head *pvol)
{
	struct pvo_entry *pvo, *npvo;

	for (pvo = LIST_FIRST(pvol); pvo != NULL; pvo = npvo) {
		npvo = LIST_NEXT(pvo, pvo_vlink);
		LIST_REMOVE(pvo, pvo_vlink);
		pmap_pvo_free(pvo);
	}
}

/*
 * Mark a mapping as executable.
 * If this is the first executable mapping in the segment,
 * clear the noexec flag.
 */
static void
pvo_set_exec(struct pvo_entry *pvo)
{
	struct pmap *pm = pvo->pvo_pmap;

	if (pm == pmap_kernel() || PVO_EXECUTABLE_P(pvo)) {
		return;
	}
	pvo->pvo_vaddr |= PVO_EXECUTABLE;
#if defined (PMAP_OEA) || defined (PMAP_OEA64_BRIDGE)
	{
		int sr = PVO_VADDR(pvo) >> ADDR_SR_SHFT;
		if (pm->pm_exec[sr]++ == 0) {
			pm->pm_sr[sr] &= ~SR_NOEXEC;
		}
	}
#endif
}

/*
 * Mark a mapping as non-executable.
 * If this was the last executable mapping in the segment,
 * set the noexec flag.
 */
static void
pvo_clear_exec(struct pvo_entry *pvo)
{
	struct pmap *pm = pvo->pvo_pmap;

	if (pm == pmap_kernel() || !PVO_EXECUTABLE_P(pvo)) {
		return;
	}
	pvo->pvo_vaddr &= ~PVO_EXECUTABLE;
#if defined (PMAP_OEA) || defined (PMAP_OEA64_BRIDGE)
	{
		int sr = PVO_VADDR(pvo) >> ADDR_SR_SHFT;
		if (--pm->pm_exec[sr] == 0) {
			pm->pm_sr[sr] |= SR_NOEXEC;
		}
	}
#endif
}

/*
 * Insert physical page at pa into the given pmap at virtual address va.
 */
int
pmap_enter(pmap_t pm, vaddr_t va, paddr_t pa, vm_prot_t prot, u_int flags)
{
	struct mem_region *mp;
	struct pvo_head *pvo_head;
	struct vm_page *pg;
	register_t pte_lo;
	int error;
	u_int was_exec = 0;

	PMAP_LOCK();

	if (__predict_false(!pmap_initialized)) {
		pvo_head = NULL;
		pg = NULL;
		was_exec = PTE_EXEC;

	} else {
		pvo_head = pa_to_pvoh(pa, &pg);
	}

	DPRINTFN(ENTER,
	    "pmap_enter(%p, %#" _PRIxva ", %#" _PRIxpa ", 0x%x, 0x%x):",
	    pm, va, pa, prot, flags);

	/*
	 * If this is a managed page, and it's the first reference to the
	 * page clear the execness of the page.  Otherwise fetch the execness.
	 */
	if (pg != NULL)
		was_exec = pmap_attr_fetch(pg) & PTE_EXEC;

	DPRINTFN(ENTER, " was_exec=%d", was_exec);

	/*
	 * Assume the page is cache inhibited and access is guarded unless
	 * it's in our available memory array.  If it is in the memory array,
	 * assume it's in memory coherent memory.
	 */
	if (flags & PMAP_MD_PREFETCHABLE) {
		pte_lo = 0;
	} else
		pte_lo = PTE_G;

	if ((flags & PMAP_NOCACHE) == 0) {
		for (mp = mem; mp->size; mp++) {
			if (pa >= mp->start && pa < mp->start + mp->size) {
				pte_lo = PTE_M;
				break;
			}
		}
#ifdef MULTIPROCESSOR
		if (((mfpvr() >> 16) & 0xffff) == MPC603e)
			pte_lo = PTE_M;
#endif
	} else {
		pte_lo |= PTE_I;
	}

	pte_lo |= pmap_prot_pp(pm, prot);

	/*
	 * If this was in response to a fault, "pre-fault" the PTE's
	 * changed/referenced bit appropriately.
	 */
	if (flags & VM_PROT_WRITE)
		pte_lo |= PTE_CHG;
	if (flags & VM_PROT_ALL)
		pte_lo |= PTE_REF;

	/*
	 * We need to know if this page can be executable
	 */
	flags |= (prot & VM_PROT_EXECUTE);
#if defined(PMAP_OEA64) || defined(PMAP_OEA64_SLB)
	/*
	 * A page with no execute permission gets the PTE's own No-execute
	 * bit (Figure 17, bit 61 of the second doubleword).  The 32-bit
	 * generations answer this per segment instead, in pvo_set_exec()
	 * and pvo_clear_exec(); neither 64-bit generation has segment
	 * registers to hold that answer, and the page table does not
	 * depend on which of the two this is.
	 *
	 * flags, not prot: the line above folds prot's execute bit into
	 * it, and the syncicache test further down reads flags as the
	 * answer to whether this page is executed.
	 */
	if ((flags & VM_PROT_EXECUTE) == 0)
		pte_lo |= PTE_N;
#endif

	/*
	 * Record mapping for later back-translation and pte spilling.
	 * This will overwrite any existing mapping.
	 */
	error = pmap_pvo_enter(pm, &pmap_pvo_pool, pvo_head, va, pa, pte_lo, flags);

	/* 
	 * Flush the real page from the instruction cache if this page is
	 * mapped executable and cacheable and has not been flushed since
	 * the last time it was modified.
	 */
	if (error == 0 &&
            (flags & VM_PROT_EXECUTE) &&
            (pte_lo & PTE_I) == 0 &&
	    was_exec == 0) {
		DPRINTFN(ENTER, " %s", "syncicache");
		PMAPCOUNT(exec_synced);
		pmap_syncicache(pa, PAGE_SIZE);
		if (pg != NULL) {
			pmap_attr_save(pg, PTE_EXEC);
			PMAPCOUNT(exec_cached);
#if defined(DEBUG) || defined(PMAPDEBUG)
			if (pmapdebug & PMAPDEBUG_ENTER)
				printf(" marked-as-exec");
			else if (pmapdebug & PMAPDEBUG_EXEC)
				printf("[pmap_enter: %#" _PRIxpa ": marked-as-exec]\n",
				    VM_PAGE_TO_PHYS(pg));
#endif
		}
	}

	DPRINTFN(ENTER, ": error=%d\n", error);

	PMAP_UNLOCK();

	return error;
}

void
pmap_kenter_pa(vaddr_t va, paddr_t pa, vm_prot_t prot, u_int flags)
{
	struct mem_region *mp;
	register_t pte_lo;
	int error;

#if defined (PMAP_OEA64_BRIDGE) || defined (PMAP_OEA)
	if (va < VM_MIN_KERNEL_ADDRESS)
		panic("pmap_kenter_pa: attempt to enter "
		    "non-kernel address %#" _PRIxva "!", va);
#endif

	DPRINTFN(KENTER,
	    "pmap_kenter_pa(%#" _PRIxva ",%#" _PRIxpa ",%#x)\n", va, pa, prot);

	PMAP_LOCK();

	/*
	 * Assume the page is cache inhibited and access is guarded unless
	 * it's in our available memory array.  If it is in the memory array,
	 * assume it's in memory coherent memory.
	 */
	pte_lo = PTE_IG;
	if ((flags & PMAP_NOCACHE) == 0) {
		for (mp = mem; mp->size; mp++) {
			if (pa >= mp->start && pa < mp->start + mp->size) {
				pte_lo = PTE_M;
				break;
			}
		}
#ifdef MULTIPROCESSOR
		if (((mfpvr() >> 16) & 0xffff) == MPC603e)
			pte_lo = PTE_M;
#endif
	}

	pte_lo |= pmap_prot_pp(pmap_kernel(), prot);

	/*
	 * We don't care about REF/CHG on PVOs on the unmanaged list.
	 */
	error = pmap_pvo_enter(pmap_kernel(), &pmap_pvo_pool,
	    NULL, va, pa, pte_lo, prot|PMAP_WIRED);

	if (error != 0)
		panic("pmap_kenter_pa: failed to enter va %#" _PRIxva " pa %#" _PRIxpa ": %d",
		      va, pa, error);

	PMAP_UNLOCK();
}

void
pmap_kremove(vaddr_t va, vsize_t len)
{
	if (va < VM_MIN_KERNEL_ADDRESS)
		panic("pmap_kremove: attempt to remove "
		    "non-kernel address %#" _PRIxva "!", va);

	DPRINTFN(KREMOVE, "pmap_kremove(%#" _PRIxva ",%#" _PRIxva ")\n", va, len);
	pmap_remove(pmap_kernel(), va, va + len);
}

/*
 * Remove the given range of mapping entries.
 */
void
pmap_remove(pmap_t pm, vaddr_t va, vaddr_t endva)
{
	struct pvo_head pvol;
	struct pvo_entry *pvo;
	register_t msr;
	int pteidx;

	PMAP_LOCK();
	LIST_INIT(&pvol);
	msr = pmap_interrupts_off();
	for (; va < endva; va += PAGE_SIZE) {
		pvo = pmap_pvo_find_va(pm, va, &pteidx);
		if (pvo != NULL) {
			pmap_pvo_remove(pvo, pteidx, &pvol);
		}
	}
	pmap_interrupts_restore(msr);
	pmap_pvo_free_list(&pvol);
	PMAP_UNLOCK();
}

#if defined(PMAP_OEA)
#ifdef PPC_OEA601
bool
pmap_extract_ioseg601(vaddr_t va, paddr_t *pap)
{
	if ((MFPVR() >> 16) != MPC601)
		return false;

	const register_t sr = iosrtable[va >> ADDR_SR_SHFT];

	if (SR601_VALID_P(sr) && SR601_PA_MATCH_P(sr, va)) {
		if (pap)
			*pap = va;
		return true;
	}
	return false;
}

static bool
pmap_extract_battable601(vaddr_t va, paddr_t *pap)
{
	const register_t batu = battable[va >> 23].batu;
	const register_t batl = battable[va >> 23].batl;

	if (BAT601_VALID_P(batl) && BAT601_VA_MATCH_P(batu, batl, va)) {
		const register_t mask =
		    (~(batl & BAT601_BSM) << 17) & ~0x1ffffL;
		if (pap)
			*pap = (batl & mask) | (va & ~mask);
		return true;
	}
	return false;
}
#endif /* PPC_OEA601 */

bool
pmap_extract_battable(vaddr_t va, paddr_t *pap)
{
#ifdef PPC_OEA601
	if ((MFPVR() >> 16) == MPC601)
		return pmap_extract_battable601(va, pap);
#endif /* PPC_OEA601 */

	if (oeacpufeat & OEACPU_NOBAT)
		return false;

	const register_t batu = battable[BAT_VA2IDX(va)].batu;

	if (BAT_VALID_P(batu, 0) && BAT_VA_MATCH_P(batu, va)) {
		const register_t batl = battable[BAT_VA2IDX(va)].batl;
		const register_t mask =
		    (~(batu & (BAT_XBL|BAT_BL)) << 15) & ~0x1ffffL;
		if (pap)
			*pap = (batl & mask) | (va & ~mask);
		return true;
	}
	return false;
}
#endif /* PMAP_OEA */

/*
 * Get the physical page address for the given pmap/virtual address.
 */
bool
pmap_extract(pmap_t pm, vaddr_t va, paddr_t *pap)
{
	struct pvo_entry *pvo;
	register_t msr;

	PMAP_LOCK();

	/*
	 * If this is the kernel pmap, check the battable and I/O
	 * segments for a hit.  This is done only for regions outside
	 * VM_MIN_KERNEL_ADDRESS-VM_MAX_KERNEL_ADDRESS.
	 *
	 * Be careful when checking VM_MAX_KERNEL_ADDRESS; you don't
	 * want to wrap around to 0.
	 */
#if !defined(PMAP_OEA64) && !defined(PMAP_OEA64_SLB)
	/*
	 * The shortcuts below are all 32-bit ones.  The 64-bit OEA has
	 * no BATs and no fixed segments, so there is nothing to look in
	 * before the HTAB; skip straight to it.
	 */
	if (pm == pmap_kernel() &&
	    (va < VM_MIN_KERNEL_ADDRESS ||
	     (KERNEL2_SR < NSEGREG - 1 && VM_MAX_KERNEL_ADDRESS <= va))) {
		KASSERT((va >> ADDR_SR_SHFT) != USER_SR);
#if defined(PMAP_OEA)
#ifdef PPC_OEA601
		if (pmap_extract_ioseg601(va, pap)) {
			PMAP_UNLOCK();
			return true;
		}
#endif /* PPC_OEA601 */
		if (pmap_extract_battable(va, pap)) {
			PMAP_UNLOCK();
			return true;
		}
		/*
		 * We still check the HTAB...
		 */
#elif defined(PMAP_OEA64_BRIDGE)
		if (va < PMAP_DIRECT_MAPPED_LEN) {
			if (pap)
				*pap = va;
			PMAP_UNLOCK();
			return true;
		}
		/*
		 * We still check the HTAB...
		 */
#endif /* PPC_OEA */
	}
#endif /* !PMAP_OEA64 */
#if defined(PMAP_OEA64)
	/* Segment 0 is entered 1:1 with no pvo, as below. */
	if (pm == pmap_kernel() && (va >> ADDR_SR_SHFT) == 0) {
		if (pap)
			*pap = va;
		PMAP_UNLOCK();
		return true;
	}
#endif
#if defined(PMAP_OEA64_SLB)
	/*
	 * pmap_setup_segment0_map() enters the direct map straight into
	 * the table, with no pvo: all of segment 0 in 4KB pages 1:1 and the
	 * rest at PMAP_DMAP_BASE in 16MB ones.  Looking for a pvo there
	 * found none, and bus_dmamap_load() of a pool page panicked in
	 * pmap_pvo_find_va().
	 */
	if (pm == pmap_kernel() &&
	    ((va >> ADDR_SR_SHFT) == 0 || pmap_dmap_large_p(va))) {
		if (pap)
			*pap = PMAP_UNMAP_POOLPAGE(va);
		PMAP_UNLOCK();
		return true;
	}
#endif
	
	msr = pmap_interrupts_off();
	pvo = pmap_pvo_find_va(pm, va & ~ADDR_POFF, NULL);
	if (pvo != NULL) {
		PMAP_PVO_CHECK(pvo);		/* sanity check */
		if (pap)
			*pap = (pvo->pvo_pte.pte_lo & PTE_RPGN)
			    | (va & ADDR_POFF);
	}
	pmap_interrupts_restore(msr);
	PMAP_UNLOCK();
	return pvo != NULL;
}

/*
 * Lower the protection on the specified range of this pmap.
 */
void
pmap_protect(pmap_t pm, vaddr_t va, vaddr_t endva, vm_prot_t prot)
{
	struct pvo_entry *pvo;
	volatile struct pte *pt;
	register_t msr;
	int pteidx;

	/*
	 * Since this routine only downgrades protection, we should
	 * always be called with at least one bit not set.
	 */
	KASSERT(prot != VM_PROT_ALL);

	/*
	 * If there is no protection, this is equivalent to
	 * remove the pmap from the pmap.
	 */
	if ((prot & VM_PROT_READ) == 0) {
		pmap_remove(pm, va, endva);
		return;
	}

	PMAP_LOCK();

	msr = pmap_interrupts_off();
	for (; va < endva; va += PAGE_SIZE) {
		pvo = pmap_pvo_find_va(pm, va, &pteidx);
		if (pvo == NULL)
			continue;
		PMAP_PVO_CHECK(pvo);		/* sanity check */

		/*
		 * Revoke executable if asked to do so.
		 */
		if ((prot & VM_PROT_EXECUTE) == 0)
			pvo_clear_exec(pvo);

#if 0
		/*
		 * If the page is already read-only, no change
		 * needs to be made.
		 */
		if ((pvo->pvo_pte.pte_lo & PTE_PP) == PTE_BR)
			continue;
#endif
		/*
		 * Grab the PTE pointer before we diddle with
		 * the cached PTE copy.
		 */
		pt = pmap_pvo_to_pte(pvo, pteidx);
		/*
		 * Change the protection of the page.
		 */
		pvo->pvo_pte.pte_lo &= ~PTE_PP;
		pvo->pvo_pte.pte_lo |=
		    pmap_prot_pp(pvo->pvo_pmap, VM_PROT_READ);
#if defined(PMAP_OEA64) || defined(PMAP_OEA64_SLB)
		/* Execute permission is the PTE's own here; see pmap_enter */
		if ((prot & VM_PROT_EXECUTE) == 0)
			pvo->pvo_pte.pte_lo |= PTE_N;
#endif

		/*
		 * If the PVO is in the page table, update
		 * that pte at well.
		 */
		if (pt != NULL) {
			pmap_pte_change(pt, &pvo->pvo_pte, pvo->pvo_vaddr);
			PVO_WHERE(pvo, PMAP_PROTECT);
			PMAPCOUNT(ptes_changed);
		}

		PMAP_PVO_CHECK(pvo);		/* sanity check */
	}
	pmap_interrupts_restore(msr);
	PMAP_UNLOCK();
}

void
pmap_unwire(pmap_t pm, vaddr_t va)
{
	struct pvo_entry *pvo;
	register_t msr;

	PMAP_LOCK();
	msr = pmap_interrupts_off();
	pvo = pmap_pvo_find_va(pm, va, NULL);
	if (pvo != NULL) {
		if (PVO_WIRED_P(pvo)) {
			pvo->pvo_vaddr &= ~PVO_WIRED;
			pm->pm_stats.wired_count--;
		}
		PMAP_PVO_CHECK(pvo);		/* sanity check */
	}
	pmap_interrupts_restore(msr);
	PMAP_UNLOCK();
}

static void
pmap_pp_protect(struct pmap_page *pp, paddr_t pa, vm_prot_t prot)
{
	struct pvo_head *pvo_head, pvol;
	struct pvo_entry *pvo, *next_pvo;
	volatile struct pte *pt;
	register_t msr;

	PMAP_LOCK();

	KASSERT(prot != VM_PROT_ALL);
	LIST_INIT(&pvol);
	msr = pmap_interrupts_off();

	/*
	 * When UVM reuses a page, it does a pmap_page_protect with
	 * VM_PROT_NONE.  At that point, we can clear the exec flag
	 * since we know the page will have different contents.
	 */
	if ((prot & VM_PROT_READ) == 0) {
		DPRINTFN(EXEC, "[pmap_page_protect: %#" _PRIxpa ": clear-exec]\n",
		    pa);
		if (pmap_pp_attr_fetch(pp) & PTE_EXEC) {
			PMAPCOUNT(exec_uncached_page_protect);
			pmap_pp_attr_clear(pp, PTE_EXEC);
		}
	}

	pvo_head = &pp->pp_pvoh;
	for (pvo = LIST_FIRST(pvo_head); pvo != NULL; pvo = next_pvo) {
		next_pvo = LIST_NEXT(pvo, pvo_vlink);
		PMAP_PVO_CHECK(pvo);		/* sanity check */

		/*
		 * Downgrading to no mapping at all, we just remove the entry.
		 */
		if ((prot & VM_PROT_READ) == 0) {
			pmap_pvo_remove(pvo, -1, &pvol);
			continue;
		} 

		/*
		 * If EXEC permission is being revoked, just clear the
		 * flag in the PVO.
		 */
		if ((prot & VM_PROT_EXECUTE) == 0)
			pvo_clear_exec(pvo);

		/*
		 * If this entry is already RO, don't diddle with the
		 * page table.
		 */
		if ((pvo->pvo_pte.pte_lo & PTE_PP) ==
		    pmap_prot_pp(pvo->pvo_pmap, VM_PROT_READ)
#if defined(PMAP_OEA64) || defined(PMAP_OEA64_SLB)
		    && ((prot & VM_PROT_EXECUTE) != 0 ||
			(pvo->pvo_pte.pte_lo & PTE_N) != 0)
#endif
		    ) {
			PMAP_PVO_CHECK(pvo);
			continue;
		}

		/*
		 * Grab the PTE before the we diddle the bits so
		 * pvo_to_pte can verify the pte contents are as
		 * expected.
		 */
		pt = pmap_pvo_to_pte(pvo, -1);
		pvo->pvo_pte.pte_lo &= ~PTE_PP;
		pvo->pvo_pte.pte_lo |=
		    pmap_prot_pp(pvo->pvo_pmap, VM_PROT_READ);
#if defined(PMAP_OEA64) || defined(PMAP_OEA64_SLB)
		/* Execute permission is the PTE's own here; see pmap_enter */
		if ((prot & VM_PROT_EXECUTE) == 0)
			pvo->pvo_pte.pte_lo |= PTE_N;
#endif
		if (pt != NULL) {
			pmap_pte_change(pt, &pvo->pvo_pte, pvo->pvo_vaddr);
			PVO_WHERE(pvo, PMAP_PAGE_PROTECT);
			PMAPCOUNT(ptes_changed);
		}
		PMAP_PVO_CHECK(pvo);		/* sanity check */
	}
	pmap_interrupts_restore(msr);
	pmap_pvo_free_list(&pvol);

	PMAP_UNLOCK();
}

/*
 * Lower the protection on the specified physical page.
 */
void
pmap_page_protect(struct vm_page *pg, vm_prot_t prot)
{
	struct vm_page_md *md = VM_PAGE_TO_MD(pg);

	pmap_pp_protect(&md->mdpg_pp, VM_PAGE_TO_PHYS(pg), prot);
}

/*
 * Lower the protection on the physical page at the specified physical
 * address, which may not be managed and so may not have a struct
 * vm_page.
 */
void
pmap_pv_protect(paddr_t pa, vm_prot_t prot)
{
	struct pmap_page *pp;

	if ((pp = pmap_pv_tracked(pa)) == NULL)
		return;
	pmap_pp_protect(pp, pa, prot);
}

/*
 * Activate the address space for the specified process.  If the process
 * is the current process, load the new MMU context.
 */
void
pmap_activate(struct lwp *l)
{
	struct pcb *pcb = lwp_getpcb(l);
	pmap_t pmap = l->l_proc->p_vmspace->vm_map.pmap;

	DPRINTFN(ACTIVATE,
	    "pmap_activate: lwp %p (curlwp %p)\n", l, curlwp);

	/*
	 * XXX Normally performed in cpu_lwp_fork().
	 */
	pcb->pcb_pm = pmap;

	/*
	* In theory, the SR registers need only be valid on return
	* to user space wait to do them there.
	*/
	if (l == curlwp) {
		/* Store pointer to new current pmap. */
		curpm = pmap;
#if defined(PMAP_OEA64_SLB)
		/*
		 * The SLB still describes the address space being left.
		 * Unlike the segment registers, which the return to user
		 * space rewrites one by one, there is nothing here to
		 * rewrite: empty it and let the segments this address
		 * space touches fault back in.
		 */
		pmap_slb_switch();
#elif defined(PMAP_OEA64)
		pmap_steg_activate(l);
#endif
	}
}

/*
 * Deactivate the specified process's address space.
 */
void
pmap_deactivate(struct lwp *l)
{
}

bool
pmap_query_bit(struct vm_page *pg, int ptebit)
{
	struct pvo_entry *pvo;
	volatile struct pte *pt;
	register_t msr;

	PMAP_LOCK();

	if (pmap_attr_fetch(pg) & ptebit) {
		PMAP_UNLOCK();
		return true;
	}

	msr = pmap_interrupts_off();
	LIST_FOREACH(pvo, vm_page_to_pvoh(pg), pvo_vlink) {
		PMAP_PVO_CHECK(pvo);		/* sanity check */
		/*
		 * See if we saved the bit off.  If so cache, it and return
		 * success.
		 */
		if (pvo->pvo_pte.pte_lo & ptebit) {
			pmap_attr_save(pg, ptebit);
			PMAP_PVO_CHECK(pvo);		/* sanity check */
			pmap_interrupts_restore(msr);
			PMAP_UNLOCK();
			return true;
		}
	}
	/*
	 * No luck, now go thru the hard part of looking at the ptes
	 * themselves.  Sync so any pending REF/CHG bits are flushed
	 * to the PTEs.
	 */
	SYNC();
	LIST_FOREACH(pvo, vm_page_to_pvoh(pg), pvo_vlink) {
		PMAP_PVO_CHECK(pvo);		/* sanity check */
		/*
		 * See if this pvo have a valid PTE.  If so, fetch the
		 * REF/CHG bits from the valid PTE.  If the appropriate
		 * ptebit is set, cache, it and return success.
		 */
		pt = pmap_pvo_to_pte(pvo, -1);
		if (pt != NULL) {
			pmap_pte_synch(pt, &pvo->pvo_pte);
			if (pvo->pvo_pte.pte_lo & ptebit) {
				pmap_attr_save(pg, ptebit);
				PMAP_PVO_CHECK(pvo);		/* sanity check */
				pmap_interrupts_restore(msr);
				PMAP_UNLOCK();
				return true;
			}
		}
	}
	pmap_interrupts_restore(msr);
	PMAP_UNLOCK();
	return false;
}

bool
pmap_clear_bit(struct vm_page *pg, int ptebit)
{
	struct pvo_head *pvoh = vm_page_to_pvoh(pg);
	struct pvo_entry *pvo;
	volatile struct pte *pt;
	register_t msr;
	int rv = 0;

	PMAP_LOCK();
	msr = pmap_interrupts_off();

	/*
	 * Fetch the cache value
	 */
	rv |= pmap_attr_fetch(pg);

	/*
	 * Clear the cached value.
	 */
	pmap_attr_clear(pg, ptebit);

	/*
	 * Sync so any pending REF/CHG bits are flushed to the PTEs (so we
	 * can reset the right ones).  Note that since the pvo entries and
	 * list heads are accessed via BAT0 and are never placed in the 
	 * page table, we don't have to worry about further accesses setting
	 * the REF/CHG bits.
	 */
	SYNC();

	/*
	 * For each pvo entry, clear pvo's ptebit.  If this pvo have a
	 * valid PTE.  If so, clear the ptebit from the valid PTE.
	 */
	LIST_FOREACH(pvo, pvoh, pvo_vlink) {
		PMAP_PVO_CHECK(pvo);		/* sanity check */
		pt = pmap_pvo_to_pte(pvo, -1);
		if (pt != NULL) {
			/*
			 * Only sync the PTE if the bit we are looking
			 * for is not already set.
			 */
			if ((pvo->pvo_pte.pte_lo & ptebit) == 0)
				pmap_pte_synch(pt, &pvo->pvo_pte);
			/*
			 * If the bit we are looking for was already set,
			 * clear that bit in the pte.
			 */
			if (pvo->pvo_pte.pte_lo & ptebit)
				pmap_pte_clear(pt, PVO_VADDR(pvo), ptebit);
		}
		rv |= pvo->pvo_pte.pte_lo & (PTE_CHG|PTE_REF);
		pvo->pvo_pte.pte_lo &= ~ptebit;
		PMAP_PVO_CHECK(pvo);		/* sanity check */
	}
	pmap_interrupts_restore(msr);

	/*
	 * If we are clearing the modify bit and this page was marked EXEC
	 * and the user of the page thinks the page was modified, then we
	 * need to clean it from the icache if it's mapped or clear the EXEC
	 * bit if it's not mapped.  The page itself might not have the CHG
	 * bit set if the modification was done via DMA to the page.
	 */
	if ((ptebit & PTE_CHG) && (rv & PTE_EXEC)) {
		if (LIST_EMPTY(pvoh)) {
			DPRINTFN(EXEC, "[pmap_clear_bit: %#" _PRIxpa ": clear-exec]\n",
			    VM_PAGE_TO_PHYS(pg));
			pmap_attr_clear(pg, PTE_EXEC);
			PMAPCOUNT(exec_uncached_clear_modify);
		} else {
			DPRINTFN(EXEC, "[pmap_clear_bit: %#" _PRIxpa ": syncicache]\n",
			    VM_PAGE_TO_PHYS(pg));
			pmap_syncicache(VM_PAGE_TO_PHYS(pg), PAGE_SIZE);
			PMAPCOUNT(exec_synced_clear_modify);
		}
	}
	PMAP_UNLOCK();
	return (rv & ptebit) != 0;
}

void
pmap_procwr(struct proc *p, vaddr_t va, size_t len)
{
	struct pvo_entry *pvo;
	size_t offset = va & ADDR_POFF;
	int s;

	PMAP_LOCK();
	s = splvm();
	while (len > 0) {
		size_t seglen = PAGE_SIZE - offset;
		if (seglen > len)
			seglen = len;
		pvo = pmap_pvo_find_va(p->p_vmspace->vm_map.pmap, va, NULL);
		if (pvo != NULL && PVO_EXECUTABLE_P(pvo)) {
			pmap_syncicache(
			    (pvo->pvo_pte.pte_lo & PTE_RPGN) | offset, seglen);
			PMAP_PVO_CHECK(pvo);
		}
		va += seglen;
		len -= seglen;
		offset = 0;
	}
	splx(s);
	PMAP_UNLOCK();
}

#if defined(DEBUG) || defined(PMAPCHECK) || defined(DDB)
void
pmap_pte_print(volatile struct pte *pt)
{
	printf("PTE %p: ", pt);

#if defined(PMAP_OEA)
	/* High word: */
	printf("%#" _PRIxpte ": [", pt->pte_hi);
#else
	printf("%#" _PRIxpte ": [", pt->pte_hi);
#endif /* PMAP_OEA */

	printf("%c ", (pt->pte_hi & PTE_VALID) ? 'v' : 'i');
	printf("%c ", (pt->pte_hi & PTE_HID) ? 'h' : '-');

	printf("%#" _PRIxpte " %#" _PRIxpte "",
	    (pt->pte_hi &~ PTE_VALID)>>PTE_VSID_SHFT,
	    pt->pte_hi & PTE_API);
#if defined(PMAP_OEA) || defined(PMAP_OEA64_BRIDGE)
	printf(" (va %#" _PRIxva ")] ", pmap_pte_to_va(pt));
#else
	printf(" (va %#" _PRIxva ")] ", pmap_pte_to_va(pt));
#endif /* PMAP_OEA */

	/* Low word: */
#if defined (PMAP_OEA)
	printf(" %#" _PRIxpte ": [", pt->pte_lo);
	printf("%#" _PRIxpte "... ", pt->pte_lo >> 12);
#else
	printf(" %#" _PRIxpte ": [", pt->pte_lo);
	printf("%#" _PRIxpte "... ", pt->pte_lo >> 12);
#endif
	printf("%c ", (pt->pte_lo & PTE_REF) ? 'r' : 'u');
	printf("%c ", (pt->pte_lo & PTE_CHG) ? 'c' : 'n');
	printf("%c", (pt->pte_lo & PTE_W) ? 'w' : '.');
	printf("%c", (pt->pte_lo & PTE_I) ? 'i' : '.');
	printf("%c", (pt->pte_lo & PTE_M) ? 'm' : '.');
	printf("%c ", (pt->pte_lo & PTE_G) ? 'g' : '.');
	switch (pt->pte_lo & PTE_PP) {
	case PTE_BR: printf("br]\n"); break;
	case PTE_BW: printf("bw]\n"); break;
	case PTE_SO: printf("so]\n"); break;
	case PTE_SW: printf("sw]\n"); break;
	}
}
#endif

#if defined(DDB)
void
pmap_pteg_check(void)
{
	volatile struct pte *pt;
	int i;
	int ptegidx;
	u_int p_valid = 0;
	u_int s_valid = 0;
	u_int invalid = 0;

	for (ptegidx = 0; ptegidx < pmap_pteg_cnt; ptegidx++) {
		for (pt = pmap_pteg_table[ptegidx].pt, i = 8; --i >= 0; pt++) {
			if (pt->pte_hi & PTE_VALID) {
				if (pt->pte_hi & PTE_HID)
					s_valid++;
				else
				{
					p_valid++;
				}
			} else
				invalid++;
		}
	}
	printf("pteg_check: v(p) %#x (%d), v(s) %#x (%d), i %#x (%d)\n",
		p_valid, p_valid, s_valid, s_valid,
		invalid, invalid);
}

void
pmap_print_mmuregs(void)
{
#if defined (PMAP_OEA) || defined (PMAP_OEA64_BRIDGE)
	u_int cpuvers;
#endif
#if !defined(PMAP_OEA64) && !defined(PMAP_OEA64_SLB)
	int i;
	vaddr_t addr;
	register_t soft_sr[16];
#endif
#if defined (PMAP_OEA) || defined (PMAP_OEA64_BRIDGE)
	struct bat soft_ibat[4];
	struct bat soft_dbat[4];
#endif
	paddr_t sdr1;
	
#if defined (PMAP_OEA) || defined (PMAP_OEA64_BRIDGE)
	cpuvers = MFPVR() >> 16;
#endif
	__asm volatile ("mfsdr1 %0" : "=r"(sdr1));
#if !defined(PMAP_OEA64) && !defined(PMAP_OEA64_SLB)
	addr = 0;
	for (i = 0; i < 16; i++) {
		soft_sr[i] = MFSRIN(addr);
		addr += (1 << ADDR_SR_SHFT);
	}
#endif

#if defined (PMAP_OEA) || defined (PMAP_OEA64_BRIDGE)
	/* read iBAT (601: uBAT) registers */
	__asm volatile ("mfibatu %0,0" : "=r"(soft_ibat[0].batu));
	__asm volatile ("mfibatl %0,0" : "=r"(soft_ibat[0].batl));
	__asm volatile ("mfibatu %0,1" : "=r"(soft_ibat[1].batu));
	__asm volatile ("mfibatl %0,1" : "=r"(soft_ibat[1].batl));
	__asm volatile ("mfibatu %0,2" : "=r"(soft_ibat[2].batu));
	__asm volatile ("mfibatl %0,2" : "=r"(soft_ibat[2].batl));
	__asm volatile ("mfibatu %0,3" : "=r"(soft_ibat[3].batu));
	__asm volatile ("mfibatl %0,3" : "=r"(soft_ibat[3].batl));


	if (cpuvers != MPC601) {
		/* read dBAT registers */
		__asm volatile ("mfdbatu %0,0" : "=r"(soft_dbat[0].batu));
		__asm volatile ("mfdbatl %0,0" : "=r"(soft_dbat[0].batl));
		__asm volatile ("mfdbatu %0,1" : "=r"(soft_dbat[1].batu));
		__asm volatile ("mfdbatl %0,1" : "=r"(soft_dbat[1].batl));
		__asm volatile ("mfdbatu %0,2" : "=r"(soft_dbat[2].batu));
		__asm volatile ("mfdbatl %0,2" : "=r"(soft_dbat[2].batl));
		__asm volatile ("mfdbatu %0,3" : "=r"(soft_dbat[3].batu));
		__asm volatile ("mfdbatl %0,3" : "=r"(soft_dbat[3].batl));
	}
#endif

	printf("SDR1:\t%#" _PRIxpa "\n", sdr1);
#if !defined(PMAP_OEA64) && !defined(PMAP_OEA64_SLB)
	printf("SR[]:\t");
	for (i = 0; i < 4; i++)
		printf("0x%08lx,   ", soft_sr[i]);
	printf("\n\t");
	for ( ; i < 8; i++)
		printf("0x%08lx,   ", soft_sr[i]);
	printf("\n\t");
	for ( ; i < 12; i++)
		printf("0x%08lx,   ", soft_sr[i]);
	printf("\n\t");
	for ( ; i < 16; i++)
		printf("0x%08lx,   ", soft_sr[i]);
	printf("\n");
#endif

#if defined(PMAP_OEA) || defined(PMAP_OEA64_BRIDGE)
	printf("%cBAT[]:\t", cpuvers == MPC601 ? 'u' : 'i');
	for (i = 0; i < 4; i++) {
		printf("0x%08lx 0x%08lx, ",
			soft_ibat[i].batu, soft_ibat[i].batl);
		if (i == 1)
			printf("\n\t");
	}
	if (cpuvers != MPC601) {
		printf("\ndBAT[]:\t");
		for (i = 0; i < 4; i++) {
			printf("0x%08lx 0x%08lx, ",
				soft_dbat[i].batu, soft_dbat[i].batl);
			if (i == 1)
				printf("\n\t");
		}
	}
	printf("\n");
#endif /* PMAP_OEA... */
}

void
pmap_print_pte(pmap_t pm, vaddr_t va)
{
	struct pvo_entry *pvo;
	volatile struct pte *pt;
	int pteidx;

	pvo = pmap_pvo_find_va(pm, va, &pteidx);
	if (pvo != NULL) {
		pt = pmap_pvo_to_pte(pvo, pteidx);
		if (pt != NULL) {
			printf("VA %#" _PRIxva " -> %p -> %s %#" _PRIxpte ", %#" _PRIxpte "\n",
				va, pt,
				pt->pte_hi & PTE_HID ? "(sec)" : "(pri)",
				pt->pte_hi, pt->pte_lo);
		} else {
			printf("No valid PTE found\n");
		}
	} else {
		printf("Address not in pmap\n");
	}
}

void
pmap_pteg_dist(void)
{
	struct pvo_entry *pvo;
	int ptegidx;
	int depth;
	int max_depth = 0;
	unsigned int depths[64];

	memset(depths, 0, sizeof(depths));
	for (ptegidx = 0; ptegidx < pmap_pteg_cnt; ptegidx++) {
		depth = 0;
		TAILQ_FOREACH(pvo, &pmap_pvo_table[ptegidx], pvo_olink) {
			depth++;
		}
		if (depth > max_depth)
			max_depth = depth;
		if (depth > 63)
			depth = 63;
		depths[depth]++;
	}

	for (depth = 0; depth < 64; depth++) {
		printf("  [%2d]: %8u", depth, depths[depth]);
		if ((depth & 3) == 3)
			printf("\n");
		if (depth == max_depth)
			break;
	}
	if ((depth & 3) != 3)
		printf("\n");
	printf("Max depth found was %d\n", max_depth);
}
#endif /* DEBUG */

#if defined(PMAPCHECK) || defined(DEBUG)
void
pmap_pvo_verify(void)
{
	int ptegidx;
	int s;

	s = splvm();
	for (ptegidx = 0; ptegidx < pmap_pteg_cnt; ptegidx++) {
		struct pvo_entry *pvo;
		TAILQ_FOREACH(pvo, &pmap_pvo_table[ptegidx], pvo_olink) {
			if ((uintptr_t) pvo >= PMAP_DIRECT_MAPPED_LEN)
				panic("pmap_pvo_verify: invalid pvo %p "
				    "on list %#x", pvo, ptegidx);
			pmap_pvo_check(pvo);
		}
	}
	splx(s);
}
#endif /* PMAPCHECK */

/*
 * Queue for unmanaged pages, used before uvm.page_init_done.
 * Reuse when pool shortage; see pmap_pool_alloc() below.
 */
struct pup {
	SIMPLEQ_ENTRY(pup) pup_link;
};
SIMPLEQ_HEAD(pup_head, pup);
static struct pup_head pup_head = SIMPLEQ_HEAD_INITIALIZER(pup_head);

static struct pup *
pmap_alloc_unmanaged(void)
{
	struct pup *pup;
	register_t msr;

	PMAP_LOCK();
	msr = pmap_interrupts_off();
	pup = SIMPLEQ_FIRST(&pup_head);
	if (pup != NULL)
		SIMPLEQ_REMOVE_HEAD(&pup_head, pup_link);
	pmap_interrupts_restore(msr);
	PMAP_UNLOCK();
	return pup;
}

static void
pmap_free_unmanaged(struct pup *pup)
{
	register_t msr;

	PMAP_LOCK();
	msr = pmap_interrupts_off();
	SIMPLEQ_INSERT_HEAD(&pup_head, pup, pup_link);
	pmap_interrupts_restore(msr);
	PMAP_UNLOCK();
}

void *
pmap_pool_alloc(struct pool *pp, int flags)
{
	uint64_t ticket;
	struct vm_page *pg;
	paddr_t pa;

	if (__predict_false(!uvm.page_init_done))
		return (void *)uvm_pageboot_alloc(PAGE_SIZE);

 retry:
	ticket = uvm_wait_prepare();
	pg = uvm_pagealloc_strat(NULL /*obj*/, 0 /*off*/, NULL /*anon*/,
	    UVM_PGA_USERESERVE /*flags*/, UVM_PGA_STRAT_ONLY /*strat*/,
	    VM_FREELIST_DIRECT_MAPPED /*free_list*/);
	if (__predict_false(pg == NULL)) {
		void *va = pmap_alloc_unmanaged();
		if (va != NULL)
			return va;

		if ((flags & PR_WAITOK) == 0)
			return NULL;
		uvm_wait("plpg", ticket);
		goto retry;
	}
	KDASSERT(VM_PAGE_TO_PHYS(pg) == (uintptr_t)VM_PAGE_TO_PHYS(pg));
	pa = VM_PAGE_TO_PHYS(pg);
	return (void *)(uintptr_t)pa;
}

void
pmap_pool_free(struct pool *pp, void *va)
{
	struct vm_page *pg;

	pg = PHYS_TO_VM_PAGE((paddr_t)va);
	if (__predict_false(pg == NULL)) {
		pmap_free_unmanaged(va);
		return;
	}
	uvm_pagefree(pg);
}

/*
 * This routine in bootstraping to steal to-be-managed memory (which will
 * then be unmanaged).  We use it to grab from the first PMAP_DIRECT_MAPPED_LEN
 * for our pmap needs and above it for other stuff.
 */
vaddr_t
pmap_steal_memory(vsize_t vsize, vaddr_t *vstartp, vaddr_t *vendp)
{
	vsize_t size;
	vaddr_t va;
	paddr_t start, end, pa = 0;
	int npgs, freelist;
	uvm_physseg_t bank;

	if (uvm.page_init_done == true)
		panic("pmap_steal_memory: called _after_ bootstrap");

	*vstartp = VM_MIN_KERNEL_ADDRESS;
	*vendp = VM_MAX_KERNEL_ADDRESS;

	size = round_page(vsize);
	npgs = atop(size);

	/*
	 * PA 0 will never be among those given to UVM so we can use it
	 * to indicate we couldn't steal any memory.
	 */

	for (bank = uvm_physseg_get_first();
	     uvm_physseg_valid_p(bank);
	     bank = uvm_physseg_get_next(bank)) {

		freelist = uvm_physseg_get_free_list(bank);
		start = uvm_physseg_get_start(bank);
		end = uvm_physseg_get_end(bank);
		
		if (freelist == VM_FREELIST_DIRECT_MAPPED &&
		    (end - start) >= npgs) {
			pa = ptoa(start);
			break;
		}
	}

#if defined(PMAP_OEA64_SLB)
	/*
	 * Too big for segment 0: anywhere, through the DMAP.  What is
	 * stolen here is only ever reached with translation on.
	 */
	for (bank = uvm_physseg_get_first();
	     pa == 0 && uvm_physseg_valid_p(bank);
	     bank = uvm_physseg_get_next(bank)) {
		start = uvm_physseg_get_start(bank);
		end = uvm_physseg_get_end(bank);
		if ((end - start) >= npgs)
			pa = ptoa(start);
	}
#endif

	if (pa == 0)
		panic("pmap_steal_memory: no appropriate memory to steal!");

	uvm_physseg_unplug(start, npgs);

#if defined(PMAP_OEA64_SLB)
	va = PMAP_MAP_POOLPAGE(pa);
#else
	va = (vaddr_t) pa;
#endif
	memset((void *) va, 0, size);
	pmap_pages_stolen += npgs;
#ifdef DEBUG
	if (pmapdebug && npgs > 1) {
		u_int cnt = 0;
	for (bank = uvm_physseg_get_first();
	     uvm_physseg_valid_p(bank);
	     bank = uvm_physseg_get_next(bank)) {
		cnt += uvm_physseg_get_avail_end(bank) - uvm_physseg_get_avail_start(bank);
		}
		printf("pmap_steal_memory: stole %u (total %u) pages (%u left)\n",
		    npgs, pmap_pages_stolen, cnt);
	}
#endif

	return va;
}

/*
 * Find a chunk of memory with right size and alignment.
 */
paddr_t
pmap_boot_find_memory(psize_t size, psize_t alignment, int at_end)
{
	struct mem_region *mp;
	paddr_t s, e;
	int i, j;

	size = round_page(size);

	DPRINTFN(BOOT,
	    "pmap_boot_find_memory: size=%#" _PRIxpa ", alignment=%#" _PRIxpa ", at_end=%d",
	    size, alignment, at_end);

	if (alignment < PAGE_SIZE || (alignment & (alignment-1)) != 0)
		panic("pmap_boot_find_memory: invalid alignment %#" _PRIxpa,
		    alignment);

	if (at_end) {
		if (alignment != PAGE_SIZE)
			panic("pmap_boot_find_memory: invalid ending "
			    "alignment %#" _PRIxpa, alignment);
		
		for (mp = &avail[avail_cnt-1]; mp >= avail; mp--) {
			s = mp->start + mp->size - size;
			if (s >= mp->start && mp->size >= size) {
				DPRINTFN(BOOT, ": %#" _PRIxpa "\n", s);
				DPRINTFN(BOOT,
				    "pmap_boot_find_memory: b-avail[%d] start "
				    "%#" _PRIxpa " size %#" _PRIxpa "\n", mp - avail,
				     mp->start, mp->size);
				mp->size -= size;
				DPRINTFN(BOOT,
				    "pmap_boot_find_memory: a-avail[%d] start "
				    "%#" _PRIxpa " size %#" _PRIxpa "\n", mp - avail,
				     mp->start, mp->size);
				return s;
			}
		}
		panic("pmap_boot_find_memory: no available memory");
	}
			
	for (mp = avail, i = 0; i < avail_cnt; i++, mp++) {
		s = (mp->start + alignment - 1) & ~(alignment-1);
		e = s + size;

		/*
		 * Is the calculated region entirely within the region?
		 */
		if (s < mp->start || e > mp->start + mp->size)
			continue;
#if defined(PMAP_OEA64_SLB)
		if (pmap_boot_rma_end != 0 && e > pmap_boot_rma_end)
			continue;
#endif

		DPRINTFN(BOOT, ": %#" _PRIxpa "\n", s);
		if (s == mp->start) {
			/*
			 * If the block starts at the beginning of region,
			 * adjust the size & start. (the region may now be
			 * zero in length)
			 */
			DPRINTFN(BOOT,
			    "pmap_boot_find_memory: b-avail[%d] start "
			    "%#" _PRIxpa " size %#" _PRIxpa "\n", i, mp->start, mp->size);
			mp->start += size;
			mp->size -= size;
			DPRINTFN(BOOT,
			    "pmap_boot_find_memory: a-avail[%d] start "
			    "%#" _PRIxpa " size %#" _PRIxpa "\n", i, mp->start, mp->size);
		} else if (e == mp->start + mp->size) {
			/*
			 * If the block starts at the beginning of region,
			 * adjust only the size.
			 */
			DPRINTFN(BOOT,
			    "pmap_boot_find_memory: b-avail[%d] start "
			    "%#" _PRIxpa " size %#" _PRIxpa "\n", i, mp->start, mp->size);
			mp->size -= size;
			DPRINTFN(BOOT,
			    "pmap_boot_find_memory: a-avail[%d] start "
			    "%#" _PRIxpa " size %#" _PRIxpa "\n", i, mp->start, mp->size);
		} else {
			/*
			 * Block is in the middle of the region, so we
			 * have to split it in two.
			 */
			for (j = avail_cnt; j > i + 1; j--) {
				avail[j] = avail[j-1];
			}
			DPRINTFN(BOOT,
			    "pmap_boot_find_memory: b-avail[%d] start "
			    "%#" _PRIxpa " size %#" _PRIxpa "\n", i, mp->start, mp->size);
			mp[1].start = e;
			mp[1].size = mp[0].start + mp[0].size - e;
			mp[0].size = s - mp[0].start;
			avail_cnt++;
			for (; i < avail_cnt; i++) {
				DPRINTFN(BOOT,
				    "pmap_boot_find_memory: a-avail[%d] "
				    "start %#" _PRIxpa " size %#" _PRIxpa "\n", i,
				     avail[i].start, avail[i].size);
			}
		}
		KASSERT(s == (uintptr_t) s);
		return s;
	}
	panic("pmap_boot_find_memory: not enough memory for "
	    "%#" _PRIxpa "/%#" _PRIxpa " allocation?", size, alignment);
}

#if defined(PMAP_OEA64_SLB)
/*
 * What this processor's HID registers must say for a 16MB page to be
 * taken as L=1, LP=0.  HID4 and the others are per core; a processor
 * started later has its own, so cpu_hatch() calls this as well.
 */
void
pmap_slb_cpu_hid(void)
{
	/*
	 * Cell takes L=1, LP=0 as 16MB only while HID6[LB] 0:1 are 00
	 * (Programming Handbook v1.11, Table 4-3).  That is their value
	 * after power-on reset (Cell BE Registers v1.51, 12.1.18), but
	 * HID6 is the hypervisor's to set and firmware may have.  It is
	 * not put right here: the sequence for changing LB (Handbook
	 * 4.2.6.6) needs an slbia issued on thread 1 as well, and only
	 * thread 0 is running.  In a partition HID6 is out of reach, and
	 * "ibm,segment-page-sizes" has been checked instead.
	 */
	if ((mfpvr() >> 16) == IBMCELL && !PMAP_PAPR_P()) {
		register_t hid6;

		__asm volatile("mfspr %0,1017" : "=r"(hid6));	/* HID6 */
		if ((hid6 & (__BIT(63 - 16) | __BIT(63 - 17))) != 0)
			panic("pmap: HID6 %#lx makes L=1, LP=0 other than"
			    " 16MB", (unsigned long)hid6);
	}

	/*
	 * The 970FX and 970MP force the L bit an SLB entry takes to zero
	 * while HID4[61], lg_pg_dis, is set (970FX User's Manual v1.7,
	 * Table 2-9).  After a POR every HID register is zero, which is
	 * also the preferred state (2.1.3.2; for the 970MP, Power On Reset
	 * application note v1.0, Table 1-10), but the mode ring and the
	 * firmware can change it.  Clear the bit with the sequence Table
	 * 2-5 note 3 gives for HID4; no SLB entry with L exists yet.  In a
	 * partition "ibm,segment-page-sizes" has been checked instead.
	 */
	if (((mfpvr() >> 16) == IBM970FX || (mfpvr() >> 16) == IBM970MP) &&
	    !PMAP_PAPR_P()) {
		register_t hid4;

		__asm volatile("mfspr %0,%1" : "=r"(hid4) : "K"(SPR_HID4));
		if (hid4 & __BIT(63 - 61)) {
			hid4 &= ~__BIT(63 - 61);
			__asm volatile("sync; mtspr %1,%0; isync"
			    :: "r"(hid4), "K"(SPR_HID4) : "memory");
		}
	}
}
#endif /* PMAP_OEA64_SLB */

/*
 * With no BATs, the first segment has to be mapped 1:1 in the page
 * table instead.  The bridge needed this and so do both 64-bit
 * generations: the kernel is inside that segment, so nothing it fetches
 * translates until these entries exist.  The segment table generation
 * gets the 4KB part only; the 620 has no large pages.
 */
#if defined(PMAP_OEA64_BRIDGE) || defined(PMAP_OEA64) || \
    defined(PMAP_OEA64_SLB)
int
pmap_setup_segment0_map(int use_large_pages, ...)
{
    vaddr_t va, va_end;

    register_t pte_lo = 0x0;
    int ptegidx = 0;
    struct pte pte;
    va_list ap;

    /* Coherent + Supervisor RW, no user access */
    pte_lo = PTE_M;

    /* XXXSL
     * Map in 1st segment 1:1, we'll be careful not to spill kernel entries later,
     * these have to take priority.
     */
    for (va = 0x0; va < SEGMENT_LENGTH; va += 0x1000) {
        ptegidx = va_to_pteg(pmap_kernel(), va);
        pmap_pte_create(&pte, pmap_kernel(), va, va | pte_lo);
        (void)pmap_pte_insert(ptegidx, &pte);
    }

#if defined(PMAP_OEA64_SLB)
    /*
     * Everything above that segment is mapped at PMAP_DMAP_BASE (see
     * <powerpc/oea/pmap.h> for why not 1:1), for pool pages and for what
     * the loader put wherever Open Firmware gave it room -- the symbol
     * table among them.
     * One segment of 4KB entries is 65536 PTEs; doing the same to a
     * gigabyte would be a quarter of a million more, and to the 4TB the
     * 970FX can address, unthinkable.  So these use the 16MB pages the
     * SLB's L bit selects: 64 entries per gigabyte.
     *
     * Segment 0 stays as it is above.  The size belongs to the segment,
     * not the page, so a segment cannot hold both, and the kernel is
     * already running out of that one on 4KB entries.
     */
    {
	paddr_t top = 0;
	u_int i;

	for (i = 0; i < mem_cnt; i++)
		if (mem[i].start + mem[i].size > top)
			top = mem[i].start + mem[i].size;
	top &= ~((paddr_t)(1UL << ADDR_LPIDX_SHFT) - 1);

	/*
	 * PMAP_DIRECT_MAPPED_LEN is the architecture's 62 bits; an
	 * implementation with only m of them requires RPN bits 0:61-m of
	 * every PTE to be zero (Book III 2.01, 4.5.1).  The processors
	 * given OEACPU_SLB have m = 42 (970FX User's Manual v1.7, Table
	 * 5-1; 970MP User's Manual v2.3, 5.1), so nothing is mapped at or
	 * past 2^42 whatever the firmware's memory list says.
	 */
	pmap_slb_cpu_hid();

	if (top > pmap_slb_real_limit()) {
		printf("pmap: memory from %#lx up is not direct-mapped\n",
		    (unsigned long)pmap_slb_real_limit());
		top = pmap_slb_real_limit();
	}
	/* The DMAP must end below the copy window and the kernel's space */
	if (top > (vaddr_t)USER_ADDR - PMAP_DMAP_BASE) {
		printf("pmap: memory from %#lx up is not direct-mapped\n",
		    (unsigned long)((vaddr_t)USER_ADDR - PMAP_DMAP_BASE));
		top = (vaddr_t)USER_ADDR - PMAP_DMAP_BASE;
	}

	for (va = SEGMENT_LENGTH; va < top; va += 1UL << ADDR_LPIDX_SHFT) {
		ptegidx = va_to_pteg_large(pmap_kernel(), PMAP_DMAP_BASE + va);
		pmap_pte_create_large(&pte, pmap_kernel(),
		    PMAP_DMAP_BASE + va, va | pte_lo);
		(void)pmap_pte_insert(ptegidx, &pte);
	}

	/*
	 * Only now may an SLB entry for these say L.  Set it earlier and
	 * an entry claims a page size the table has no entries for.
	 */
	if (top > SEGMENT_LENGTH)
		pmap_dmap_end = top;
    }
#endif /* PMAP_OEA64_SLB */

    va_start(ap, use_large_pages);
    while (1) {
        paddr_t pa;
        size_t size;

        va = va_arg(ap, vaddr_t);

        if (va == 0)
            break;

        pa = va_arg(ap, paddr_t);
        size = va_arg(ap, size_t);

        for (va_end = va + size; va < va_end; va += 0x1000, pa += 0x1000) {
#if 0
	    printf("%s: Inserting: va: %#" _PRIxva ", pa: %#" _PRIxpa "\n", __func__,  va, pa);
#endif
            ptegidx = va_to_pteg(pmap_kernel(), va);
            pmap_pte_create(&pte, pmap_kernel(), va, pa | pte_lo);
            (void)pmap_pte_insert(ptegidx, &pte);
        }
    }
    va_end(ap);

    TLBSYNC();
    SYNC();
    return (0);
}
#endif /* PMAP_OEA64_BRIDGE || PMAP_OEA64_SLB */

/*
 * Set up the bottom level of the data structures necessary for the kernel
 * to manage memory.  MMU hardware is programmed in pmap_bootstrap2().
 */
void
pmap_bootstrap1(paddr_t kernelstart, paddr_t kernelend)
{
	struct mem_region *mp, tmp;
	paddr_t s, e;
	psize_t size;
	int i, j;

	/*
	 * Get memory.
	 */
	mem_regions(&mem, &avail);
#if defined(DEBUG)
	if (pmapdebug & PMAPDEBUG_BOOT) {
		printf("pmap_bootstrap: memory configuration:\n");
		for (mp = mem; mp->size; mp++) {
			printf("pmap_bootstrap: mem start %#" _PRIxpa " size %#" _PRIxpa "\n",
				mp->start, mp->size);
		}
		for (mp = avail; mp->size; mp++) {
			printf("pmap_bootstrap: avail start %#" _PRIxpa " size %#" _PRIxpa "\n",
				mp->start, mp->size);
		}
	}
#endif

	/*
	 * Find out how much physical memory we have and in how many chunks.
	 */
	for (mem_cnt = 0, mp = mem; mp->size; mp++) {
		if (mp->start >= pmap_memlimit)
			continue;
		if (mp->start + mp->size > pmap_memlimit) {
			size = pmap_memlimit - mp->start;
			physmem += btoc(size);
		} else {
			physmem += btoc(mp->size);
		}
		mem_cnt++;
	}

	/*
	 * Count the number of available entries.
	 */
	for (avail_cnt = 0, mp = avail; mp->size; mp++)
		avail_cnt++;

	/*
	 * Page align all regions.
	 */
	kernelstart = trunc_page(kernelstart);
	kernelend = round_page(kernelend);
#if defined(PMAP_OEA64)
	/*
	 * Where the bolted segments start from; pmap_bootstrap2() raises
	 * this to cover the tables once it has taken the memory for them.
	 */
	pmap_steg_bolted = kernelend;
#endif
	for (mp = avail, i = 0; i < avail_cnt; i++, mp++) {
		s = round_page(mp->start);
		mp->size -= (s - mp->start);
		mp->size = trunc_page(mp->size);
		mp->start = s;
		e = mp->start + mp->size;

		DPRINTFN(BOOT,
		    "pmap_bootstrap: b-avail[%d] start %#" _PRIxpa " size %#" _PRIxpa "\n",
		    i, mp->start, mp->size);

		/*
		 * Don't allow the end to run beyond our artificial limit
		 */
		if (e > pmap_memlimit)
			e = pmap_memlimit;

		/*
		 * Is this region empty or strange?  skip it.
		 */
		if (e <= s) {
			mp->start = 0;
			mp->size = 0;
			continue;
		}

		/*
		 * Does this overlap the beginning of kernel?
		 *   Does extend past the end of the kernel?
		 */
		else if (s < kernelstart && e > kernelstart) {
			if (e > kernelend) {
				avail[avail_cnt].start = kernelend;
				avail[avail_cnt].size = e - kernelend;
				avail_cnt++;
			}
			mp->size = kernelstart - s;
		}
		/*
		 * Check whether this region overlaps the end of the kernel.
		 */
		else if (s < kernelend && e > kernelend) {
			mp->start = kernelend;
			mp->size = e - kernelend;
		}
		/*
		 * Look whether this regions is completely inside the kernel.
		 * Nuke it if it does.
		 */
		else if (s >= kernelstart && e <= kernelend) {
			mp->start = 0;
			mp->size = 0;
		}
		/*
		 * If the user imposed a memory limit, enforce it.
		 */
		else if (s >= pmap_memlimit) {
			mp->start = -PAGE_SIZE;	/* let's know why */
			mp->size = 0;
		}
		else {
			mp->start = s;
			mp->size = e - s;
		}
		DPRINTFN(BOOT,
		    "pmap_bootstrap: a-avail[%d] start %#" _PRIxpa " size %#" _PRIxpa "\n",
		    i, mp->start, mp->size);
	}

	/*
	 * Move (and uncount) all the null return to the end.
	 */
	for (mp = avail, i = 0; i < avail_cnt; i++, mp++) {
		if (mp->size == 0) {
			tmp = avail[i];
			avail[i] = avail[--avail_cnt];
			avail[avail_cnt] = avail[i];
		}
	}

	/*
	 * (Bubble)sort them into ascending order.
	 */
	for (i = 0; i < avail_cnt; i++) {
		for (j = i + 1; j < avail_cnt; j++) {
			if (avail[i].start > avail[j].start) {
				tmp = avail[i];
				avail[i] = avail[j];
				avail[j] = tmp;
			}
		}
	}

	/*
	 * Make sure they don't overlap.
	 */
	for (mp = avail, i = 0; i < avail_cnt - 1; i++, mp++) {
		if (mp[0].start + mp[0].size > mp[1].start) {
			mp[0].size = mp[1].start - mp[0].start;
		}
		DPRINTFN(BOOT,
		    "pmap_bootstrap: avail[%d] start %#" _PRIxpa " size %#" _PRIxpa "\n",
		    i, mp->start, mp->size);
	}
	DPRINTFN(BOOT,
	    "pmap_bootstrap: avail[%d] start %#" _PRIxpa " size %#" _PRIxpa "\n",
	    i, mp->start, mp->size);

#if defined(PMAP_OEA64_SLB)
	if (PMAP_PAPR_P()) {
		pmap_boot_rma_end = pmap_papr_rma_end();
		pmap_pteg_cnt = ((paddr_t)1 << pmap_pft_shift) /
		    sizeof(struct pteg);
	} else
#endif
	{
#ifdef	PTEGCOUNT
	pmap_pteg_cnt = PTEGCOUNT;
#else /* PTEGCOUNT */

	pmap_pteg_cnt = 0x1000;
	
	while (pmap_pteg_cnt < physmem)
		pmap_pteg_cnt <<= 1;

	pmap_pteg_cnt >>= 1;
#endif /* PTEGCOUNT */
	}

#ifdef DEBUG
	DPRINTFN(BOOT, "pmap_pteg_cnt: 0x%x\n", pmap_pteg_cnt);
#endif

	/*
	 * Find suitably aligned memory for PTEG hash table.
	 */
	size = pmap_pteg_cnt * sizeof(struct pteg);
	pmap_pteg_table = (void *)(uintptr_t) pmap_boot_find_memory(size, size, 0);

#ifdef DEBUG
	DPRINTFN(BOOT,
		"PTEG cnt: 0x%x HTAB size: 0x%08x bytes, address: %p\n", pmap_pteg_cnt, (unsigned int)size, pmap_pteg_table);
#endif


#if defined(DIAGNOSTIC) || defined(DEBUG) || defined(PMAPCHECK)
	if ( (uintptr_t) pmap_pteg_table + size > PMAP_DIRECT_MAPPED_LEN)
		panic("pmap_bootstrap: pmap_pteg_table end (%p + %#" _PRIxpa ") > PMAP_DIRECT_MAPPED_LEN",
		    pmap_pteg_table, size);
#endif

	memset(__UNVOLATILE(pmap_pteg_table), 0,
		pmap_pteg_cnt * sizeof(struct pteg));
	pmap_pteg_mask = pmap_pteg_cnt - 1;

#if defined(PMAP_OEA64_SLB)
	/*
	 * The copy starts empty, so the real table has to be made so too,
	 * but for the platform's bolted entries, which are copied instead.
	 * LoPAPR does not otherwise say what a client program finds in it.
	 */
	if (PMAP_PAPR_P()) {
		register_t out[8], old[8], ptex;
		long rv;
		int slot;

		for (ptex = 0; ptex < (register_t)pmap_pteg_cnt * 8;
		    ptex += 4) {
			rv = pmap_hcall(H_READ, H_READ_4, ptex, 0, 0, out);
			if (rv != H_SUCCESS)
				panic("pmap_bootstrap: H_READ %#lx: %ld",
				    (u_long)ptex, rv);
			for (slot = 0; slot < 4; slot++) {
				if ((out[slot * 2] & PTE_VALID) == 0)
					continue;
				if (out[slot * 2] & PTE_PAPR_BOLTED) {
					/* keep it, and keep it in the copy */
					volatile struct pte *pt =
					    &pmap_pteg_table[(ptex + slot) >> 3]
					    .pt[(ptex + slot) & 7];
					pt->pte_hi = out[slot * 2];
					pt->pte_lo = out[slot * 2 + 1];
					continue;
				}
				rv = pmap_hcall(H_REMOVE, 0, ptex + slot, 0, 0,
				    old);
				if (rv != H_SUCCESS)
					panic("pmap_bootstrap: H_REMOVE"
					    " %#lx: %ld", (u_long)(ptex + slot),
					    rv);
			}
		}
	}
#endif

	/*
	 * We cannot do pmap_steal_memory here since UVM hasn't been loaded
	 * with pages.  So we just steal them before giving them to UVM.
	 */
	size = sizeof(pmap_pvo_table[0]) * pmap_pteg_cnt;
	pmap_pvo_table = (void *)(uintptr_t) pmap_boot_find_memory(size, PAGE_SIZE, 0);
#if defined(DIAGNOSTIC) || defined(DEBUG) || defined(PMAPCHECK)
	if ( (uintptr_t) pmap_pvo_table + size > PMAP_DIRECT_MAPPED_LEN)
		panic("pmap_bootstrap: pmap_pvo_table end (%p + %#" _PRIxpa ") > PMAP_DIRECT_MAPPED_LEN",
		    pmap_pvo_table, size);
#endif

	for (i = 0; i < pmap_pteg_cnt; i++)
		TAILQ_INIT(&pmap_pvo_table[i]);

#ifndef MSGBUFADDR
	/*
	 * Allocate msgbuf in high memory.
	 */
	msgbuf_paddr = pmap_boot_find_memory(MSGBUFSIZE, PAGE_SIZE, 1);
#endif

	for (mp = avail, i = 0; i < avail_cnt; mp++, i++) {
		paddr_t pfstart = atop(mp->start);
		paddr_t pfend = atop(mp->start + mp->size);
		if (mp->size == 0)
			continue;
		if (mp->start + mp->size <= PMAP_DIRECT_MAPPED_LEN) {
			uvm_page_physload(pfstart, pfend, pfstart, pfend,
				VM_FREELIST_DIRECT_MAPPED);
		} else if (mp->start >= PMAP_DIRECT_MAPPED_LEN) {
			uvm_page_physload(pfstart, pfend, pfstart, pfend,
				VM_FREELIST_DEFAULT);
		} else {
			pfend = atop(PMAP_DIRECT_MAPPED_LEN);
			uvm_page_physload(pfstart, pfend, pfstart, pfend,
				VM_FREELIST_DIRECT_MAPPED);
			pfstart = atop(PMAP_DIRECT_MAPPED_LEN);
			pfend = atop(mp->start + mp->size);
			uvm_page_physload(pfstart, pfend, pfstart, pfend,
				VM_FREELIST_DEFAULT);
		}
	}

	/*
	 * Make sure kernel vsid is allocated as well as VSID 0.
	 */
	pmap_vsid_bitmap[(KERNEL_VSIDBITS & (NPMAPS-1)) / VSID_NBPW]
		|= 1 << (KERNEL_VSIDBITS % VSID_NBPW);
	pmap_vsid_bitmap[(PHYSMAP_VSIDBITS & (NPMAPS-1)) / VSID_NBPW]
		|= 1 << (PHYSMAP_VSIDBITS % VSID_NBPW);
	pmap_vsid_bitmap[0] |= 1;

	/*
	 * Initialize kernel pmap.
	 */
#if defined(PMAP_OEA) || defined(PMAP_OEA64_BRIDGE)
	for (i = 0; i < 16; i++) {
 		pmap_kernel()->pm_sr[i] = KERNELN_SEGMENT(i)|SR_PRKEY;
	}
	pmap_kernel()->pm_vsid = KERNEL_VSIDBITS;

	pmap_kernel()->pm_sr[KERNEL_SR] = KERNEL_SEGMENT|SR_SUKEY|SR_PRKEY;
#ifdef KERNEL2_SR
	pmap_kernel()->pm_sr[KERNEL2_SR] = KERNEL2_SEGMENT|SR_SUKEY|SR_PRKEY;
#endif
#endif /* PMAP_OEA || PMAP_OEA64_BRIDGE */
#if defined(PMAP_OEA64_SLB)
	/* Before the first PTE or SLB entry: va_to_vsid() reads it */
	pmap_kernel()->pm_vsid = KERNEL_VSIDBITS;
#endif

#if defined(PMAP_OEA) && defined(PPC_OEA601)
	if ((MFPVR() >> 16) == MPC601) {
		for (i = 0; i < 16; i++) {
			if (iosrtable[i] & SR601_T) {
				pmap_kernel()->pm_sr[i] = iosrtable[i];
			}
		}
	}
#endif /* PMAP_OEA && PPC_OEA601 */

#ifdef ALTIVEC
	pmap_use_altivec = cpu_altivec;
#endif

#ifdef DEBUG
	if (pmapdebug & PMAPDEBUG_BOOT) {
		u_int cnt;
		uvm_physseg_t bank;
		char pbuf[9];
		for (cnt = 0, bank = uvm_physseg_get_first();
		     uvm_physseg_valid_p(bank);
		     bank = uvm_physseg_get_next(bank)) {
			cnt += uvm_physseg_get_avail_end(bank) -
			    uvm_physseg_get_avail_start(bank);
			printf("pmap_bootstrap: vm_physmem[%d]=%#" _PRIxpa "-%#" _PRIxpa "/%#" _PRIxpa "\n",
			    bank,
			    ptoa(uvm_physseg_get_avail_start(bank)),
			    ptoa(uvm_physseg_get_avail_end(bank)),
			    ptoa(uvm_physseg_get_avail_end(bank) - uvm_physseg_get_avail_start(bank)));
		}
		format_bytes(pbuf, sizeof(pbuf), ptoa((u_int64_t) cnt));
		printf("pmap_bootstrap: UVM memory = %s (%u pages)\n",
		    pbuf, cnt);
	}
#endif

	pool_init(&pmap_pvo_pool, sizeof(struct pvo_entry),
	    PMAP_PVO_ENTRY_ALIGN, 0, 0, "pmap_pvopl",
	    &pmap_pool_allocator, IPL_VM);

	pool_setlowat(&pmap_pvo_pool, 1008);

	pool_init(&pmap_pool, sizeof(struct pmap),
	    __alignof(struct pmap), 0, 0, "pmap_pl",
	    &pmap_pool_allocator, IPL_NONE);

#if defined(PMAP_OEA64_BRIDGE)
	{
		struct pmap *pm = pmap_kernel();
		uvm_physseg_t bank;
		paddr_t pa;
		struct pte pt;
		unsigned int ptegidx;

		for (bank = uvm_physseg_get_first();
		     uvm_physseg_valid_p(bank);
		     bank = uvm_physseg_get_next(bank)) {
			if (uvm_physseg_get_free_list(bank) !=
			    VM_FREELIST_DIRECT_MAPPED)
				continue;
			for (pa = uimax(ptoa(uvm_physseg_get_avail_start(bank)),
					SEGMENT_LENGTH);
			     pa < ptoa(uvm_physseg_get_avail_end(bank));
			     pa += PAGE_SIZE) {
				ptegidx = va_to_pteg(pm, pa);
				pmap_pte_create(&pt, pm, pa, pa | PTE_M);
				pmap_pte_insert(ptegidx, &pt);
			}
		}
	}
#endif

#if defined(PMAP_NEED_MAPKERNEL)
	{
		struct pmap *pm = pmap_kernel();
#if defined(PMAP_NEED_FULL_MAPKERNEL)
		extern int etext[], kernel_text[];
		vaddr_t va, va_etext = (paddr_t) etext;
#endif
		paddr_t pa, pa_end;
		register_t sr;
		struct pte pt;
		unsigned int ptegidx;
		int bank;

		sr = PHYSMAPN_SEGMENT(0) | SR_SUKEY|SR_PRKEY;
		pm->pm_sr[0] = sr;

		for (bank = 0; bank < vm_nphysseg; bank++) {
			pa_end = ptoa(VM_PHYSMEM_PTR(bank)->avail_end);
			pa = ptoa(VM_PHYSMEM_PTR(bank)->avail_start);
			for (; pa < pa_end; pa += PAGE_SIZE) {
				ptegidx = va_to_pteg(pm, pa);
				pmap_pte_create(&pt, pm, pa, pa | PTE_M|PTE_BW);
				pmap_pte_insert(ptegidx, &pt);
			}
		}

#if defined(PMAP_NEED_FULL_MAPKERNEL)
		va = (vaddr_t) kernel_text;

		for (pa = kernelstart; va < va_etext;
		     pa += PAGE_SIZE, va += PAGE_SIZE) {
			ptegidx = va_to_pteg(pm, va);
			pmap_pte_create(&pt, pm, va, pa | PTE_M|PTE_BR);
			pmap_pte_insert(ptegidx, &pt);
		}

		for (; pa < kernelend;
		     pa += PAGE_SIZE, va += PAGE_SIZE) {
			ptegidx = va_to_pteg(pm, va);
			pmap_pte_create(&pt, pm, va, pa | PTE_M|PTE_BW);
			pmap_pte_insert(ptegidx, &pt);
		}

		for (va = 0, pa = 0; va < kernelstart;
		     pa += PAGE_SIZE, va += PAGE_SIZE) {
			ptegidx = va_to_pteg(pm, va);
			if (va < 0x3000)
				pmap_pte_create(&pt, pm, va, pa | PTE_M|PTE_BR);
			else
				pmap_pte_create(&pt, pm, va, pa | PTE_M|PTE_BW);
			pmap_pte_insert(ptegidx, &pt);
		}
		for (va = kernelend, pa = kernelend; va < SEGMENT_LENGTH;
		    pa += PAGE_SIZE, va += PAGE_SIZE) {
			ptegidx = va_to_pteg(pm, va);
			pmap_pte_create(&pt, pm, va, pa | PTE_M|PTE_BW);
			pmap_pte_insert(ptegidx, &pt);
		}
#endif /* PMAP_NEED_FULL_MAPKERNEL */
	}
#endif /* PMAP_NEED_MAPKERNEL */
}

#if defined(PMAP_OEA64_SLB)
/*
 * Give this processor its SLB: entry 0 for the kernel, the rest empty.
 * pmap_bootstrap2() does it for the boot processor and cpu_hatch() for
 * the others, each with translation still off.
 */
void
pmap_slb_cpu_init(void)
{
	struct cpu_info * const ci = curcpu();
	struct slb *shadow = cpu_slb[cpu_number()];

	register_t old_e;

	/*
	 * The shadow starts empty, but the SLB does not: what is in
	 * it is whatever the firmware left.  Ask the processor for
	 * entry 0 rather than claiming it held nothing -- the answer
	 * is what pmap_slb_enter() has to invalidate, and its own
	 * check compares the two.
	 */
	__asm volatile("slbmfee %0,%1" : "=r"(old_e)
	    : "r"((register_t)SLB_KERNEL));

	pmap_slb_make(&shadow[SLB_KERNEL], pmap_kernel(), 0,
	    SLB_KERNEL);
	pmap_slb_enter(&shadow[SLB_KERNEL], old_e);

	/*
	 * Throw away every other entry the firmware left.  The
	 * shadow is the record of what the SLB holds, and it says
	 * only entry 0 is valid; leave the firmware's behind and
	 * the two disagree, so the next allocation reads a free
	 * slot out of the shadow and slbmte's over a live entry
	 * without invalidating it.  slbia does not touch entry 0,
	 * and the instruction after it is in the segment entry 0
	 * now maps, which is what its Programming Note asks for --
	 * so here, after entry 0 is the kernel's, is the one place
	 * it can be issued.
	 */
	__asm volatile("slbia; isync" ::: "memory");

	/*
	 * Only now does this processor own the SLB.  Until entry 0
	 * is the kernel's, slbia leaves whatever the firmware put
	 * there -- and the firmware's own text lives in the same
	 * segment the fault handler would then add a second entry
	 * for, which 4.4.1 forbids.  ofwinit()'s save path reads
	 * ci_slb to decide whether to touch the SLB at all, so
	 * filling these two fields here is what arms it.
	 */
	ci->ci_slb = shadow;
}
#endif /* PMAP_OEA64_SLB */

/*
 * Using the data structures prepared in pmap_bootstrap1(), program
 * the MMU hardware.
 */
void
pmap_bootstrap2(void)
{
#if defined(PMAP_OEA) || defined(PMAP_OEA64_BRIDGE)
	for (int i = 0; i < 16; i++) {
		__asm volatile("mtsrin %0,%1"
			:: "r"(pmap_kernel()->pm_sr[i]),
			   "r"(i << ADDR_SR_SHFT));
	}
#endif /* PMAP_OEA || PMAP_OEA64_BRIDGE */

#if defined(PMAP_OEA)
	__asm volatile("sync; mtsdr1 %0; isync"
	    :
	    : "r"((uintptr_t)pmap_pteg_table | (pmap_pteg_mask >> 10))
	    : "memory");
#elif defined(PMAP_OEA64) || defined(PMAP_OEA64_BRIDGE) || \
      defined(PMAP_OEA64_SLB)
#if defined(PMAP_OEA64_SLB)
	if (!PMAP_PAPR_P())
#endif
	__asm volatile("sync; mtsdr1 %0; isync"
	    :
	    : "r"((uintptr_t)pmap_pteg_table |
		(32 - __builtin_clz(pmap_pteg_mask >> 11)))
	    : "memory");
#endif

#if defined(PMAP_OEA64)
	/*
	 * The segment table is one page, on a page boundary, holding 32
	 * groups of eight entries (12.4.1.2).  ASR bits 0:51 are its real
	 * address and bit 63 asks the processor to search it.
	 *
	 * The fault handler writes it with translation off and on, so it
	 * has to be in segment 0, below PMAP_DIRECT_MAPPED_LEN, like the
	 * allocations above.
	 */
	cpu_info[0].ci_steg =
	    (void *)(uintptr_t)pmap_boot_find_memory(PAGE_SIZE, PAGE_SIZE, 0);
	/*
	 * 12.4.1.1: the table may not be at 0, 0x1000 or 0x2000, which
	 * hold interrupt vectors.  pmap_boot_find_memory() takes from
	 * the bottom of memory and has no reason to avoid them.
	 */
	switch ((uintptr_t)cpu_info[0].ci_steg) {
	case 0:
	case 0x1000:
	case 0x2000:
		panic("pmap_bootstrap: segment table at %p is an interrupt "
		    "vector page", cpu_info[0].ci_steg);
	}
	if ((uintptr_t)cpu_info[0].ci_steg + PAGE_SIZE > PMAP_DIRECT_MAPPED_LEN)
		panic("pmap_bootstrap: segment table at %p is not direct-mapped",
		    cpu_info[0].ci_steg);
	memset(cpu_info[0].ci_steg, 0, PAGE_SIZE);

	/*
	 * Everything the segment fault handler needs before it can take a
	 * fault of its own: the kernel itself, the tables it walks, and
	 * the table it writes into.  Taking the highest of them rather
	 * than a constant keeps this right whatever the memory size makes
	 * the hash table.  msgbuf is left out on purpose -- it is taken
	 * from the top of memory and nothing touches it that early.
	 */
	if ((uintptr_t)pmap_pteg_table + pmap_pteg_cnt * sizeof(struct pteg) >
	    (uintptr_t)pmap_steg_bolted)
		pmap_steg_bolted = (uintptr_t)pmap_pteg_table +
		    pmap_pteg_cnt * sizeof(struct pteg);
	if ((uintptr_t)pmap_pvo_table +
	    pmap_pteg_cnt * sizeof(pmap_pvo_table[0]) >
	    (uintptr_t)pmap_steg_bolted)
		pmap_steg_bolted = (uintptr_t)pmap_pvo_table +
		    pmap_pteg_cnt * sizeof(pmap_pvo_table[0]);
	if ((uintptr_t)cpu_info[0].ci_steg + PAGE_SIZE >
	    (uintptr_t)pmap_steg_bolted)
		pmap_steg_bolted = (uintptr_t)cpu_info[0].ci_steg +
		    PAGE_SIZE;
	pmap_steg_bolted = (pmap_steg_bolted - 1) >> ADDR_SR_SHFT;

	pmap_steg_bolt(cpu_info[0].ci_steg);

	__asm volatile("sync; mtspr %0,%1; isync"
	    :
	    : "n"(SPR_ASR),
	      "r"((uintptr_t)cpu_info[0].ci_steg | 1)
	    : "memory");
#endif

#if defined(PMAP_OEA64_SLB)
	/*
	 * Entry 0, the one slbia does not touch.  Its Programming Note
	 * (Chapter 4, p.42) is the whole reason it is reserved: with
	 * MSR_IR set, the instruction after an slbia is kept from taking
	 * an Instruction Segment interrupt by putting both in the
	 * segment entry 0 maps.  Entry 0 is given ESID 0, the first 256MB
	 * of the effective address space, and the kernel lies inside it:
	 * an ofppc64 GENERIC64 links .text at 0x100000 and ends its data
	 * below 0x840000.  A kernel that outgrew the segment would have
	 * to put the slbia somewhere else, so this is worth knowing.
	 *
	 * Nothing else needs bolting.  The segment table generation has
	 * to bolt every segment its fault handler walks, because that
	 * handler runs with translation on; this one is entered with IR
	 * and DR 0 (Figure 28) and reaches everything by real address,
	 * so it can fault on nothing.
	 */
	pmap_slb_cpu_init();
#endif

	tlbia();

#if defined(PMAPDEBUG)
	if (pmapdebug)
	    pmap_print_mmuregs();
#endif
}

/*
 * This is not part of the defined PMAP interface and is specific to the
 * PowerPC architecture.  This is called during initppc, before the system
 * is really initialized.
 */
void
pmap_bootstrap(paddr_t kernelstart, paddr_t kernelend)
{
	pmap_bootstrap1(kernelstart, kernelend);
	pmap_bootstrap2();
}
