/*	$NetBSD: ofw_subr.S,v 1.21 2026/06/30 23:59:47 rkujawa Exp $	*/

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

#ifdef _KERNEL_OPT
#include "opt_ppcarch.h"
#include "opt_efika.h"
#endif

	/* Stack used to call into OpenFirmware. */
	.lcomm	firmstk,NBPG,16

	/* Buffer used to pass data to/from OpenFirmware. */
	.lcomm	OF_buffer,NBPG + 36,4

	/* The OpenFirmware entry point, provided by OpenFirmware. */
	.lcomm	ofentry,SZREG,SZREG

	/* Entry trampoline used by openfirmware(). */
	.lcomm	oftramp,SZREG,SZREG

	/* Client SR save area */
	.lcomm	clsrsave,64,4

	.lcomm	clasrsave,8,8

	/* MSR used in OpenFirmware */
	.globl	ofwmsr
	.comm	ofwmsr,SZREG,SZREG

#ifdef FIRMWORKSBUGS
	.lcomm	ofwreal_incharge,4,4
#endif

/*
 * Called by start to save the initial OFW state so we can restore it
 * when call back to OFW.
 *
 * We expect the registers to be as for the entry point into the kernel:
 *
 *	%r1	Stack provided by OpenFirmware / boot loader
 *	%r5	OpenFirmware client entry point
 *
 * (others -- don't care)
 */
/*
 * Stack frames.  The 32-bit ones are what they always were: 16 bytes
 * for ofwinit, 48 for the trampoline with the MSR and SDR1 kept at 8
 * and 12, the LR in the caller's frame at 4.  Counting them in SZREG
 * halved them and left r1 a multiple of 8 for Open Firmware.  ELF V1
 * has the LR save area at 16 and wants the 48-byte header and eight
 * doublewords of parameter save area in any frame a C function is
 * called from.
 */
#ifdef _LP64
#define	OFW_LR		16
#define	OFW_FRAME	112
#define	OFW_TFRAME	288
#define	OFW_TMSR	112
#define	OFW_TSDR1	120
#define	OFW_TGPR	128	/* r2, r13-r31: 20 doublewords */
#define	OFW_STKTOP	48
#else
#define	OFW_LR		4
#define	OFW_FRAME	16
#define	OFW_TFRAME	48
#define	OFW_TMSR	8
#define	OFW_TSDR1	12
#define	OFW_STKTOP	16
#endif

ENTRY_NOPROFILE(ofwinit)
	/* Save return address, Push a stack frame. */
	mflr	%r0
	stptr	%r0,OFW_LR(%r1)
	stptru	%r1,-OFW_FRAME(%r1)

#ifdef FIRMWORKSBUGS
	mfmsr	%r0
	andi.	%r0,%r0,PSL_IR|PSL_DR
	beq	1f

	li	%r8,1
	lis	%r9,ofwreal_incharge@ha
	stw	%r8,ofwreal_incharge@l(%r9)

	bl	_C_LABEL(ofwr_init)
1:
#endif

	lis	%r8,ofentry@ha
	stptr	%r5,ofentry@l(%r8)	/* save client interface handler */

	/*
	 * Call directly into OpenFirmware until we're ready to use
	 * the trampoline.
	 */
	lis	%r8,oftramp@ha
	stptr	%r5,oftramp@l(%r8)

	/* Save the MSR that OpenFirmware is using. */
	mfmsr	%r0
	lis	%r9,ofwmsr@ha
	stptr	%r0,ofwmsr@l(%r9)

	lis	%r8,OF_buffer@ha
	addi	%r8,%r8,OF_buffer@l
	lis	%r9,_C_LABEL(OF_buf)@ha
	stptr	%r8,_C_LABEL(OF_buf)@l(%r9)

	/*
	 * Call into C code to perform additional early initialization.
	 */
#ifdef _LP64
	/*
	 * ELF V1: the symbol is a descriptor, not code.  Its first
	 * doubleword is the entry point and its second the TOC the
	 * callee expects in r2.  bl would have been rewritten by the
	 * linker; bctrl is not, so do it here.
	 */
	lis	%r8,_C_LABEL(ofw_bootstrap)@ha
	addi	%r8,%r8,_C_LABEL(ofw_bootstrap)@l
	ld	%r9,0(%r8)
	ld	%r2,8(%r8)
	mtctr	%r9
	bctrl
#else
	lis	%r8,_C_LABEL(ofw_bootstrap)@ha
	addi	%r8,%r8,_C_LABEL(ofw_bootstrap)@l
	mtctr	%r8
	bctrl
#endif

	/*
	 * Jump off the trampoline for all subsequent calls
	 * into OpenFirmware.
	 */
	lis	%r5,_C_LABEL(openfirmware_trampoline)@ha
	addi	%r5,%r5,_C_LABEL(openfirmware_trampoline)@l
#ifdef _LP64
	/* Again the descriptor, and a pointer-sized store. */
	ld	%r5,0(%r5)
	lis	%r8,oftramp@ha
	std	%r5,oftramp@l(%r8)
#else
	lis	%r8,oftramp@ha
	stptr	%r5,oftramp@l(%r8)
#endif

	/* Retrieve LR, pop stack frame. */
	addi	%r1,%r1,OFW_FRAME
	ldptr	%r0,OFW_LR(%r1)
	mtlr	%r0

	blr

/*
 * OpenFirmware trampoline.  We are already on the OpenFirmware stack.
 */
ENTRY_NOPROFILE(openfirmware_trampoline)
	mflr	%r0
	stptr	%r0,OFW_LR(%r1)		/* save return address */

	/*
	 * Push stack frame and save area:
	 *
	 * [SP+8 save area]
	 * [SP+4 slot for saved LR in callee]
	 * [SP+0 saved SP]
	 */
	stptru	%r1,-OFW_TFRAME(%r1)

#ifdef _LP64
	/*
	 * A 32-bit firmware keeps the registers it must preserve as 32-bit
	 * code does, and their high halves came back zero: on mac99's
	 * OpenBIOS mainbus_attach()'s self, in r25 across an OF_finddevice(),
	 * lost its PMAP_DMAP_BASE.  Keep all 64 bits of the ones the kernel
	 * expects back, and r2, the TOC, which the 32-bit ABI leaves to the
	 * system.
	 */
	std	%r2,OFW_TGPR+0(%r1)
	std	%r13,OFW_TGPR+8(%r1)
	std	%r14,OFW_TGPR+16(%r1)
	std	%r15,OFW_TGPR+24(%r1)
	std	%r16,OFW_TGPR+32(%r1)
	std	%r17,OFW_TGPR+40(%r1)
	std	%r18,OFW_TGPR+48(%r1)
	std	%r19,OFW_TGPR+56(%r1)
	std	%r20,OFW_TGPR+64(%r1)
	std	%r21,OFW_TGPR+72(%r1)
	std	%r22,OFW_TGPR+80(%r1)
	std	%r23,OFW_TGPR+88(%r1)
	std	%r24,OFW_TGPR+96(%r1)
	std	%r25,OFW_TGPR+104(%r1)
	std	%r26,OFW_TGPR+112(%r1)
	std	%r27,OFW_TGPR+120(%r1)
	std	%r28,OFW_TGPR+128(%r1)
	std	%r29,OFW_TGPR+136(%r1)
	std	%r30,OFW_TGPR+144(%r1)
	std	%r31,OFW_TGPR+152(%r1)
#endif

#ifdef FIRMWORKSBUGS
	lis	%r4,ofwreal_incharge@ha
	lwz	%r4,ofwreal_incharge@l(%r4)
	cmpwi	%r4,1
	bne	1f
	blrl
	b	4f
1:
#endif
	mfmsr	%r4			/* save msr */
	stptr	%r4,OFW_TMSR(%r1)

	li	%r0,0			/* disable MMU */
	mtmsr	%r0
	isync

#if defined (PPC_OEA) || defined (PPC_OEA64_BRIDGE)
#ifdef EFIKA_OFW_WORKAROUNDS
	/*
	 * EFIKA 5200B / CodeGen SmartFirmware call workarounds.
	 *
	 * Save SDR1.
	 */
	mfsdr1	%r4
	stptr	%r4,OFW_TSDR1(%r1)
#else
	/* clear BAT translations */
	mtdbatu	2,%r0
	mtdbatu	3,%r0
	mtibatu	2,%r0
	mtibatu	3,%r0
#endif /* EFIKA_OFW_WORKAROUNDS */
#endif /* PPC_OEA */

#if defined(PPC_OEA64)
	/*
	 * There are no segment registers to save here, so swap the
	 * segment table instead.  Book III 2.01, 9.1.1: bits 0:51 of the
	 * ASR are the real address of the table and bit 63 says whether
	 * the processor should search it.  Appendix L of the First
	 * Edition allows the change only if the instructions after the
	 * mtspr read the same in both address spaces, which is why the
	 * SLB is flushed on either side.
	 */
	mfspr	%r0,SPR_ASR		/* save current segment table */
	lis	%r4,clasrsave@ha
	stptr	%r0,clasrsave@l(%r4)

	lis	%r4,_C_LABEL(ofw_pmap)@ha
	addi	%r4,%r4,_C_LABEL(ofw_pmap)@l
	ldptr	%r0,PM_STEG(%r4)	/* OFW's, if it has one yet */
	cmpptri	%r0,0
	beq	2f
	ori	%r0,%r0,1		/* ASR[63]: search this table */
	sync
	mtspr	SPR_ASR,%r0
	slbia				/* SLB caches the old table */
	sync
	isync
2:
#elif defined(PPC_OEA64_SLB)
	/*
	 * Nothing to save: no segment registers, and no table to point
	 * at.  Name the pmap instead, so that a segment taken while Open
	 * Firmware runs is resolved from ofw_pmap, and empty the SLB,
	 * whose entries describe the address space being left.  Entry 0
	 * stays -- slbia does not touch it (Chapter 4), and it maps the
	 * instruction after the slbia.
	 *
	 * None of that before oea_init() fills ci_slb.  This runs earlier
	 * than that -- ofwinit() is called from locore -- and with the
	 * field still zero the loop would write the shadow through a null
	 * pointer: eight bytes at 0x18, 0x28, ... 0x1f8, which is the
	 * firmware's own exception vectors.  Nothing has taken the SLB
	 * over that early either, so leave it as the firmware left it.
	 */
	GET_CPUINFO(%r4)
	ldptr	%r6,CI_SLB(%r4)
	cmpptri	%r6,0
	beq	3f
	lis	%r5,_C_LABEL(ofw_pmap)@ha
	addi	%r5,%r5,_C_LABEL(ofw_pmap)@l
	stptr	%r5,CI_SLBPM(%r4)
	isync
	slbia
	isync
	addi	%r4,%r6,SLB_SIZEOF	/* entry 0 is the kernel's */
	li	%r5,SLB_NENTRIES-1
	mtctr	%r5
	li	%r5,0
1:	streg	%r5,SLB_E(%r4)
	addi	%r4,%r4,SLB_SIZEOF
	bdnz	1b
3:
#else
	lis	%r4,clsrsave@ha		/* save current SRs */
	addi	%r4,%r4,clsrsave@l
	li	%r5,0
1:	mfsrin	%r0,%r5
	stw	%r0,0(%r4)
	addi	%r4,%r4,4
	addis	%r5,%r5,0x10000000@h
	cmpwi	%r5,0
	bne	1b

	lis	%r4,_C_LABEL(ofw_pmap)@ha	/* load OFW SR */
	addi	%r4,%r4,_C_LABEL(ofw_pmap)@l
	lwz	%r0,PM_KERNELSR(%r4)
	cmpwi	%r0,0			/* pm_sr[KERNEL_SR] == 0? */
	beq	2f			/* then skip (not initialized yet) */
	li	%r5,0
1:	lwz	%r0,0(%r4)
	mtsrin	%r0,%r5
	addi	%r4,%r4,4
	addis	%r5,%r5,0x10000000@h
	cmpwi	%r5,0
	bne	1b
2:
#endif /* PPC_OEA64 */
	/* curcpu()->ci_battable = &ofw_battable */
	GET_CPUINFO(%r4)
	lis	%r5,_C_LABEL(ofw_battable)@ha
	addi	%r5,%r5,_C_LABEL(ofw_battable)@l
	stptr	%r5,CI_BATTABLE(%r4)

	lis	%r4,ofentry@ha		/* get firmware entry point */
	ldptr	%r4,ofentry@l(%r4)
	mtlr	%r4

	lis	%r4,ofwmsr@ha		/* load Open Firmware MSR */
	ldptr	%r5,ofwmsr@l(%r4)
#ifdef _LP64
	/*
	 * Open Firmware client programs "shall execute in 32-bit mode with
	 * an Open Firmware cell size of 1" (CHRP binding to IEEE 1275,
	 * Rev 1.7, 10; LoPAPR 1.1, B.10 says the same), and ofwmsr is the
	 * MSR the firmware entered the kernel with, SF clear (PowerPC
	 * binding to IEEE 1275, Rev 2.1, 8.2.1).  mtmsr would leave the
	 * kernel's SF set (Book III 2.01, 8.3), so go in with mtmsrd.
	 */
	mtmsrd	%r5
#else
	mtmsr	%r5
#endif
	isync

	blrl				/* call Open Firmware */

	li	%r0,0			/* ensure disable MMU is disabled */
	mtmsr	%r0
	isync

	/* curcpu()->ci_battable = &battable */
	GET_CPUINFO(%r4)
	lis	%r5,_C_LABEL(battable)@ha
	addi	%r5,%r5,_C_LABEL(battable)@l
	stptr	%r5,CI_BATTABLE(%r4)

#if defined(PPC_OEA64)
	lis	%r4,clasrsave@ha	/* restore our segment table */
	ldptr	%r0,clasrsave@l(%r4)
	sync
	mtspr	SPR_ASR,%r0
	slbia
	sync
	isync
#elif defined(PPC_OEA64_SLB)
	/* And back, the same way round. */
	GET_CPUINFO(%r4)
	ldptr	%r6,CI_SLB(%r4)
	cmpptri	%r6,0
	beq	3f			/* see the comment on the way in */
	li	%r5,0
	stptr	%r5,CI_SLBPM(%r4)
	isync
	slbia
	isync
	addi	%r4,%r6,SLB_SIZEOF	/* entry 0 is the kernel's */
	li	%r5,SLB_NENTRIES-1
	mtctr	%r5
	li	%r5,0
1:	streg	%r5,SLB_E(%r4)
	addi	%r4,%r4,SLB_SIZEOF
	bdnz	1b
3:
#else
	lis	%r4,clsrsave@ha		/* restore saved SRs */
	addi	%r4,%r4,clsrsave@l
	li	%r5,0
1:	lwz	%r0,0(%r4)
	mtsrin	%r0,%r5
	addi	%r4,%r4,4
	addis	%r5,%r5,0x10000000@h
	cmpwi	%r5,0
	bne	1b
#endif /* PPC_OEA64 */

#if defined (PPC_OEA) || defined (PPC_OEA64_BRIDGE)
#ifdef EFIKA_OFW_WORKAROUNDS
	/*
	 * EFIKA 5200B / SmartFirmware: undo the firmware's leftover SDR1 zero
	 * and user-valid BATs after the call.
	 */
	ldptr	%r4,OFW_TSDR1(%r1)	/* restore kernel SDR1 (see save above) */
	sync
	mtsdr1	%r4
	isync

	mfibatu	%r4,0
	clrrwi	%r4,%r4,1		/* clear Vp (BAT_Vu, bit 31) */
	mtibatu	0,%r4
	li	%r4,0
	mtibatu	1,%r4
	mtibatu	2,%r4
	mtibatu	3,%r4
	isync

	mfdbatu	%r4,0
	clrrwi	%r4,%r4,1
	mtdbatu	0,%r4
	mfdbatu	%r4,1
	clrrwi	%r4,%r4,1
	mtdbatu	1,%r4
	mfdbatu	%r4,2
	clrrwi	%r4,%r4,1
	mtdbatu	2,%r4
	mfdbatu	%r4,3
	clrrwi	%r4,%r4,1
	mtdbatu	3,%r4
	isync
#endif /* EFIKA_OFW_WORKAROUNDS */
#endif /* PPC_OEA */

	ldptr	%r4,OFW_TMSR(%r1)	/* restore msr */
#ifdef _LP64
	mtmsrd	%r4			/* back to 64-bit mode; see above */
#else
	mtmsr	%r4
#endif
	isync
4:	
#ifdef _LP64
	ld	%r2,OFW_TGPR+0(%r1)
	ld	%r13,OFW_TGPR+8(%r1)
	ld	%r14,OFW_TGPR+16(%r1)
	ld	%r15,OFW_TGPR+24(%r1)
	ld	%r16,OFW_TGPR+32(%r1)
	ld	%r17,OFW_TGPR+40(%r1)
	ld	%r18,OFW_TGPR+48(%r1)
	ld	%r19,OFW_TGPR+56(%r1)
	ld	%r20,OFW_TGPR+64(%r1)
	ld	%r21,OFW_TGPR+72(%r1)
	ld	%r22,OFW_TGPR+80(%r1)
	ld	%r23,OFW_TGPR+88(%r1)
	ld	%r24,OFW_TGPR+96(%r1)
	ld	%r25,OFW_TGPR+104(%r1)
	ld	%r26,OFW_TGPR+112(%r1)
	ld	%r27,OFW_TGPR+120(%r1)
	ld	%r28,OFW_TGPR+128(%r1)
	ld	%r29,OFW_TGPR+136(%r1)
	ld	%r30,OFW_TGPR+144(%r1)
	ld	%r31,OFW_TGPR+152(%r1)
#endif
	addi	%r1,%r1,OFW_TFRAME	/* pop stack frame and save area */
	ldptr	%r0,OFW_LR(%r1)		/* return address */
	mtlr	%r0
	blr

/*
 * Call into OpenFirmware.
 */
ENTRY_NOPROFILE(openfirmware)
	mflr	%r0
	stptr	%r0,OFW_LR(%r1)		/* save return address */

	/* Switch to OpenFirmware stack. */
	lis	%r7,firmstk+NBPG-OFW_STKTOP@ha
	addi	%r7,%r7,firmstk+NBPG-OFW_STKTOP@l
	stptr	%r1,0(%r7)		/* stash away prev stack pointer */
	mr	%r1,%r7

	lis	%r4,oftramp@ha
	ldptr	%r4,oftramp@l(%r4)

	mtctr	%r4
	bctrl

	ldptr	%r1,0(%r1)		/* restore previous stack pointer */
	ldptr	%r0,OFW_LR(%r1)		/* return address */
	mtlr	%r0
	blr
