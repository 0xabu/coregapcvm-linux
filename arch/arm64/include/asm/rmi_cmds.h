/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2023 ARM Ltd.
 */

#ifndef __ASM_RMI_CMDS_H
#define __ASM_RMI_CMDS_H

#include <linux/arm-smccc.h>
#include <linux/wait.h>

#include <asm/rmi_smc.h>
#include <asm/kvm_rme.h>

struct rtt_entry {
	unsigned long walk_level;
	unsigned long desc;
	int state;
	bool ripas;
};

static inline int rmi_core_dedicate(unsigned long channel_addr) {
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_CORE_DEDICATE, channel_addr, &res);

	return res.a0;
}

static inline int rmi_data_create(unsigned long data, unsigned long rd,
				  unsigned long map_addr, unsigned long src,
				  unsigned long flags, struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_DATA_CREATE,
		.x1 = data,
		.x2 = rd,
		.x3 = map_addr,
		.x4 = src,
		.x5 = flags,
	};

	rmm_channel_rmi_sync(channel, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_DATA_CREATE, data, rd, map_addr, src,
			     flags, &res);

	return res.a0;
#endif
}

static inline int rmi_data_create_unknown(unsigned long data,
					  unsigned long rd,
					  unsigned long map_addr,
					  struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_DATA_CREATE_UNKNOWN,
		.x1 = data,
		.x2 = rd,
		.x3 = map_addr,
	};

	rmm_channel_rmi_sync(channel, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_DATA_CREATE_UNKNOWN, data, rd, map_addr,
			     &res);

	return res.a0;
#endif
}

static inline int rmi_data_destroy(unsigned long rd, unsigned long map_addr,
		struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_DATA_DESTROY,
		.x1 = rd,
		.x2 = map_addr,
	};

	rmm_channel_rmi_sync(channel, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_DATA_DESTROY, rd, map_addr, &res);

	return res.a0;
#endif
}

static inline int rmi_features(unsigned long index, unsigned long *out)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	// Hardcoded for now, this is required at initianizationt time,
	// before any core is dedicated.
	*out = 0x33400030;
	return 0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_FEATURES, index, &res);

	*out = res.a1;
	return res.a0;
#endif
}

static inline int rmi_granule_delegate(unsigned long phys,
		struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_GRANULE_DELEGATE,
		.x1 = phys,
	};

	rmm_channel_rmi_sync(channel, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_GRANULE_DELEGATE, phys, &res);

	return res.a0;
#endif
}

static inline int rmi_granule_undelegate(unsigned long phys,
		struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_GRANULE_UNDELEGATE,
		.x1 = phys,
	};

	rmm_channel_rmi_sync(channel, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_GRANULE_UNDELEGATE, phys, &res);

	return res.a0;
#endif
}

static inline int rmi_psci_complete(unsigned long calling_rec,
				    unsigned long target_rec, struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_PSCI_COMPLETE,
		.x1 = calling_rec,
		.x2 = target_rec,
	};

	rmm_channel_rmi_sync(channel, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_PSCI_COMPLETE, calling_rec, target_rec,
			     &res);

	return res.a0;
#endif
}

static inline int rmi_realm_activate(unsigned long rd, struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_REALM_ACTIVATE,
		.x1 = rd,
	};

	rmm_channel_rmi_sync(channel, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_REALM_ACTIVATE, rd, &res);

	return res.a0;
#endif
}

static inline int rmi_realm_create(unsigned long rd,
		unsigned long params_ptr,
		struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_REALM_CREATE,
		.x1 = rd,
		.x2 = params_ptr,
	};

	rmm_channel_rmi_sync(channel, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_REALM_CREATE, rd, params_ptr, &res);

	return res.a0;
#endif
}

static inline int rmi_realm_destroy(unsigned long rd, struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_REALM_DESTROY,
		.x1 = rd,
	};

	rmm_channel_rmi_sync(channel, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_REALM_DESTROY, rd, &res);

	return res.a0;
#endif
}

static inline int rmi_rec_aux_count(unsigned long rd, unsigned long *aux_count,
		struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_REC_AUX_COUNT,
		.x1 = rd,
	};

	rmm_channel_rmi_sync(channel, &frame);

	*aux_count = frame.x1;
	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_REC_AUX_COUNT, rd, &res);

	*aux_count = res.a1;
	return res.a0;
#endif
}

static inline int rmi_rec_create(unsigned long rec, unsigned long rd,
				 unsigned long params_ptr, struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_REC_CREATE,
		.x1 = rec,
		.x2 = rd,
		.x3 = params_ptr,
	};

	rmm_channel_rmi_sync(channel, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_REC_CREATE, rec, rd, params_ptr, &res);

	return res.a0;
#endif
}

static inline int rmi_rec_destroy(unsigned long rec, struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_REC_DESTROY,
		.x1 = rec,
	};

	rmm_channel_rmi_sync(channel, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_REC_DESTROY, rec, &res);

	return res.a0;
#endif
}

static inline int rmi_rec_enter(unsigned long rec, unsigned long run_ptr,
		struct rmm_channel *channel, struct wait_queue_head *queue)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_REC_ENTER,
		.x1 = rec,
		.x2 = run_ptr,
	};

	rmm_channel_rmi_async(channel, queue, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_REC_ENTER, rec, run_ptr, &res);

	return res.a0;
#endif
}

static inline int rmi_rtt_create(unsigned long rtt, unsigned long rd,
				 unsigned long map_addr, unsigned long level, struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_RTT_CREATE,
		.x1 = rtt,
		.x2 = rd,
		.x3 = map_addr,
		.x4 = level
	};

	rmm_channel_rmi_sync(channel, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_RTT_CREATE, rtt, rd, map_addr, level,
			     &res);

	return res.a0;
#endif
}

static inline int rmi_rtt_destroy(unsigned long rtt, unsigned long rd,
				  unsigned long map_addr, unsigned long level, struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_RTT_DESTROY,
		.x1 = rtt,
		.x2 = rd,
		.x3 = map_addr,
		.x4 = level
	};

	rmm_channel_rmi_sync(channel, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_RTT_DESTROY, rtt, rd, map_addr, level,
			     &res);

	return res.a0;
#endif
}

static inline int rmi_rtt_fold(unsigned long rtt, unsigned long rd,
			       unsigned long map_addr, unsigned long level,
				   struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_RTT_FOLD,
		.x1 = rtt,
		.x2 = rd,
		.x3 = map_addr,
		.x4 = level,
	};

	rmm_channel_rmi_sync(channel, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_RTT_FOLD, rtt, rd, map_addr, level, &res);

	return res.a0;
#endif
}

static inline int rmi_rtt_init_ripas(unsigned long rd, unsigned long map_addr,
				     unsigned long level, struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_RTT_INIT_RIPAS,
		.x1 = rd,
		.x2 = map_addr,
		.x3 = level,
	};

	rmm_channel_rmi_sync(channel, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_RTT_INIT_RIPAS, rd, map_addr, level, &res);

	return res.a0;
#endif
}

static inline int rmi_rtt_map_unprotected(unsigned long rd,
					  unsigned long map_addr,
					  unsigned long level,
					  unsigned long desc,
					  struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_RTT_MAP_UNPROTECTED,
		.x1 = rd,
		.x2 = map_addr,
		.x3 = level,
		.x4 = desc
	};

	rmm_channel_rmi_sync(channel, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_RTT_MAP_UNPROTECTED, rd, map_addr, level,
			     desc, &res);

	return res.a0;
#endif
}

static inline int rmi_rtt_read_entry(unsigned long rd, unsigned long map_addr,
				     unsigned long level, struct rtt_entry *rtt, struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_RTT_READ_ENTRY,
		.x1 = rd,
		.x2 = map_addr,
		.x3 = level,
	};

	rmm_channel_rmi_sync(channel, &frame);

	rtt->walk_level = frame.x1;
	rtt->state = frame.x2 & 0xFF;
	rtt->desc = frame.x3;
	rtt->ripas = frame.x4 & 1;
	return frame.x0;
#else
	struct arm_smccc_1_2_regs regs = {
		SMC_RMI_RTT_READ_ENTRY,
		rd, map_addr, level
	};

	arm_smccc_1_2_smc(&regs, &regs);

	rtt->walk_level = regs.a1;
	rtt->state = regs.a2 & 0xFF;
	rtt->desc = regs.a3;
	rtt->ripas = regs.a4 & 1;

	return regs.a0;
#endif
}

static inline int rmi_rtt_set_ripas(unsigned long rd, unsigned long rec,
				    unsigned long map_addr, unsigned long level,
				    unsigned long ripas, struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_RTT_SET_RIPAS,
		.x1 = rd,
		.x2 = rec,
		.x3 = map_addr,
		.x4 = level,
		.x5 = ripas,
	};

	rmm_channel_rmi_sync(channel, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_RTT_SET_RIPAS, rd, rec, map_addr, level,
			     ripas, &res);

	return res.a0;
#endif
}

static inline int rmi_rtt_unmap_unprotected(unsigned long rd,
					    unsigned long map_addr,
					    unsigned long level,
						struct rmm_channel *channel)
{
#ifdef CONFIG_NORMAL_WORLD_RMM
	struct rmm_rmi_frame frame = {
		.x0 = SMC_RMI_RTT_UNMAP_UNPROTECTED,
		.x1 = rd,
		.x2 = map_addr,
		.x3 = level,
	};

	rmm_channel_rmi_sync(channel, &frame);

	return frame.x0;
#else
	struct arm_smccc_res res;

	arm_smccc_1_1_invoke(SMC_RMI_RTT_UNMAP_UNPROTECTED, rd, map_addr,
			     level, &res);

	return res.a0;
#endif
}

static inline phys_addr_t rmi_rtt_get_phys(struct rtt_entry *rtt)
{
	return rtt->desc & GENMASK(47, 12);
}

#endif
