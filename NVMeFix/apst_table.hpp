//
// @file apst_table.hpp
//
// NVMeFix
//
// Copyright © 2020 acidanthera. All rights reserved.
//
// This program and the accompanying materials
// are licensed and made available under the terms and conditions of the BSD License
// which accompanies this distribution.  The full text of the license may be found at
// http://opensource.org/licenses/bsd-license.php
// THE PROGRAM IS DISTRIBUTED UNDER THE BSD LICENSE ON AN "AS IS" BASIS,
// WITHOUT WARRANTIES OR REPRESENTATIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED.

// SPDX-License-Identifier: GPL-2.0
/*
 * NVM Express device driver
 * Portions Copyright (c) 2011-2014, Intel Corporation.
 */

#ifndef apst_table_hpp
#define apst_table_hpp

#include "nvme.h"

namespace NVMe {

/**
 * Fills the APST table and returns the deepest state it uses, or -1 when no state qualifies.
 * -1 means there is nothing to enable. No kernel dependencies, see tests/apst_table.cpp.
 *
 * linux/drivers/nvme/host/core.c:nvme_configure_apst
 */
static inline int buildAPSTTable(const nvme_id_ctrl& ctrl, bool noDeepest, uint64_t maxLatencyUs,
								 nvme_feat_auto_pst& table) {
	int max_ps {-1};
	uint64_t target {0};

	for (auto& entry : table.entries)
		entry = 0;
	if (ctrl.npss > 31)
		return -1;

	/*
	* Walk through all states from lowest- to highest-power.
	* According to the spec, lower-numbered states use more
	* power.  NPSS, despite the name, is the index of the
	* lowest-power state, not the number of states.
	*/
	for (int state = ctrl.npss; state >= 0; state--) {
		if (target)
			table.entries[state] = target;

		/* Don't allow transitions to the deepest state if it's quirked off. */
		if (state == ctrl.npss && noDeepest)
			continue;

		/*
		 * Is this state a useful non-operational state for
		 * higher-power states to autonomously transition to?
		 */
		if (!(ctrl.psd[state].flags & NVME_PS_FLAGS_NON_OP_STATE))
			continue;

		uint64_t exit_latency_us = ctrl.psd[state].exit_lat;
		if (exit_latency_us > maxLatencyUs)
			continue;

		/* This state is good.  Use it as the APST idle target for higher power states. */
		uint64_t transition_ms = (exit_latency_us + ctrl.psd[state].entry_lat + 19) / 20;
		if (transition_ms > (1ull << 24) - 1)
			transition_ms = (1ull << 24) - 1;

		target = (static_cast<uint64_t>(state) << 3ull) | (transition_ms << 8ull);
		if (max_ps == -1)
			max_ps = state;
	}

	return max_ps;
}

}

#endif /* apst_table_hpp */
