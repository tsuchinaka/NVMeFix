//
// @file nvme_apst.cpp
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

#include "Log.hpp"
#include "NVMeFixPlugin.hpp"
#include "apst_table.hpp"

bool NVMeFixPlugin::enableAPST(ControllerEntry& entry, const NVMe::nvme_id_ctrl* ctrl) {
	entry.apste = false;

	if (entry.apstAllowed()) {
		DBGLOG(Log::APST, "Configuring APST");
		auto res = configureAPST(entry, ctrl);
		if (res != kIOReturnSuccess)
			DBGLOG(Log::APST, "Failed to configure APST with 0x%x", res);
		else
			entry.apste = true;
	} else
		DBGLOG(Log::APST, "Not configuring APST (quirks or ps-max-latency-us prohibit it)");

#ifdef DEBUG
	if (entry.apste && dumpAPST(entry, ctrl->npss) != kIOReturnSuccess)
		DBGLOG(Log::APST, "Failed to dump APST table");
#endif

	entry.controller->setProperty("apst", entry.apste);
	return entry.apste;
}

IOReturn NVMeFixPlugin::configureAPST(ControllerEntry& entry, const NVMe::nvme_id_ctrl* ctrl) {
	assert(ctrl);
	assert(entry.controller);

	if (!ctrl->apsta) {
		SYSLOG(Log::APST, "APST unsupported by this controller");
		return kIOReturnUnsupported;
	}
	if (ctrl->npss > 31) {
		SYSLOG(Log::APST, "Invalid NPSS");
		return kIOReturnUnsupported;
	}

	auto apstDesc = IOBufferMemoryDescriptor::withCapacity(sizeof(NVMe::nvme_feat_auto_pst),
														   kIODirectionOut);
	if (!apstDesc) {
		SYSLOG(Log::APST, "Failed to create APST table descriptor");
		return kIOReturnNoResources;
	}

	IOReturn ret;
	auto apstTable = reinterpret_cast<NVMe::nvme_feat_auto_pst*>(apstDesc->getBytesNoCopy());

	if (!apstTable) {
		SYSLOG(Log::APST, "Failed to get table buffer");
		ret = kIOReturnNoMemory;
	} else {
		entry.apstMaxPS = NVMe::buildAPSTTable(*ctrl,
			entry.quirks & NVMe::nvme_quirks::NVME_QUIRK_NO_DEEPEST_PS, entry.ps_max_latency_us, *apstTable);

		if (entry.apstMaxPS == -1) {
			/* Nothing was sent to the controller, so this must not be reported as enabled */
			SYSLOG(Log::APST, "No usable non-operational states");
			ret = kIOReturnUnsupported;
		} else {
			DBGLOG(Log::APST, "Enabling APST: max PS = %d", entry.apstMaxPS);
			uint32_t dword11 {1};
			ret = NVMeFeatures(entry, NVMe::NVME_FEAT_AUTO_PST, &dword11, apstDesc, nullptr, true);
		}
	}

	apstDesc->release();
	return ret;
}

/**
 * Asks the controller whether APST is on. Get Features also returns the table for this feature, so a
 * buffer is mandatory: without one the controller would write it to address 0.
 */
IOReturn NVMeFixPlugin::APSTenabled(ControllerEntry& entry, bool& enabled) {
	auto desc = IOBufferMemoryDescriptor::withCapacity(sizeof(NVMe::nvme_feat_auto_pst), kIODirectionIn);
	if (!desc)
		return kIOReturnNoResources;

	uint32_t res {};
	auto ret = NVMeFeatures(entry, NVMe::NVME_FEAT_AUTO_PST, nullptr, desc, &res, false);
	desc->release();

	if (ret != kIOReturnSuccess)
		DBGLOG(Log::APST, "Failed to get features");
	else
		enabled = res & 1;
	return ret;
}

IOReturn NVMeFixPlugin::dumpAPST(ControllerEntry& entry, int npss) {
	assert(entry.controller);

	auto ret = kIOReturnSuccess;
	auto apstDesc = IOBufferMemoryDescriptor::withCapacity(sizeof(NVMe::nvme_feat_auto_pst),
														   kIODirectionIn);
	if (!apstDesc) {
		SYSLOG(Log::APST, "Failed to create APST table descriptor");
		return kIOReturnNoResources;
	}

	auto apstTable = static_cast<NVMe::nvme_feat_auto_pst*>(apstDesc->getBytesNoCopy());
	memset(apstTable, '\0', apstDesc->getLength());

	ret = NVMeFeatures(entry, NVMe::NVME_FEAT_AUTO_PST, nullptr, apstDesc, nullptr, false);
	if (ret != kIOReturnSuccess) {
		DBGLOG(Log::APST, "Failed to get features");
		goto fail;
	}

	for (int state = npss; state >= 0; state--)
		DBGLOG(Log::APST, "entry %d : 0x%llx", state, apstTable->entries[state]);

fail:
	if (apstDesc)
		apstDesc->release();
	return ret;
}
