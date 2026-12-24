//
// @file NVMeFix.cpp
//
// NVMeFix
//
// Copyright © 2019 acidanthera. All rights reserved.
//
// This program and the accompanying materials
// are licensed and made available under the terms and conditions of the BSD License
// which accompanies this distribution.  The full text of the license may be found at
// http://opensource.org/licenses/bsd-license.php
// THE PROGRAM IS DISTRIBUTED UNDER THE BSD LICENSE ON AN "AS IS" BASIS,
// WITHOUT WARRANTIES OR REPRESENTATIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED.

#include <IOKit/IOService.h>
#include <IOKit/IODMACommand.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/pci/IOPCIDevice.h>
#include <kern/assert.h>
#include <libkern/c++/OSMetaClass.h>

#include <Headers/kern_api.hpp>
#include <Headers/kern_disasm.hpp>
#include <Headers/kern_iokit.hpp>
#include <Headers/hde64.h>
#include <Headers/kern_util.hpp>
#include <Headers/plugin_start.hpp>

#include "Log.hpp"
#include "NVMeFixPlugin.hpp"

static NVMeFixPlugin plugin;

NVMeFixPlugin& NVMeFixPlugin::globalPlugin() {
	return plugin;
}

/**
 * This may be invoked before or after we get IOBSD mount notification, so in the both functions we
 * attempt to solve symbols and handle the controllers.
 */
void NVMeFixPlugin::processKext(void* that, KernelPatcher& patcher, size_t index, mach_vm_address_t,
								size_t) {
	auto plugin = static_cast<NVMeFixPlugin*>(that);
	assert(plugin);

	if (index != plugin->kextInfo.loadIndex)
		return;

	DBGLOG(Log::Plugin, "processKext %s", plugin->kextInfo.id);

	if (plugin->solveSymbols(patcher)) {
		atomic_store_explicit(&plugin->solvedSymbols, true, memory_order_release);
		plugin->handleControllers();
	}
}

bool NVMeFixPlugin::solveSymbols(KernelPatcher& kp) {
	auto idx = plugin.kextInfo.loadIndex;
	bool res = true;
	res &= (kextFuncs.IONVMeController.IssueIdentifyCommandNew.solve(kp, idx) ||
			kextFuncs.IONVMeController.IssueIdentifyCommand.solve(kp, idx)) &&
	kextFuncs.IONVMeController.ProcessSyncNVMeRequest.solve(kp, idx) &&
	(kextFuncs.IONVMeController.GetRequestNew.solve(kp, idx) ||
	 kextFuncs.IONVMeController.GetRequest.solve(kp, idx)) &&
	kextFuncs.AppleNVMeRequest.BuildCommandGetFeatures.solve(kp, idx) &&
	kextFuncs.AppleNVMeRequest.BuildCommandSetFeaturesCommon.solve(kp, idx) &&
	kextFuncs.IONVMeController.ReturnRequest.solve(kp, idx) &&
	kextFuncs.AppleNVMeRequest.GetStatus.solve(kp, idx) &&
	kextFuncs.AppleNVMeRequest.GetOpcode.solve(kp, idx) &&
	kextFuncs.AppleNVMeRequest.GenerateIOVMSegments.solve(kp, idx) &&
	kextFuncs.IONVMeController.FilterInterruptRequest.solve(kp, idx);

	/* mov eax, [rdi+0xA8] */
	res &= kextMembers.AppleNVMeRequest.result.fromFunc(kextFuncs.AppleNVMeRequest.GetStatus.fptr,
														 0x8b, 0, 7, 4) &&
	/* movzx eax, byte ptr [rdi+0x10A] */
		kextMembers.AppleNVMeRequest.command.fromFunc(kextFuncs.AppleNVMeRequest.GetOpcode.fptr,
												  0xf, 0, 7) &&
	/* mov [r14+0xC0], r15 (14.0+) or mov [rbx+0xC0], r15 (11.3-13.x) or mov [rbx+0xC0], r12 (<=11.2) */
		(kextFuncs.IONVMeController.IssueIdentifyCommandNew.fptr ?
		kextMembers.AppleNVMeRequest.prpDescriptor.fromFunc(kextFuncs.IONVMeController.IssueIdentifyCommandNew.fptr, 0x89, 7, getKernelVersion() >= KernelVersion::Sonoma ? 14 : 3) :
		 kextMembers.AppleNVMeRequest.prpDescriptor.fromFunc(kextFuncs.IONVMeController.IssueIdentifyCommand.fptr, 0x89, 4, 3));

	/* cmp byte ptr [rdi+269h], 0 */
	kextMembers.IONVMeController.ANS2MSIWorkaround.fromFunc(kextFuncs.IONVMeController.FilterInterruptRequest.fptr,
																0x80, 7, 7, 0, 32);

	if (res)
		kextMembers.AppleNVMeRequest.controller.offs = kextMembers.AppleNVMeRequest.result.offs - 12;

	res &= PM.solveSymbols(kp);
	if (!res)
		DBGLOG(Log::Plugin, "Failed to solve symbols");
	return res;
}

/**
 * This handler will be invoked when a media (whole disk or a partition) BSD node becomes registered.
 * We need to do two things now:
 * 1. Discover any undetected NVMe controllers.
 * 2. Try and solve symbols. If the relevant partition for symbol solving is not available, the call
 * will fail and we may succeed at next mount.
 * If we have all the symbols ready, we can proceed working with controllers.
 */
bool NVMeFixPlugin::matchingNotificationHandler(void* that, void* , IOService* service,
												IONotifier* notifier) {
	auto plugin = static_cast<NVMeFixPlugin*>(that);
	assert(plugin);
	assert(service);

	IOLockLock(plugin->lck);

	DBGLOG("nvmef", "matchingNotificationHandler for %s", service->getName());

	auto parent = service->getProvider();

	/* Typical depth is 9 on real setups */
	for (int i = 0; parent && i < controllerSearchDepth; i++) {
//		DBGLOG("nvmef", "Parent %s", parent->getName());

		if (parent->metaCast("IONVMeController")) {
			bool has = false;

			for (size_t i = 0; i < plugin->controllers.size(); i++)
				if (plugin->controllers[i]->controller == parent) {
					has = true;
					break;
				}

			if (!has) {
				auto entry = new ControllerEntry(parent);
				if (!entry) {
					SYSLOG(Log::Plugin, "Failed to allocate ControllerEntry memory");
					break;
				}
				if (!plugin->controllers.push_back(entry)) {
					SYSLOG(Log::Plugin, "Failed to insert ControllerEntry memory");
					ControllerEntry::deleter(entry);
					break;
				}
				break;
			}
		}

		parent = parent->getProvider();
	}

//	DBGLOG("nvmef", "Discovered %u controllers", plugin->controllers.size());

	IOLockUnlock(plugin->lck);

	if (atomic_load_explicit(&plugin->solvedSymbols, memory_order_acquire))
		plugin->handleControllers();

	return true;
}

void NVMeFixPlugin::handleControllers() {
	for (size_t i = 0; ; i++) {
		/* The list may grow meanwhile, but entries themselves stay valid */
		IOLockLock(lck);
		auto entry = i < controllers.size() ? controllers[i] : nullptr;
		IOLockUnlock(lck);
		if (!entry)
			break;

		IOLockLock(entry->lck);
		auto controller = entry->controller;
		if (controller) {
			controller->retain();
			handleController(*entry);
			controller->release();
		}
		IOLockUnlock(entry->lck);
	}
}

void NVMeFixPlugin::forceEnableASPM(IOService *device) {
	IOPCIDevice *pci = static_cast<IOPCIDevice *>(device->metaCast("IOPCIDevice"));
	if (!pci) return;

	uint32_t aspm = 0;
	auto prop = device->getProperty("pci-aspm-default");
	if (prop) {
		auto num = OSDynamicCast(OSNumber, prop);
		if (num != nullptr) {
			aspm = num->unsigned32BitValue();
		} else {
			auto data = OSDynamicCast(OSData, prop);
			if (data != nullptr && data->getLength() == sizeof(aspm))
				lilu_os_memcpy(&aspm, data->getBytesNoCopy(), sizeof(aspm));
		}
	}

	DBGLOG(Log::Plugin, "Activating ASPM on %s, currently %X", safeString(device->getName()), aspm);

	// Do not repeat what is already done.
	if ((aspm & ASPM_Mask) == ASPM_L1EntryEnabled) return;

	UInt8 offset = 0;
	if (!pci->findPCICapability(kIOPCICapabilityIDPCIExpress, &offset)) {
		SYSLOG(Log::Plugin, "NO PCIe capability support on %s", safeString(device->getName()));
		return;
	}

	offset += 0x10; // link control offset.

	IOPCIAddressSpace space = pci->space;
	space.es.registerNumExtended = 0;

	auto linkControl = pci->configRead16(space, offset);
	pci->configWrite16(space, offset, (linkControl & ~ASPM_Mask) | ASPM_L1EntryEnabled);
	auto newLinkControl = pci->configRead16(space, offset);
	DBGLOG(Log::Plugin, "ASPM transition on %s from %X to %X", safeString(device->getName()), linkControl, newLinkControl);
	pci->setProperty("pci-aspm-custom", newLinkControl, 32);
}

void NVMeFixPlugin::handleController(ControllerEntry& entry) {
	assert(entry.controller);

	if (entry.processed)
		return;

	/* No error signaling -- just ACK the discovery to notification handler */
	entry.processed = true;

	uint32_t vendor {};
	propertyFromParent(entry.controller, "vendor-id", vendor);
	if (vendor == 0x106b || entry.controller->metaCast("AppleNVMeController")) {
		SYSLOG(Log::Plugin, "Ignoring Apple controller");
		return;
	}

	/**
	 * Force enable ASPM when the user cannot provide device properties.
	 */
	if (checkKernelArgument("-nvmefaspm")) {
		auto ssd = OSDynamicCast(IOService, entry.controller->getParentEntry(gIOServicePlane));
		if (ssd) {
			forceEnableASPM(ssd);
			auto bridge = OSDynamicCast(IOService, ssd->getParentEntry(gIODTPlane));
			if (bridge)
				forceEnableASPM(bridge);
		}
	}

	/**
	 * Force enable ANS2MSIWorkaround.
	 *
	 * We would often get a panic with I/O Read command timeout on VMware and Samsung PM981.
	 * Some investigation showed that CQ head entry phase and CQ phase would mismatch.
	 * This implies there is a race such that CQ head gets updated to point to an entry with inverted
	 * phase.
	 * Since FilterIRQ detects phase mismatch, it does not schedule HandleIRQ at the workloop of NVMe
	 * controller, so a request is never handled and we get a timeout. If Filter and Handle IRQ calls can
	 * possibly race, this may happen because HandleIRQ does not manage to update CQ phase in time before
	 * FilterIRQ phase check is scheduled, observing the old phase. This is the case in situation where
	 * two FilterIRQ calls happen with no HandleIRQ in between where the controller was too slow to
	 * notice INTMS being set.
	 * Normally, IRQ is masked just before HandleIRQ is scheduled in FilterIRQ, and unmasked when
	 * HandleIRQ is done. IONVMeController::ANS2MSIWorkaround forces IRQ to be masked at the very
	 * start of FilterIRQ instead so that FilterIRQ does not race with itself. This seems to eliminate
	 * the timeouts.
	 **/
	if (kextMembers.IONVMeController.ANS2MSIWorkaround.has()) {
		kextMembers.IONVMeController.ANS2MSIWorkaround.get(entry.controller) = 1;
	} else {
		DBGLOG(Log::Plugin, "Ignoring ANS2 workaround patch on newer system");
	}

	/* First get quirks based on PCI device */
	entry.quirks = NVMe::quirksForController(entry.controller);
	propertyFromParent(entry.controller, "ps-max-latency-us", entry.ps_max_latency_us);

	IOBufferMemoryDescriptor* identifyDesc {nullptr};

	if (identify(entry, identifyDesc) != kIOReturnSuccess || !identifyDesc) {
		SYSLOG(Log::Plugin, "Failed to identify controller");
		return;
	}

	auto ctrl = reinterpret_cast<NVMe::nvme_id_ctrl*>(identifyDesc->getBytesNoCopy());
	if (!ctrl) {
		DBGLOG(Log::Plugin, "Failed to get identify buffer bytes");
		if (identifyDesc)
			identifyDesc->release();
		return;
	}

	entry.identify = identifyDesc;

	/* Get additional quirks based on identify data */
	entry.quirks |= NVMe::quirksForController(ctrl->vid, ctrl->mn, ctrl->fr);

	entry.controller->setProperty("quirks", static_cast<unsigned long long>(entry.quirks), 8 * sizeof(entry.quirks));

#ifdef DEBUG
	char mn[40];
	lilu_os_memcpy(mn, ctrl->mn, sizeof(mn));
	mn[sizeof(mn) - 1] = '\0';

	DBGLOG(Log::Plugin, "Identified model %s (vid 0x%x)", mn, ctrl->vid);
#endif

	if (!enableAPST(entry, ctrl))
		SYSLOG(Log::APST, "Failed to enable APST");
	entry.apstWanted = entry.apste;

	if (!PM.init(entry, ctrl, entry.apste))
		SYSLOG(Log::PM, "Failed to initialise power management");

	publishDiagnostics(entry, ctrl);
}

/**
 * Read-only summary for ioreg: "NVMeFix" on the controller. "APST Confirmed" is what the controller itself
 * answers, as opposed to "apst", which only says that our command succeeded. HMB sizes are what the
 * controller asks for; nothing here enables it.
 */
void NVMeFixPlugin::publishDiagnostics(ControllerEntry& entry, const NVMe::nvme_id_ctrl* ctrl) {
	auto dict = OSDictionary::withCapacity(8);
	if (!dict)
		return;

	auto setObject = [dict](const char* key, OSObject* value) {
		if (value) {
			dict->setObject(key, value);
			value->release();
		}
	};
	auto setNumber = [&setObject](const char* key, uint64_t value) {
		setObject(key, OSNumber::withNumber(value, 64));
	};

	bool enabled {false};
	auto known = ctrl->apsta && APSTenabled(entry, enabled) == kIOReturnSuccess;
	setObject("APST Confirmed", OSString::withCString(!known ? "unknown" : enabled ? "on" : "off"));
	if (entry.apste)
		setNumber("APST Deepest State", entry.apstMaxPS);
	setObject("Timeout Workaround", OSString::withCString(
		kextMembers.IONVMeController.ANS2MSIWorkaround.has() ? "on" : "unavailable"));
	/* Both fields are in 4 KiB units; 0 preferred means that the controller has no use for HMB */
	setNumber("HMB Preferred KiB", static_cast<uint64_t>(ctrl->hmpre) * 4);
	setNumber("HMB Minimum KiB", static_cast<uint64_t>(ctrl->hmmin) * 4);

	auto states = OSArray::withCapacity(8);
	if (states) {
		for (unsigned i = 0; i <= ctrl->npss && i < arrsize(ctrl->psd); i++) {
			char line[96];
			snprintf(line, sizeof(line), "PS%u %s, entry %u us, exit %u us", i,
				ctrl->psd[i].flags & NVMe::NVME_PS_FLAGS_NON_OP_STATE ? "idle" : "active",
				ctrl->psd[i].entry_lat, ctrl->psd[i].exit_lat);
			auto str = OSString::withCString(line);
			if (str) {
				states->setObject(str);
				str->release();
			}
		}
		setObject("Power States", states);
	}

	entry.controller->setProperty("NVMeFix", dict);
	dict->release();
}

IOReturn NVMeFixPlugin::identify(ControllerEntry& entry, IOBufferMemoryDescriptor*& desc) {
	IOReturn ret = kIOReturnSuccess;

	uint8_t* data {nullptr};
	bool prepared {false};

	desc = IOBufferMemoryDescriptor::withCapacity(sizeof(NVMe::nvme_id_ctrl), kIODirectionIn);

	if (!desc) {
		SYSLOG(Log::Plugin, "Failed to init descriptor");
		ret = kIOReturnNoResources;
		goto fail;
	}
	data = static_cast<uint8_t*>(desc->getBytesNoCopy());
	memset(data, '\0', desc->getLength());

	ret = desc->prepare();
	if (ret != kIOReturnSuccess) {
		SYSLOG(Log::Plugin, "Failed to prepare descriptor");
		goto fail;
	}
	prepared = true;

	if (kextFuncs.IONVMeController.IssueIdentifyCommandNew.fptr)
		ret = kextFuncs.IONVMeController.IssueIdentifyCommandNew(entry.controller, desc, 0, false);
	else
		ret = kextFuncs.IONVMeController.IssueIdentifyCommand(entry.controller, desc, nullptr, 0);
	if (ret != kIOReturnSuccess) {
		SYSLOG(Log::Plugin, "issueIdentifyCommand failed");
		goto fail;
	}

fail:
	if (prepared)
		desc->complete();
	if (ret != kIOReturnSuccess && desc)
		desc->release();
	return ret;
}

IOReturn NVMeFixPlugin::NVMeFeatures(ControllerEntry& entry, unsigned fid, unsigned* dword11,
										IOBufferMemoryDescriptor* desc, uint32_t* res, bool set) {
	if (desc) {
		auto ret = desc->prepare();
		if (ret != kIOReturnSuccess) {
			SYSLOG(Log::Feature, "Failed to prepare buffer");
			return ret;
		}
	}

	void *req;
	if (kextFuncs.IONVMeController.GetRequestNew.fptr)
		req = kextFuncs.IONVMeController.GetRequestNew(entry.controller, 1, 0); /* Set 0b10 to tickle */
	else
		req = kextFuncs.IONVMeController.GetRequest(entry.controller, 1); /* Set 0b10 to tickle */

	auto ret = kIOReturnSuccess;
	if (!req) {
		DBGLOG(Log::Feature, "IONVMeController::GetRequest failed");
		ret = kIOReturnNoResources;
	} else {
		auto dma = reinterpret_cast<IODMACommand*>(req);
		bool dmaPrepared {false};

		if (desc)
			ret = dma->setMemoryDescriptor(desc);

		if (ret == kIOReturnSuccess) {
			if (set)
				kextFuncs.AppleNVMeRequest.BuildCommandSetFeaturesCommon(req, fid);
			else
				kextFuncs.AppleNVMeRequest.BuildCommandGetFeatures(req, fid);

			if (dword11)
				kextMembers.AppleNVMeRequest.command.get(req).features.dword11 = *dword11;

			if (desc) {
				kextMembers.AppleNVMeRequest.prpDescriptor.get(req) = desc;
				ret = dma->prepare(0, desc->getLength());
				dmaPrepared = ret == kIOReturnSuccess;
				if (dmaPrepared)
					ret = kextFuncs.AppleNVMeRequest.GenerateIOVMSegments(req, 0, desc->getLength());
			}
		}

		if (ret != kIOReturnSuccess)
			DBGLOG(Log::Feature, "Failed to set up DMA with 0x%x", ret);
		else {
			kextMembers.AppleNVMeRequest.controller.get(req) = entry.controller;

			ret = kextFuncs.IONVMeController.ProcessSyncNVMeRequest(entry.controller, req);
			if (ret != kIOReturnSuccess)
				DBGLOG(Log::Feature, "ProcessSyncNVMeRequest failed");
			else if (res)
				*res = kextMembers.AppleNVMeRequest.result.get(req);
		}

		if (dmaPrepared)
			dma->complete();
		/* The request comes from a fixed pool, so it goes back on every path */
		kextFuncs.IONVMeController.ReturnRequest(entry.controller, req);
	}

	if (desc)
		desc->complete();

	return ret;
}

/* Notifications are serialized for a single controller, so we don't have to sync with removal */
bool NVMeFixPlugin::terminatedNotificationHandler(void* that, void* , IOService* service,
												IONotifier* notifier) {
	auto plugin = static_cast<NVMeFixPlugin*>(that);
	assert(plugin);
	assert(service && service->metaCast("IONVMeController"));

	IOLockLock(plugin->lck);
	auto entry = plugin->entryForController(service);
	IOLockUnlock(plugin->lck);
	if (!entry)
		return false;

	/* Detach everything under the entry lock, then tear it down outside: PMstop waits for our PM callbacks,
	 * and powerStateDidChangeTo takes this lock. */
	IOLockLock(entry->lck);
	auto pm = entry->pm;
	auto powerStates = entry->powerStates;
	auto identify = entry->identify;
	entry->controller = nullptr;
	entry->pm = nullptr;
	entry->powerStates = nullptr;
	entry->nstates = 0;
	entry->identify = nullptr;
	entry->apste = entry->apstWanted = false;
	IOLockUnlock(entry->lck);

	if (powerStates)
		atomic_fetch_sub_explicit(&plugin->activePMCount, 1, memory_order_release);
	if (pm) {
		service->deRegisterInterestedDriver(pm);
		pm->PMstop();
		pm->release();
	}
	delete[] powerStates;
	OSSafeReleaseNULL(identify);

	return false;
}

/**
 * NOTE: We are in kmod context, not IOService. This works fine as long as we publish our personality
 * in Info.plist to match something in ioreg, but specify a non-existing IOClass so that IOKit attempts
 * to load us anyway. It is otherwise unsafe to use matching notifications from kmod when we have a
 * living IOService.
 */
void NVMeFixPlugin::init() {
	LiluAPI::Error err;

	if (!(lck = IOLockAlloc())) {
		SYSLOG(Log::Plugin, "Failed to alloc lock");
		goto fail;
	}

	atomic_store_explicit(&solvedSymbols, false, memory_order_relaxed);

	matchingNotifier = IOService::addMatchingNotification(gIOPublishNotification,
							IOService::serviceMatching("IOMediaBSDClient"),
							matchingNotificationHandler,
						    this);
	if (!matchingNotifier) {
		SYSLOG(Log::Plugin, "Failed to register for matching notification");
		goto fail;
	}

	terminationNotifier = IOService::addMatchingNotification(gIOTerminatedNotification,
							IOService::serviceMatching("IONVMeController"),
							terminatedNotificationHandler,
						    this);
	if (!terminationNotifier) {
		SYSLOG(Log::Plugin, "Failed to register for termination notification");
		goto fail;
	}

	DBGLOG(Log::Plugin, "Registered for matching notifications");

	err = lilu.onKextLoad(&kextInfo, 1, NVMeFixPlugin::processKext, this);
	if (err != LiluAPI::Error::NoError) {
		SYSLOG(Log::Plugin, "Failed to register kext load cb");
		goto fail;
	}

	return;
fail:
	/* remove() waits for running handlers, and they use lck */
	if (matchingNotifier)
		matchingNotifier->remove();
	if (terminationNotifier)
		terminationNotifier->remove();
	matchingNotifier = terminationNotifier = nullptr;
	if (lck)
		IOLockFree(lck);
	lck = nullptr;
}

void NVMeFixPlugin::deinit() {
	/* This kext is not unloadable */
	panic("nvmef: deinit called");
}

NVMeFixPlugin::ControllerEntry* NVMeFixPlugin::entryForController(IOService* controller) const {
	for (size_t i = 0; i < controllers.size(); i++)
		if (controllers[i]->controller == controller)
			return controllers[i];
	return nullptr;
}

static const char *bootargOff[] {
	"-nvmefoff"
};

static const char *bootargDebug[] {
	"-nvmefdbg"
};

PluginConfiguration ADDPR(config) {
	xStringify(PRODUCT_NAME),
	parseModuleVersion(xStringify(MODULE_VERSION)),
	LiluAPI::AllowNormal | LiluAPI::AllowInstallerRecovery,
	bootargOff,
	arrsize(bootargOff),
	bootargDebug,
	arrsize(bootargDebug),
	nullptr,
	0,
	KernelVersion::Mojave,
	KernelVersion::Tahoe,
	[]() {
		NVMeFixPlugin::globalPlugin().init();
	}
};
