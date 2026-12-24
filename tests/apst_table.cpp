// Host test: clang++ -std=c++17 -Wall -fsanitize=address,undefined -INVMeFix tests/apst_table.cpp -o /tmp/apst_table && /tmp/apst_table
#include <cassert>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <random>
#include <uuid/uuid.h>
#include "apst_table.hpp"
using namespace NVMe;

// The loop as it was before it moved to apst_table.hpp
static int reference(const nvme_id_ctrl& c, bool noDeepest, uint64_t maxLat, nvme_feat_auto_pst& t) {
	memset(&t, 0, sizeof(t));
	int max_ps = -1; uint64_t target = 0;
	for (int s = c.npss; s >= 0; s--) {
		if (target) t.entries[s] = target;
		if (s == c.npss && noDeepest) continue;
		if (!(c.psd[s].flags & NVME_PS_FLAGS_NON_OP_STATE)) continue;
		uint64_t ex = c.psd[s].exit_lat;
		if (ex > maxLat) continue;
		uint64_t ms = ex + c.psd[s].entry_lat + 19; ms /= 20;
		if (ms > (1ull << 24) - 1) ms = (1ull << 24) - 1;
		target = (s << 3ull) | (ms << 8ull);
		if (max_ps == -1) max_ps = s;
	}
	return max_ps;
}

int main() {
	// Offsets from the NVMe specification, Identify Controller
	static_assert(sizeof(nvme_id_ctrl) == 4096 && offsetof(nvme_id_ctrl, mdts) == 77, "");
	static_assert(offsetof(nvme_id_ctrl, npss) == 263 && offsetof(nvme_id_ctrl, apsta) == 265, "");
	static_assert(offsetof(nvme_id_ctrl, hmpre) == 272 && offsetof(nvme_id_ctrl, hmmin) == 276, "");
	static_assert(offsetof(nvme_id_ctrl, psd) == 2048 && sizeof(nvme_id_power_state) == 32, "");
	static_assert(sizeof(nvme_feat_auto_pst) == 256, "");

	nvme_id_ctrl c {}; nvme_feat_auto_pst t {}, r {};
	auto empty = [&] { for (auto e : t.entries) if (e) return false; return true; };

	// Only operational states: nothing to enable
	c.npss = 2;
	assert(buildAPSTTable(c, false, 100000, t) == -1 && empty());

	// Typical SSD: PS3 and PS4 idle
	c.npss = 4;
	c.psd[3].flags = c.psd[4].flags = NVME_PS_FLAGS_NON_OP_STATE;
	c.psd[3].entry_lat = 5000; c.psd[3].exit_lat = 10000;
	c.psd[4].entry_lat = 5000; c.psd[4].exit_lat = 45000;
	assert(buildAPSTTable(c, false, 100000, t) == 4);
	assert(t.entries[4] == 0 && t.entries[3] == (4u << 3 | 2500u << 8) && t.entries[0] == (3u << 3 | 750u << 8));
	// Deepest state quirked off, or too slow
	assert(buildAPSTTable(c, true, 100000, t) == 3 && t.entries[3] == 0);
	assert(buildAPSTTable(c, false, 20000, t) == 3);
	assert(buildAPSTTable(c, false, 1000, t) == -1 && empty());
	// A nonsensical NPSS must not index past the table
	c.npss = 255;
	assert(buildAPSTTable(c, false, 100000, t) == -1 && empty());

	std::mt19937 g(1);
	for (int i = 0; i < 200000; i++) {
		c.npss = g() % 32;
		for (auto& p : c.psd) { p.flags = g() & 3; p.entry_lat = g() >> (g() % 32); p.exit_lat = g() >> (g() % 32); }
		bool q = g() & 1; uint64_t m = g() % 200000;
		int a = buildAPSTTable(c, q, m, t), b = reference(c, q, m, r);
		assert(a == b && !memcmp(&t, &r, sizeof(t)));
	}
	puts("PASS apst_table: layout, no usable state, quirk, latency limit, bad npss, 200000 tables equal to the old code");
}
