// SPDX-License-Identifier: MIT
// Copyright (c) 2026 The RadioFoundry Authors
// The NXDN mode module of the Codeplug Editor (docs/spec/nxdn-codeplug.md): kind 4 (conventional) on the channel-mode
// layer (channelmodes.js). Bytes to fields and back, and the fields the pages show, as data. Talk targets are the
// contact list's: a group contact is a group, a private one a unit.

import { u8, u16, put16, grow, hex, unhex } from "./modebytes.js";
import { randomAesKey } from "./mode_aes.js";

export const RAN_MAX = 63, TX_RAN_SET = 0x80, TX_RAN_DEFAULT = 1, RATE_4800 = 0x04;
// A traffic key's cipher (3): the scrambler's seed or an AES-256 key (TS 1-D), the VCALL's cipher numbers
export const SCRAMBLER = 1, AES = 3;
const SEED_MAX = 32767, AES_KEY_BYTES = 32;
export const UNIT_MAX = 65519, ID_ALL = 0xFFFF;

// The TX RAN a block that leaves it unset sends: the RX RAN, RAN 1 when that is every RAN (0)
const txDefault = (rx) => (rx !== 0 ? rx : TX_RAN_DEFAULT);

// A group is 1 to 65535 and a unit 1 to 65519: a contact out of range calls group 1 (2)
function targetRange(c, problem) {
	const t = c.contact && typeof c.contact === "object" ? c.contact : null;
	if (t && t.type === "group" && t.id > 0xFFFF) problem.warn("contact", "nxdn_group_range");
	if (t && t.type === "private" && t.id > UNIT_MAX) problem.warn("contact", "nxdn_unit_range", { max: UNIT_MAX });
}

// --- Conventional channel (2) ---

export function decodeConv(b) {
	const f = u8(b, 0);
	let rx = u8(b, 1);
	if (rx > RAN_MAX) rx = 0;
	const t = u8(b, 2);
	return {
		rate9600: (f & RATE_4800) === 0,
		squelch: (f & 3) === 1 ? 1 : 0,
		rxRan: rx,
		...(b?.length >= 5 && u8(b, 3) === SCRAMBLER ? { txKeyId: u8(b, 4) } : {}),
		...(b?.length >= 5 && u8(b, 3) === AES ? { txKeyId: u8(b, 4), txAes: true } : {}),
		txRan: (t & 0xC0) === TX_RAN_SET ? t & RAN_MAX : txDefault(rx),
	};
}

export function encodeConv(p, prev = null) {
	const v = grow(prev, p.txKeyId != null ? 5 : 3);
	const rx = p.rxRan >= 0 && p.rxRan <= RAN_MAX ? p.rxRan : 0;
	v[0] = (v[0] & ~7) | (p.squelch === 1 ? 1 : 0) | (p.rate9600 ? 0 : RATE_4800);
	v[1] = rx;
	v[2] = p.txRan === txDefault(rx) ? 0 : TX_RAN_SET | (p.txRan & RAN_MAX);
	if (p.txKeyId != null) {
		v[3] = p.txAes ? AES : SCRAMBLER;
		v[4] = p.txKeyId;
	} else if (v.length >= 5 && (v[3] === SCRAMBLER || v[3] === AES)) {
		v.fill(0, 3, 5);
	}
	return v;
}

// The radio-wide record (1): {unitId: 0 = the radio's DMR ID where it fits, else 1}
export function decodeUnit(b) {
	const id = b && b.length >= 2 ? u16(b, 0) : 0;
	return { unitId: id >= 1 && id <= UNIT_MAX ? id : 0 };
}

// The unit ID a radio with this DMR ID uses when the record leaves it unset (1)
export const unitFallback = (dmrId) => (dmrId >= 1 && dmrId <= UNIT_MAX ? dmrId : 1);

const ranField = (key, label, extra) => ({ key, label, type: "int", min: 0, max: RAN_MAX, ...extra });

// The channel's system's key of this ID
const keyOf = (c, id) => (c.system?.trafficKeys ?? []).find((k) => k.id === id);

export const nxdnKind = {
	id: 4,
	feature: "NXDN",
	systemType: 4,
	optionalSystem: true,
	txKeyOptions(c) {
		return (c.system?.trafficKeys ?? []).map(({ id }) => id).sort((a, b) => a - b);
	},
	// the channel sends with its key's cipher: AES for an AES key, else the scrambler
	txKeyParams(c, id) {
		return keyOf(c, id)?.cipher === AES ? { txAes: true } : {};
	},
	txKeyLabel(c, id, t) {
		const k = keyOf(c, id);
		return k ? t(k.cipher === AES ? "editor.nxdn.key_aes" : "editor.nxdn.key_scrambler", { id }) : String(id);
	},
	contacts: true,
	ownFreqs: true,
	defaultTx: true,
	recordFields: ["contact", "dmrId"],
	flags: {},
	// in the params only when set: the traffic key the channel transmits with
	optionalParams: ["txKeyId", "txAes"],
	newParams: () => ({ rate9600: true, squelch: 0, rxRan: 0, txRan: TX_RAN_DEFAULT }),
	decode: decodeConv,
	encode: encodeConv,
	fields: () => [
		{ key: "rate9600", label: "editor.nxdn.rate", type: "select", options: () => [[true, "editor.nxdn.rate9600"], [false, "editor.nxdn.rate4800"]] },
		{ key: "squelch", label: "editor.nxdn.squelch", type: "select", options: () => [[0, "editor.nxdn.squelch0"], [1, "editor.nxdn.squelch1"]] },
		ranField("rxRan", "editor.nxdn.rx_ran", { help: "editor.nxdn.ran_any" }),
		// blank: the RX RAN, RAN 1 when that is every RAN
		ranField("txRan", "editor.nxdn.tx_ran", { blank: (p) => txDefault(p.rxRan) }),
	],
	// a transmit key picked: the channel transmits scrambled (Clear: not)
	encryptsTx: (c, p) => p?.txKeyId != null,
	validate(c, p, problem) {
		targetRange(c, problem);
		if (p?.txKeyId != null && !this.txKeyOptions(c).includes(p.txKeyId))
			problem.err("txKeyId", "nxdn_missing_tx_key");
		else if (p?.txKeyId != null && (keyOf(c, p.txKeyId).cipher === AES) !== !!p.txAes)
			problem.err("txKeyId", "nxdn_tx_key_cipher");
		if (c.dmrId > UNIT_MAX) problem.warn("dmrId", "nxdn_unit_range", { max: UNIT_MAX });
	},
	settings: {
		key: "nxdn",
		decode: decodeUnit,
		encode: (s, prev) => {
			if (!s.unitId) return null;
			const v = grow(prev, 2);
			put16(v, 0, s.unitId);
			return v;
		},
		fields: [{ key: "unitId", label: "editor.nxdn.unit_id", type: "int", min: 0, max: UNIT_MAX, blank: 0, help: "editor.nxdn.unit_id_help" }],
		validate() {},
	},
};

export const nxdnSystem = {
	id: 4,
	label: "editor.nxdn.system_type",
	idLen: 0,
	conventional: true,
	ownIdMax: UNIT_MAX,
	defaultTx: true,
	classes: [],
	newFields: () => ({}),
	decode: () => ({}),
	encode: (_, prev) => grow(prev, 0),
	fields: () => [],
	identity: () => "",
	ownedKeys: () => [],
	validate() {},
	// Record: system, cipher, key ID (u16), flags, then the scrambler's seed (u16) or the 32 AES key bytes. A column
	// with when applies only to the rows it names: the seed to a scrambler key, the AES key to an AES one
	traffic: {
		max: 64,
		labels: { show: "editor.nxdn.show_keys" },
		columns: [
			{ key: "id", label: "editor.nxdn.key_id", type: "int", min: 0, max: RAN_MAX },
			{ key: "cipher", label: "editor.nxdn.cipher", type: "select", default: SCRAMBLER,
				options: () => [[SCRAMBLER, "editor.nxdn.cipher_scrambler"], [AES, "editor.nxdn.cipher_aes"]] },
			{ key: "seed", label: "editor.nxdn.seed", type: "int", min: 1, max: SEED_MAX, secret: true,
				when: (r) => (r.cipher ?? SCRAMBLER) === SCRAMBLER },
			{ key: "key", label: "editor.nxdn.aes_key", type: "hexbytes", bytes: AES_KEY_BYTES, secret: true,
				generate: () => randomAesKey(), when: (r) => r.cipher === AES },
		],
		decode(v) {
			const id = v.length >= 5 ? u16(v, 2) : RAN_MAX + 1;
			if (id > RAN_MAX) return null;
			if (v.length === 7 && v[1] === SCRAMBLER) {
				const seed = u16(v, 5);
				return seed >= 1 && seed <= SEED_MAX ? { id, cipher: SCRAMBLER, seed, flags: v[4] } : null;
			}
			if (v.length === 5 + AES_KEY_BYTES && v[1] === AES) return { id, cipher: AES, key: hex(v.subarray(5)), flags: v[4] };
			return null;
		},
		encode(system, { id, cipher = SCRAMBLER, seed, key, flags = 0 }) {
			if (cipher === AES) {
				const bytes = unhex(key);
				if (bytes?.length !== AES_KEY_BYTES) throw new Error("Invalid NXDN AES key");
				const v = new Uint8Array(5 + AES_KEY_BYTES);
				v.set([system, AES, 0, 0, flags]);
				put16(v, 2, id);
				v.set(bytes, 5);
				return v;
			}
			const v = Uint8Array.of(system, SCRAMBLER, 0, 0, flags, 0, 0);
			put16(v, 2, id);
			put16(v, 5, seed);
			return v;
		},
	},
};
