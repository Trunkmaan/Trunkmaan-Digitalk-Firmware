// SPDX-License-Identifier: MIT
// Copyright (c) 2026 The RadioFoundry Authors
// A conventional NXDN voice call (nxdn.h): on receive, the frames of nxdn_rx.c become a call with its fields and its
// voice frames in order; on transmit, the frames are built and released symbol by symbol. Section numbers are NXDN
// TS 1-B's (Basic Operation) where the text says so, else TS 1-A's.

#include "nxdn.h"
#include "config.h"
#if CONFIG_NXDN_SCRAMBLER
#include "nxdn_scramble.h"
#endif
#if CONFIG_NXDN_AES
#include "nxdn_aes.h"
#endif

#include <string.h>

static uint8_t bit_get(const uint8_t *p, uint16_t i)
{
	return (uint8_t)((p[i >> 3] >> (7 - (i & 7))) & 1);
}

static void bit_put(uint8_t *p, uint16_t i, uint8_t b)
{
	uint8_t m = (uint8_t)(0x80u >> (i & 7));

	p[i >> 3] = (uint8_t)(b ? (p[i >> 3] | m) : (p[i >> 3] & ~m));
}

// ── Receive ──
#if CONFIG_NXDN_AES
// AES sessions (docs/spec/nxdn.md 5.1). The seed of the session in hand is known once a VCALL_IV gave it (the
// header's, or a superframe's for the session after); each session after that follows from the one before. The
// session's keystream is made when the call's key is in
static void aes_reset(nxdn_call_rx_t *c)
{
	nxdn_aes_session_clear(&c->aes_ses);
	c->aes_have_next = false;
	c->aes_cur_ok = false;
	c->aes_sf = -1;
	c->aes_part = -1;
}

void nxdn_call_rx_aes_key(nxdn_call_rx_t *c, const aes256_ctx_t *aes)
{
	c->aes = aes;
	nxdn_aes_session_clear(&c->aes_ses);	// made again from the session's seed with this key
}

// A superframe began: the second of a session follows the first; after the second, the next session's seed is the
// one the session in hand leads to (TS 1-D 5.3.3.2), else the one its VCALL_IV gave
static void aes_superframe(nxdn_call_rx_t *c)
{
	if (c->aes_sf == 0) {
		c->aes_sf = 1;
		return;
	}
	if (c->aes_sf != 1)
		return;
	if (c->aes_cur_ok) {
		uint64_t next = nxdn_aes_seed_next(c->aes_cur);

		if (c->aes_have_next && c->aes_next != next)
			c->aes_resync++;
		c->aes_cur = next;
	} else if (c->aes_have_next) {
		c->aes_cur = c->aes_next;
		c->aes_cur_ok = true;
	}
	nxdn_aes_session_clear(&c->aes_ses);
	c->aes_have_next = false;
	c->aes_sf = 0;
}

// A superframe's whole SACCH message says where it is: a VCALL in the first of a session, a VCALL_IV in the second.
// A place other than counted (superframes lost) drops the session until the next VCALL_IV gives one
static void aes_place(nxdn_call_rx_t *c, int8_t sf)
{
	if (c->aes_sf == sf)
		return;
	if (c->aes_sf >= 0) {
		c->aes_resync++;
		c->aes_cur_ok = false;
		nxdn_aes_session_clear(&c->aes_ses);
	}
	c->aes_sf = sf;
}

// Decrypt VCH n of a superframe frame whose SACCH says its part; false: held
static bool aes_voice(nxdn_call_rx_t *c, uint8_t part, uint8_t n, uint8_t ehr[NXDN_EHR_BYTES])
{
	if (!c->aes || c->aes_sf < 0 || !c->aes_cur_ok)
		return false;
	if (!c->aes_ses.ready || c->aes_ses.seed != c->aes_cur)
		nxdn_aes_session(&c->aes_ses, c->aes, c->aes_cur);
	return nxdn_aes_vch(&c->aes_ses, (uint8_t)c->aes_sf, part, n, ehr);
}
#endif

static void call_start(nxdn_call_rx_t *c, const nxdn_rx_frame_t *f, bool late)
{
	memset(&c->call, 0, sizeof c->call);
	c->sf_vcall_seen = false;
	c->ran_next = 0;
#if CONFIG_NXDN_AES
	aes_reset(c);
#endif
	c->call.late = late;
	c->call.ran = f->sacch_errs >= 0 ? NXDN_SR_RAN(f->sacch[0]) : c->rx.ran;
	c->call.rssi_dbm = f->rssi_dbm;
	c->active = true;
	c->rx.in_call = true;
	c->stats.calls++;
	if (c->sink->start)
		c->sink->start(&c->call, c->ctx);
}

static void call_end(nxdn_call_rx_t *c)
{
	c->sf_parts = 0;
	c->sf_next = -1;
	c->rx.in_call = false;
	if (!c->active)
		return;
	c->active = false;
	if (c->sink->end)
		c->sink->end(c->ctx);
}

// Voice that can be played: the call's VCALL is in (a late entry waits for a whole superframe of SACCH, TS 1-B
// 4.1.6), clear (TS 1-B 4.1.7: encrypted voice is noise without the key) and half rate (the vocoder's)
static bool playable(const nxdn_call_rx_t *c)
{
	const nxdn_call_t *call = &c->call;
	uint8_t mode = call->vcall.voice_opt & 7;

	bool clear = !call->iv && call->vcall.cipher == NXDN_CIPHER_NONE;
	bool scrambled = !call->iv && CONFIG_NXDN_SCRAMBLER && call->vcall.cipher == NXDN_CIPHER_SCRAMBLE && c->scramble_key;
	bool aes = false;
#if CONFIG_NXDN_AES
	aes = call->vcall.cipher == NXDN_CIPHER_AES && c->aes;
#endif

	return call->have_vcall && (clear || scrambled || aes || c->play_encrypted) &&
	       (mode == NXDN_VOICE_4800_EHR || mode == NXDN_VOICE_9600_EHR);
}

// A layer 3 message from a FACCH1 or a superframe's SACCH. head: from a call's first frame (non-superframe); weak:
// the superframe's SACCH message (sf_vcall)
static void on_msg(nxdn_call_rx_t *c, const nxdn_rx_frame_t *f, const uint8_t *msg, bool head, bool weak)
{
	nxdn_vcall_t v;

	switch (nxdn_msg_type(msg)) {
	case NXDN_MSG_VCALL:
		if (!nxdn_vcall_parse(msg, &v))
			return;
#if CONFIG_NXDN_AES
		if (weak && c->active)
			aes_place(c, 0);
#endif
		if (weak && c->active && c->call.have_vcall) {
			bool confirmed = c->sf_vcall_seen && !memcmp(&v, &c->sf_vcall, sizeof v);
			bool same = !memcmp(&v, &c->call.vcall, sizeof v);
			c->sf_vcall = v;
			c->sf_vcall_seen = !same && !confirmed;
			if (!same && !confirmed)
				return;
		}
		// A header after voice: a new call whose start the old one's release was lost before
		if (c->active && head && c->call.have_vcall && memcmp(&v, &c->call.vcall, sizeof v))
			call_end(c);
		if (!c->active)
			call_start(c, f, !head);
		if (!c->call.have_vcall || memcmp(&v, &c->call.vcall, sizeof v)) {
			c->call.vcall = v;
			c->call.have_vcall = true;
			if (c->sink->update)
				c->sink->update(&c->call, c->ctx);
		}
		break;
	case NXDN_MSG_VCALL_IV:
#if CONFIG_NXDN_AES
		// The header's is the first session's seed, a superframe's the next session's; one in a FACCH1 of a
		// superframe frame has no place in the sessions
		if (c->active && (head || weak)) {
			c->aes_next = nxdn_vcall_iv_seed(msg);
			c->aes_have_next = true;
			if (head) {
				c->aes_cur_ok = false;
				c->aes_sf = 1;		// the first superframe starts a session
			} else {
				aes_place(c, 1);
			}
		}
#endif
		// DES and AES calls send it (TS 1-B 4.1.5): the call is encrypted whatever else is lost
		if (c->active && !c->call.iv) {
			c->call.iv = true;
			if (c->sink->update)
				c->sink->update(&c->call, c->ctx);
		}
		break;
	case NXDN_MSG_TX_REL:
		call_end(c);
		break;
	default:
		break;
	}
}

// One SACCH of a superframe: its 18 bits go to their part of the message, which is whole once the four came in order
static void sf_part(nxdn_call_rx_t *c, const nxdn_rx_frame_t *f)
{
	uint8_t part = NXDN_SR_PART(f->sacch[0]);

	if (part == 0) {
		memset(c->sf, 0, sizeof c->sf);
		c->sf_parts = 0;
	} else if (part != c->sf_next) {
		c->sf_parts = 0;
		c->sf_next = -1;
		return;
	}
	for (uint8_t i = 0; i < 18; i++)
		bit_put(c->sf, (uint16_t)(part * 18 + i), bit_get(f->sacch, (uint16_t)(8 + i)));
	c->sf_parts |= (uint8_t)(1u << part);
	c->sf_next = (int8_t)(part + 1);
	if (part == 3 && c->sf_parts == 0x0F) {
		c->sf_next = -1;
		on_msg(c, f, c->sf, false, true);
	}
}

static void on_frame(const nxdn_rx_frame_t *f, void *ctx)
{
	nxdn_call_rx_t *c = ctx;
	// A frame placed without its LICH continues the superframe: four voice channels
	int16_t lich = f->lich >= 0 ? f->lich : NXDN_LICH(NXDN_RF_RDCH, NXDN_USC_SACCH_SF, NXDN_STEAL_NONE, 0);
	uint8_t usc = NXDN_LICH_USC(lich), opt = NXDN_LICH_OPT(lich), msg[NXDN_FACCH1_BYTES];
	bool sf = usc == NXDN_USC_SACCH_SF || usc == NXDN_USC_SACCH_SF_IDLE;

	c->stats.frames++;
	if (f->lich < 0)
		c->stats.lich_fail++;
	if (f->rssi_dbm)
		c->call.rssi_dbm = f->rssi_dbm;
	if (f->sacch_errs < 0) {
		c->stats.sacch_fail++;
		c->sf_parts = 0;
		c->sf_next = -1;
	} else {
		c->stats.fec_bits += (uint32_t)f->sacch_errs;
		uint8_t ran = NXDN_SR_RAN(f->sacch[0]);

		if (!c->active || c->call.ran == ran) {
			c->ran_next = 0;
		} else if (c->ran_next != ran + 1u) {
			// One SACCH that passes its 6-bit CRC can still be wrong: a RAN change waits for the next to confirm it
			c->ran_next = (uint8_t)(ran + 1u);
		} else {
			// A call started on a header whose SACCH was lost has no RAN yet: every SACCH carries it
			c->ran_next = 0;
			c->call.ran = ran;
			if (c->sink->update)
				c->sink->update(&c->call, c->ctx);
		}
		if (sf) {
			// A late entry: the call is there, its fields come with the superframe's last SACCH
			if (!c->active)
				call_start(c, f, true);
#if CONFIG_NXDN_AES
			// A part no later than the last one taken starts a superframe (its first parts may have been lost)
			int8_t part = (int8_t)NXDN_SR_PART(f->sacch[0]);
			if (c->aes_part < 0 || part <= c->aes_part)
				aes_superframe(c);
			c->aes_part = part;
#endif
			sf_part(c, f);
		} else {
			c->sf_parts = 0;
			c->sf_next = -1;
		}
	}
	// FACCH1 in the halves the LICH names; an idle FACCH1 frame carries nothing (TS 1-B 4.1.2.1)
	for (uint8_t h = 0; h < 2; h++) {
		int errs;

		if (opt == NXDN_STEAL_NONE || (opt == NXDN_STEAL_FIRST && h == 1) || (opt == NXDN_STEAL_SECOND && h == 0))
			continue;
		if (usc == NXDN_USC_SACCH_SF_IDLE && opt == NXDN_STEAL_BOTH)
			continue;
		errs = nxdn_facch1_get(f->hard, f->soft, h, &c->rx.work, msg);
		if (errs < 0) {
			c->stats.facch_fail++;
			continue;
		}
		c->stats.fec_bits += (uint32_t)errs;
		// (both halves are read: an encrypted call's header carries its VCALL_IV in the second, TS 1-B 4.1.5)
		on_msg(c, f, msg, !sf, false);
	}
	// Voice in the halves not taken
	for (uint8_t n = 0; n < NXDN_VOICE_FRAMES; n++) {
		uint8_t ehr[NXDN_EHR_BYTES];

		if (opt == NXDN_STEAL_BOTH || (opt == NXDN_STEAL_FIRST && n < 2) || (opt == NXDN_STEAL_SECOND && n >= 2))
			continue;
		if (!c->active || !playable(c)) {
			c->stats.voice_held++;
			continue;
		}
		nxdn_vch_get(f->hard, n, ehr);
#if CONFIG_NXDN_SCRAMBLER
		if (c->call.vcall.cipher == NXDN_CIPHER_SCRAMBLE && c->scramble_key &&
		    (!sf || f->sacch_errs < 0 || !nxdn_scramble_vch(c->scramble_key, NXDN_SR_PART(f->sacch[0]), n, ehr))) {
			c->stats.voice_held++;
			continue;
		}
#endif
#if CONFIG_NXDN_AES
		// Encrypted voice needs its place: a frame without its SACCH is held, as scrambled voice is
		if (c->call.vcall.cipher == NXDN_CIPHER_AES && c->aes &&
		    (!sf || f->sacch_errs < 0 || !aes_voice(c, NXDN_SR_PART(f->sacch[0]), n, ehr))) {
			c->stats.voice_held++;
			continue;
		}
#endif
		c->stats.voice++;
		if (c->sink->voice)
			c->sink->voice(ehr, c->ctx);
	}
}

static void on_lost(void *ctx)
{
	call_end(ctx);
}

void nxdn_call_rx_init(nxdn_call_rx_t *c, uint8_t ran, const nxdn_call_sink_t *sink, void *ctx)
{
	memset(c, 0, sizeof *c);
	c->sink = sink;
	c->ctx = ctx;
	c->sf_next = -1;
#if CONFIG_NXDN_AES
	aes_reset(c);
#endif
	// (on_frame's context is c; the framer's is c->rx, the same address)
	nxdn_rx_init(&c->rx, ran, on_frame, on_lost, c);
}

// ── Transmit (TS 1-B 4.1.3, figure 4.1-7) ──
enum { TX_PRE, TX_HEAD, TX_SF, TX_END, TX_DONE };

// A FACCH1 frame of a superframe at 9600 bit/s: the second and fourth (TS 1-B 4.1.2.1)
static bool facch_frame(const nxdn_call_tx_t *t)
{
	return t->rate9600 && (t->sf_frame & 1);
}

// The SACCH: SR, then 18 bits of msg from bit `from` (an IDLE message: from = 0 of a one-octet IDLE)
static void sacch(nxdn_call_tx_t *t, uint8_t part, const uint8_t *msg, uint16_t from)
{
	uint8_t in[NXDN_SACCH_BYTES] = { NXDN_SR(part, t->ran), 0, 0, 0 };

	for (uint8_t i = 0; i < 18; i++)
		bit_put(in, (uint16_t)(8 + i), bit_get(msg, (uint16_t)(from + i)));
	nxdn_sacch_put(t->frame, in);
}

// The message a superframe's SACCH carries
static const uint8_t *sf_msg(const nxdn_call_tx_t *t)
{
#if CONFIG_NXDN_AES
	if (t->aes && t->aes_sf == 1)
		return t->iv_msg;
#endif
	return t->msg;
}

#if CONFIG_NXDN_AES
void nxdn_call_tx_aes(nxdn_call_tx_t *t, const aes256_ctx_t *aes, uint64_t seed)
{
	t->aes = aes;
	t->aes_sf = 0;
	nxdn_vcall_iv_build(seed, t->iv_msg, sizeof t->iv_msg);
	nxdn_aes_session(&t->aes_ses, aes, seed);
}

// A superframe begins: the second of a session sends the next session's seed, the one after starts that session
static void tx_aes_superframe(nxdn_call_tx_t *t)
{
	uint64_t next = nxdn_aes_seed_next(t->aes_ses.seed);

	if (!t->aes)
		return;
	if (t->aes_sf == 0) {
		t->aes_sf = 1;
		nxdn_vcall_iv_build(next, t->iv_msg, sizeof t->iv_msg);
	} else {
		t->aes_sf = 0;
		nxdn_aes_session(&t->aes_ses, t->aes, next);
	}
}
#endif

static void tx_frame(nxdn_call_tx_t *t, uint8_t state)
{
	static const uint8_t idle[3] = { NXDN_MSG_IDLE, 0, 0 };

	t->state = state;
	t->sent = 0;
	t->nvoice = 0;
	switch (state) {
	case TX_PRE:
		memcpy(t->frame, nxdn_preamble, sizeof nxdn_preamble);
		t->nsyms = t->ready = NXDN_PREAMBLE_SYMS;
		break;
	case TX_HEAD:
	case TX_END: {
		// Non-superframe: SACCH IDLE alone (structure 4/4), the message twice in FACCH1; an encrypted call's header
		// carries its VCALL_IV in the second (TS 1-D 5.4.4.2)
		const uint8_t *second = state == TX_HEAD ? t->msg : t->rel;
#if CONFIG_NXDN_AES
		if (state == TX_HEAD && t->aes)
			second = t->iv_msg;
#endif
		nxdn_frame_begin(t->frame, NXDN_LICH(NXDN_RF_RDCH, NXDN_USC_SACCH_NS, NXDN_STEAL_BOTH, t->dir));
		sacch(t, 3, idle, 0);
		nxdn_facch1_put(t->frame, 0, state == TX_HEAD ? t->msg : t->rel);
		nxdn_facch1_put(t->frame, 1, second);
		t->nsyms = t->ready = NXDN_FRAME_SYMS;
		break;
	}
	case TX_SF:
		// SACCH part k of the VCALL (structure 1/4 .. 4/4); an AES call's second superframe of each session sends
		// the next session's VCALL_IV instead
		t->nsyms = NXDN_FRAME_SYMS;
		if (facch_frame(t)) {
			// (what a FACCH1 frame carries in a call is open: the VCALL again, nxdn.md 9)
			nxdn_frame_begin(t->frame, NXDN_LICH(NXDN_RF_RDCH, NXDN_USC_SACCH_SF, NXDN_STEAL_BOTH, t->dir));
			sacch(t, t->sf_frame, sf_msg(t), (uint16_t)(18 * t->sf_frame));
			nxdn_facch1_put(t->frame, 0, t->msg);
			nxdn_facch1_put(t->frame, 1, t->msg);
			t->ready = NXDN_FRAME_SYMS;
		} else {
			// Nothing of a voice frame goes out before its first VCH: an end that comes first sends the release
			// frame right after the frame before
			nxdn_frame_begin(t->frame, NXDN_LICH(NXDN_RF_RDCH, NXDN_USC_SACCH_SF, NXDN_STEAL_NONE, t->dir));
			sacch(t, t->sf_frame, sf_msg(t), (uint16_t)(18 * t->sf_frame));
			t->ready = 0;
		}
		break;
	default:
		t->nsyms = t->ready = 0;
#if CONFIG_NXDN_AES
		nxdn_aes_session_clear(&t->aes_ses);
#endif
		break;
	}
}

void nxdn_call_tx_begin(nxdn_call_tx_t *t, const nxdn_vcall_t *v, uint8_t ran, uint8_t dir, bool rate9600)
{
	nxdn_vcall_t rel = *v;

	memset(t, 0, sizeof *t);
	t->ran = ran;
	t->dir = dir;
	t->rate9600 = rate9600;
	nxdn_vcall_build(v, t->msg, sizeof t->msg);
	rel.msg = NXDN_MSG_TX_REL;
	nxdn_vcall_build(&rel, t->rel, sizeof t->rel);
	tx_frame(t, TX_PRE);
}

uint16_t nxdn_call_tx_ready(const nxdn_call_tx_t *t, uint16_t *first)
{
	*first = t->sent;
	return (uint16_t)(t->ready - t->sent);
}

const uint8_t *nxdn_call_tx_syms(const nxdn_call_tx_t *t)
{
	return t->frame;
}

void nxdn_call_tx_sent(nxdn_call_tx_t *t, uint16_t n)
{
	t->sent = (uint16_t)(t->sent + n);
	if (t->sent < t->nsyms || t->state == TX_DONE)
		return;
	switch (t->state) {
	case TX_PRE:
		tx_frame(t, TX_HEAD);
		break;
	case TX_HEAD:
		t->sf_frame = 0;
		tx_frame(t, t->ending ? TX_END : TX_SF);
		break;
	case TX_SF:
		// A release may follow any frame of a superframe (TS 1-B 4.1.3)
		t->sf_frame = (uint8_t)((t->sf_frame + 1) & 3);
#if CONFIG_NXDN_AES
		if (t->sf_frame == 0)
			tx_aes_superframe(t);
#endif
		tx_frame(t, t->ending ? TX_END : TX_SF);
		break;
	default:
		tx_frame(t, TX_DONE);
		break;
	}
}

bool nxdn_call_tx_wants_voice(const nxdn_call_tx_t *t)
{
	return t->state == TX_SF && !facch_frame(t) && t->nvoice < NXDN_VOICE_FRAMES;
}

bool nxdn_call_tx_voice(nxdn_call_tx_t *t, const uint8_t ehr[NXDN_EHR_BYTES])
{
	if (!nxdn_call_tx_wants_voice(t))
		return false;
#if CONFIG_NXDN_SCRAMBLER
	if (t->scramble_key) {
		uint8_t scrambled[NXDN_EHR_BYTES];
		memcpy(scrambled, ehr, sizeof scrambled);
		if (!nxdn_scramble_vch(t->scramble_key, t->sf_frame, t->nvoice, scrambled))
			return false;
		nxdn_vch_put(t->frame, t->nvoice, scrambled);
	} else
#endif
#if CONFIG_NXDN_AES
	if (t->aes) {
		uint8_t encrypted[NXDN_EHR_BYTES];
		memcpy(encrypted, ehr, sizeof encrypted);
		if (!nxdn_aes_vch(&t->aes_ses, t->aes_sf, t->sf_frame, t->nvoice, encrypted))
			return false;
		nxdn_vch_put(t->frame, t->nvoice, encrypted);
	} else
#endif
	nxdn_vch_put(t->frame, t->nvoice, ehr);
	t->nvoice++;
	t->ready = NXDN_VCH_SYM(t->nvoice);
	return true;
}

void nxdn_call_tx_end(nxdn_call_tx_t *t, const uint8_t silence[NXDN_EHR_BYTES])
{
	t->ending = true;
	// A superframe frame with nothing on air yet is not sent at all
	if (t->state == TX_SF && t->sent == 0 && (facch_frame(t) || t->nvoice == 0)) {
		tx_frame(t, TX_END);
		return;
	}
	while (nxdn_call_tx_voice(t, silence))
		;
}

bool nxdn_call_tx_done(const nxdn_call_tx_t *t)
{
	return t->state == TX_DONE;
}
