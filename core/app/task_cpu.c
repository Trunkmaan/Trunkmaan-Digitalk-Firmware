// SPDX-License-Identifier: MIT
// Copyright (c) 2026 The RadioFoundry Authors
// Each task's processor time (task_cpu.h). The switch hooks run in the kernel's context switch with interrupts masked
// to the kernel's level; the window and the freeze read the sums without a lock (a value a switch is changing is off
// by one switch at most).
#include <stddef.h>
#include <string.h>
#include "config.h"
#include "app/task_cpu.h"

#define FROZEN_MAGIC	0x43505532u	// "CPU2"

static uint32_t total_us[TASK_STACK_MAX];	// per slot, since start (wraps after 71 minutes: only differences count)
static uint32_t base_us[TASK_STACK_MAX];	// ... at the current window's start
static uint32_t last_us[TASK_STACK_MAX];	// the last full window's
static uint32_t in_at_us, win_at_us, last_span_us;
static void *in_task;
static bool started, have_window;
// The marked interrupt handlers, as the tasks: since start, at the window's start, the last full window
static uint32_t irq_total_us[TASK_CPU_IRQS], irq_total_n[TASK_CPU_IRQS];
static uint32_t irq_base_us[TASK_CPU_IRQS], irq_base_n[TASK_CPU_IRQS];
static uint32_t irq_last_us[TASK_CPU_IRQS], irq_last_n[TASK_CPU_IRQS];
static uint32_t irq_at_us[TASK_CPU_IRQS];
static const char *irq_name[TASK_CPU_IRQS];
static volatile uint8_t irq_active;	// handlers entered and not left (bit per id): the freeze adds their time so far

typedef struct {
	uint32_t magic;
	uint32_t uptime_ms;
	task_cpu_t cpu;
	uint32_t check;
} frozen_t;

// Only where some memory survives a reset (RFOUNDRY_CPU_RAM_NOINIT_SECTION): elsewhere start-up clears it, so the
// capture would never reach the next start (the host tests define it)
#ifdef RFOUNDRY_CPU_RAM_NOINIT_SECTION
#define TASK_CPU_KEEP	1
static frozen_t frozen RFOUNDRY_CPU_RAM_NOINIT;
#else
#define TASK_CPU_KEEP	0
#endif

static int slot(void *task)
{
	for (unsigned i = 0; i < TASK_STACK_MAX; i++) {
		if (task != NULL && task_stack_handle(i) == task) {
			return (int)i;
		}
	}
	return -1;
}

void task_cpu_switched_out(void *task, uint32_t now_us)
{
	int i = slot(task);

	if (i >= 0 && started && task == in_task) {
		total_us[i] += now_us - in_at_us;
	}
}

void task_cpu_switched_in(void *task, uint32_t now_us)
{
	if (!started) {
		started = true;
		win_at_us = now_us;
	} else if (now_us - win_at_us >= TASK_CPU_WINDOW_US) {
		for (unsigned i = 0; i < TASK_STACK_MAX; i++) {
			last_us[i] = total_us[i] - base_us[i];
			base_us[i] = total_us[i];
		}
		for (unsigned k = 0; k < TASK_CPU_IRQS; k++) {
			uint32_t us = irq_total_us[k], n = irq_total_n[k];	// a handler may add between: read once

			irq_last_us[k] = us - irq_base_us[k];
			irq_last_n[k] = n - irq_base_n[k];
			irq_base_us[k] = us;
			irq_base_n[k] = n;
		}
		last_span_us = now_us - win_at_us;
		win_at_us = now_us;
		have_window = true;
	}
	in_task = task;
	in_at_us = now_us;
}

void task_cpu_irq_in(unsigned id, const char *name, uint32_t now_us)
{
	if (id < TASK_CPU_IRQS) {
		irq_name[id] = name;
		irq_at_us[id] = now_us;
		irq_active |= (uint8_t)(1u << id);
	}
}

void task_cpu_irq_out(unsigned id, uint32_t now_us)
{
	if (id < TASK_CPU_IRQS && (irq_active & (1u << id))) {
		irq_total_us[id] += now_us - irq_at_us[id];
		irq_total_n[id]++;
		irq_active &= (uint8_t)~(1u << id);
	}
}

static void put_irq(task_cpu_t *out, unsigned k, uint32_t us, uint32_t n)
{
	if (irq_name[k] != NULL) {
		strncpy(out->irq[k].name, irq_name[k], TASK_CPU_IRQ_NAME_LEN);
		out->irq[k].name[TASK_CPU_IRQ_NAME_LEN] = '\0';
	}
	out->irq[k].us = us;
	out->irq[k].n = n;
}

static void put(task_cpu_t *out, unsigned i, uint32_t us, task_cpu_name_t name)
{
	void *h = task_stack_handle(i);
	const char *s = (h != NULL && name != NULL) ? name(h) : NULL;

	if (h == NULL) {
		return;
	}
	strncpy(out->t[out->n].name, s != NULL ? s : "?", TASK_STACK_NAME_LEN);
	out->t[out->n].name[TASK_STACK_NAME_LEN] = '\0';
	out->t[out->n].us = us;
	out->n++;
}

bool task_cpu_window(task_cpu_t *out, task_cpu_name_t name)
{
	memset(out, 0, sizeof *out);
	if (!have_window) {
		return false;
	}
	out->span_us = last_span_us;
	for (unsigned i = 0; i < TASK_STACK_MAX; i++) {
		put(out, i, last_us[i], name);
	}
	for (unsigned k = 0; k < TASK_CPU_IRQS; k++) {
		put_irq(out, k, irq_last_us[k], irq_last_n[k]);
	}
	return true;
}

#if TASK_CPU_KEEP
static uint32_t check(const frozen_t *f)
{
	const uint8_t *p = (const uint8_t *)f;
	uint32_t h = 2166136261u;

	for (size_t k = 0; k < offsetof(frozen_t, check); k++) {
		h = (h ^ p[k]) * 16777619u;
	}
	return h;
}

void task_cpu_freeze(uint32_t now_us, uint32_t uptime_ms, task_cpu_name_t name)
{
	frozen_t *f = &frozen;
	int run = slot(in_task);

	memset(f, 0, sizeof *f);
	f->magic = FROZEN_MAGIC;
	f->uptime_ms = uptime_ms;
	if (started) {
		f->cpu.span_us = (now_us - win_at_us) + (have_window ? last_span_us : 0u);
		for (unsigned i = 0; i < TASK_STACK_MAX; i++) {
			uint32_t us = total_us[i] - base_us[i] + (have_window ? last_us[i] : 0u);

			if ((int)i == run) {
				us += now_us - in_at_us;	// running since its switch: not summed yet
			}
			put(&f->cpu, i, us, name);
		}
		for (unsigned k = 0; k < TASK_CPU_IRQS; k++) {
			uint32_t us = irq_total_us[k] - irq_base_us[k] + (have_window ? irq_last_us[k] : 0u);
			uint32_t n = irq_total_n[k] - irq_base_n[k] + (have_window ? irq_last_n[k] : 0u);

			if (irq_active & (1u << k)) {
				us += now_us - irq_at_us[k];	// the hang check interrupted it: its time so far
				n++;
			}
			put_irq(&f->cpu, k, us, n);
		}
	}
	f->check = check(f);
}

bool task_cpu_frozen(uint32_t uptime_ms, task_cpu_t *out)
{
	const frozen_t *f = &frozen;

	if (f->magic != FROZEN_MAGIC || f->uptime_ms != uptime_ms || f->check != check(f) ||
	    f->cpu.n > TASK_STACK_MAX) {
		return false;
	}
	*out = f->cpu;
	return true;
}
#else
void task_cpu_freeze(uint32_t now_us, uint32_t uptime_ms, task_cpu_name_t name)
{
	(void)now_us;
	(void)uptime_ms;
	(void)name;
}

bool task_cpu_frozen(uint32_t uptime_ms, task_cpu_t *out)
{
	(void)uptime_ms;
	(void)out;
	return false;
}
#endif
