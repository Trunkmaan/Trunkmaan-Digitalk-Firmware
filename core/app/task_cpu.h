// SPDX-License-Identifier: MIT
// Copyright (c) 2026 The RadioFoundry Authors
// Each task's processor time (CONFIG_TASK_CPU), for the debug link's "cpu" view section (docs/spec/debuglink.md 3.7)
// and the crash log: a hang (the idle task starved) shows which task had the processor. The platforms'
// FreeRTOSConfig.h pass each context switch here (traceTASK_SWITCHED_OUT / traceTASK_SWITCHED_IN); the time is summed
// per task in the task table's slots (task_stack.h) and taken in windows of TASK_CPU_WINDOW_US. An interrupt's time
// counts to the task it interrupted; the handlers a platform marks (task_cpu_irq_enter / task_cpu_irq_leave) are also
// timed and counted on their own. Included from FreeRTOSConfig.h, so it uses no FreeRTOS type.
#ifndef TASK_CPU_H
#define TASK_CPU_H

#include <stdbool.h>
#include <stdint.h>
#include "config.h"
#include "app/task_stack.h"

#define TASK_CPU_WINDOW_US	1000000u
#define TASK_CPU_IRQS		4	// interrupt handlers a platform can mark
#define TASK_CPU_IRQ_NAME_LEN	7

typedef struct {
	uint32_t span_us;		// the time the entries cover
	uint8_t n;
	struct {
		char name[TASK_STACK_NAME_LEN + 1];	// NUL terminated
		uint32_t us;
	} t[TASK_STACK_MAX];
	struct {
		char name[TASK_CPU_IRQ_NAME_LEN + 1];	// NUL terminated, empty for a handler never marked
		uint32_t us;		// time in the handler (also in the interrupted task's)
		uint32_t n;		// entries
	} irq[TASK_CPU_IRQS];
} task_cpu_t;

// The kernel's hooks (firmware: the time is the platform's hal_micros)
void task_cpu_out(void *task);
void task_cpu_in(void *task);

// The same with the time given (the host tests)
void task_cpu_switched_out(void *task, uint32_t now_us);
void task_cpu_switched_in(void *task, uint32_t now_us);

// An interrupt handler's own time, around its body: id below TASK_CPU_IRQS, name a constant string (the first
// TASK_CPU_IRQ_NAME_LEN letters are kept). A handler nested in another marked one counts in both. Without
// CONFIG_TASK_CPU these cost nothing
#if CONFIG_TASK_CPU
void task_cpu_irq_enter(unsigned id, const char *name);
void task_cpu_irq_leave(unsigned id);
#else
static inline void task_cpu_irq_enter(unsigned id, const char *name)
{
	(void)id;
	(void)name;
}
static inline void task_cpu_irq_leave(unsigned id)
{
	(void)id;
}
#endif
// The same with the time given (the host tests)
void task_cpu_irq_in(unsigned id, const char *name, uint32_t now_us);
void task_cpu_irq_out(unsigned id, uint32_t now_us);

// name: a task's name from its handle (pcTaskGetName on the radio)
typedef const char *(*task_cpu_name_t)(void *task);

// The last full window, per task in the table's order (tasks with no time included). False before the first
bool task_cpu_window(task_cpu_t *out, task_cpu_name_t name);
// The crash capture, with interrupts off: the last full window and the current one up to now, the running task's
// time since its switch included, kept where a reset doesn't clear it (RFOUNDRY_CPU_RAM_NOINIT) with the crash's
// uptime as its tag
void task_cpu_freeze(uint32_t now_us, uint32_t uptime_ms, task_cpu_name_t name);
// What the capture before this start kept, when its tag is uptime_ms (crash_record_t.uptime_ms)
bool task_cpu_frozen(uint32_t uptime_ms, task_cpu_t *out);

#endif
