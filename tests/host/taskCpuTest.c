// SPDX-License-Identifier: MIT
// Copyright (c) 2026 The RadioFoundry Authors
// Each task's processor time (core/app/task_cpu.c): the context switch hooks fed with a fake clock, the windows they
// make, and what the crash capture freezes for the next start (the running task's time since its switch included)
#include <stdio.h>
#include <string.h>
#include "app/task_cpu.h"

static int failures, checks;

#define CHECK(cond, ...)                                                                                           \
	do {                                                                                                       \
		checks++;                                                                                          \
		if (!(cond)) {                                                                                     \
			failures++;                                                                                \
			printf("FAIL %s:%d: ", __FILE__, __LINE__);                                                \
			printf(__VA_ARGS__);                                                                       \
			printf("\n");                                                                              \
		}                                                                                                  \
	} while (0)

// --- the fake task table: a handle is its name ---

static char *table[TASK_STACK_MAX] = {"radio", "dmr", "IDLE", NULL, "ui"};

void *task_stack_handle(unsigned i)
{
	return i < TASK_STACK_MAX ? table[i] : NULL;
}

static const char *name_of(void *task)
{
	return task;
}

static uint32_t now;

// The processor goes to task for us microseconds
static void run(void *task, uint32_t us)
{
	task_cpu_switched_in(task, now);
	now += us;
	task_cpu_switched_out(task, now);
}

static uint32_t us_of(const task_cpu_t *c, const char *name)
{
	for (unsigned i = 0; i < c->n; i++) {
		if (strcmp(c->t[i].name, name) == 0) {
			return c->t[i].us;
		}
	}
	return 0xFFFFFFFFu;
}

static void testNoWindowYet(void)
{
	task_cpu_t c;

	now = 0xFFFF0000u;	// the clock wraps inside the first window: only differences count
	run(table[2], 1000);
	CHECK(!task_cpu_window(&c, name_of), "no full window before %u us", TASK_CPU_WINDOW_US);
	CHECK(c.n == 0, "an empty answer: %u", c.n);
}

static void testWindow(void)
{
	task_cpu_t c;

	// The rest of the first window: dmr 60 %, radio 10 %, the idle task the remainder
	while (now - 0xFFFF0000u < TASK_CPU_WINDOW_US) {
		run(table[1], 6000);
		run(table[0], 1000);
		run(table[2], 3000);
	}
	run(table[2], 10);	// the switch that closes the window
	CHECK(task_cpu_window(&c, name_of), "a full window");
	CHECK(c.n == 4, "every task in the table, the empty slot left out: %u", c.n);
	CHECK(c.span_us >= TASK_CPU_WINDOW_US && c.span_us < TASK_CPU_WINDOW_US + 20000u, "the span: %u", c.span_us);
	CHECK(us_of(&c, "dmr") == 600000u, "dmr's share: %u", us_of(&c, "dmr"));
	CHECK(us_of(&c, "radio") == 100000u, "radio's share: %u", us_of(&c, "radio"));
	CHECK(us_of(&c, "ui") == 0u, "a task that never ran: %u", us_of(&c, "ui"));
	CHECK(strcmp(c.t[0].name, "radio") == 0 && strcmp(c.t[3].name, "ui") == 0, "the table's order");
}

static void testHangFreeze(void)
{
	task_cpu_t c;
	const uint32_t uptime = 98765;

	// dmr takes the processor and keeps it: no switch out before the capture
	run(table[0], 5000);
	task_cpu_switched_in(table[1], now);
	now += 400000u;
	task_cpu_freeze(now, uptime, name_of);
	CHECK(!task_cpu_frozen(uptime + 1u, &c), "a capture from another crash is not taken");
	CHECK(task_cpu_frozen(uptime, &c), "the capture is kept");
	CHECK(us_of(&c, "dmr") == 600000u + 400000u, "the running task's time since its switch: %u", us_of(&c, "dmr"));
	CHECK(us_of(&c, "radio") == 100000u + 5000u, "the last window and the current one: %u", us_of(&c, "radio"));
	CHECK(c.span_us >= 1400000u && c.span_us < 1430000u, "the span: %u", c.span_us);
}

static void testIrq(void)
{
	task_cpu_t c;

	// Two handlers inside the running task's time: 300 us in "sys" three times a window, "ts" once and left open
	run(table[2], 10);	// a window boundary has passed (testUnknownTask): start clean
	for (unsigned w = 0; w < 2; w++) {
		uint32_t start = now;

		task_cpu_switched_in(table[1], now);
		for (unsigned k = 0; k < 3; k++) {
			task_cpu_irq_in(1, "sys", now);
			now += 300;
			task_cpu_irq_out(1, now);
			now += 1000;
		}
		now = start + TASK_CPU_WINDOW_US;
		task_cpu_switched_out(table[1], now);
		task_cpu_switched_in(table[2], now);	// closes the window
	}
	CHECK(task_cpu_window(&c, name_of), "a window");
	CHECK(strcmp(c.irq[1].name, "sys") == 0 && c.irq[1].us == 900u && c.irq[1].n == 3u, "sys: %s %u us %u",
	      c.irq[1].name, c.irq[1].us, c.irq[1].n);
	CHECK(c.irq[0].name[0] == '\0' && c.irq[0].n == 0, "a handler never marked: empty");
	CHECK(us_of(&c, "dmr") == TASK_CPU_WINDOW_US, "the handler's time still counts to the task: %u", us_of(&c, "dmr"));
	// The hang check interrupts "ts_body_long" mid-way: its time so far and the entry count in the capture
	task_cpu_irq_in(3, "ts_body_long", now);
	now += 5000;
	task_cpu_freeze(now, 777, name_of);
	CHECK(task_cpu_frozen(777, &c), "kept");
	CHECK(strcmp(c.irq[3].name, "ts_body") == 0, "the name cut to %u letters: %s", TASK_CPU_IRQ_NAME_LEN, c.irq[3].name);
	CHECK(c.irq[3].us == 5000u && c.irq[3].n == 1u, "an open handler: %u us %u", c.irq[3].us, c.irq[3].n);
	CHECK(c.irq[1].us == 900u && c.irq[1].n == 3u, "the last window's in the capture: %u us %u", c.irq[1].us,
	      c.irq[1].n);
	task_cpu_irq_out(3, now);
	// Out of range ids do nothing
	task_cpu_irq_in(TASK_CPU_IRQS, "x", now);
	task_cpu_irq_out(TASK_CPU_IRQS, now + 5);
}

static void testUnknownTask(void)
{
	task_cpu_t c;
	char other[] = "untracked";

	// A task the table doesn't hold (created while it was full) adds to no one
	task_cpu_switched_in(other, now);
	now += 2 * TASK_CPU_WINDOW_US;
	task_cpu_switched_out(other, now);
	run(table[2], 10);
	CHECK(task_cpu_window(&c, name_of), "a window");
	CHECK(us_of(&c, "dmr") < 410000u, "the untracked task's time is nobody's: dmr %u", us_of(&c, "dmr"));
}

int main(void)
{
	testNoWindowYet();
	testWindow();
	testHangFreeze();
	testUnknownTask();
	testIrq();
	printf("taskCpuTest: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
