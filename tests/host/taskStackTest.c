// SPDX-License-Identifier: MIT
// Copyright (c) 2026 The RadioFoundry Authors
// The debug link's tasks view section (core/debuglink/debuglink_view_tasks.c, docs/spec/debuglink.md 3.7): every
// task's least free stack as keys, the least of them, names made into keys. The kernel side (core/app/task_stack.c)
// is faked: the host tests have no RTOS
#include <stdio.h>
#include <string.h>
#include "debuglink/debuglink.h"
#include "crash/crash.h"
#include "FreeRTOS.h"
#include "task.h"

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

// --- the fake task table ---

static task_stack_t fake[TASK_STACK_MAX];
static unsigned fake_n, fake_untracked, asked_max;

unsigned task_stack_snapshot(task_stack_t *out, unsigned max, unsigned *untracked)
{
	unsigned n = fake_n < max ? fake_n : max;

	asked_max = max;
	memcpy(out, fake, n * sizeof(*out));
	*untracked = fake_untracked;
	return n;
}

void task_stack_heap(uint32_t *free_now, uint32_t *least_free)
{
	*free_now = 9000;
	*least_free = 6000;
}

static bool fake_irq;

bool task_stack_irq(uint32_t *free_bytes)
{
	*free_bytes = 1400;
	return fake_irq;
}

// --- the fake processor time and crash record (core/app/task_cpu.c, core/crash) ---

static task_cpu_t fake_now, fake_hang;
static bool have_now, have_hang;
static crash_record_t fake_rec;
static bool have_rec;
static uint32_t asked_uptime;

bool task_cpu_window(task_cpu_t *out, task_cpu_name_t name)
{
	(void)name;
	*out = fake_now;
	return have_now;
}

bool task_cpu_frozen(uint32_t uptime_ms, task_cpu_t *out)
{
	asked_uptime = uptime_ms;
	*out = fake_hang;
	return have_hang;
}

const crash_record_t *crash_last(void)
{
	return have_rec ? &fake_rec : NULL;
}

char *pcTaskGetName(TaskHandle_t t)
{
	return t;
}

static void cpu_add(task_cpu_t *c, const char *name, uint32_t us)
{
	snprintf(c->t[c->n].name, sizeof(c->t[c->n].name), "%s", name);
	c->t[c->n].us = us;
	c->n++;
}

static void add(const char *name, uint32_t free_bytes)
{
	snprintf(fake[fake_n].name, sizeof(fake[fake_n].name), "%s", name);
	fake[fake_n].free_bytes = free_bytes;
	fake_n++;
}

static char out[1024];

static const char *render_with(void (*view)(dl_text_t *t))
{
	dl_text_t t;

	dl_text_init(&t, out, sizeof(out) - 1);
	view(&t);
	out[t.len] = '\0';
	return out;
}

static const char *render(void)
{
	return render_with(debuglink_view_tasks);
}

static int has(const char *line)
{
	char want[96];

	snprintf(want, sizeof(want), "%s\n", line);
	if (strncmp(out, want, strlen(want)) == 0) {
		return 1;
	}
	snprintf(want, sizeof(want), "\n%s\n", line);
	return strstr(out, want) != NULL;
}

// --- tests ---

static void testEmpty(void)
{
	fake_n = 0;
	fake_untracked = 0;
	render();
	CHECK(strcmp(out, "tasks.count=0\ntasks.untracked=0\ntasks.heap_free=9000\ntasks.heap_min_free=6000\n") == 0,
	      "empty table: '%s'", out);
	CHECK(asked_max == TASK_STACK_MAX, "the whole table asked for: %u", asked_max);
}

static void testTasks(void)
{
	fake_n = 0;
	fake_untracked = 0;
	add("start", 472);
	add("radio", 812);
	add("audio", 196);
	add("IDLE", 300);
	render();
	CHECK(has("tasks.count=4"), "count: '%s'", out);
	CHECK(has("tasks.untracked=0"), "untracked: '%s'", out);
	CHECK(has("tasks.min_free=196"), "least free: '%s'", out);
	CHECK(has("tasks.min_task=audio"), "least free task: '%s'", out);
	CHECK(has("tasks.free.start=472") && has("tasks.free.radio=812") && has("tasks.free.audio=196") &&
	      has("tasks.free.IDLE=300"), "every task: '%s'", out);
	// In the order the kernel created them
	CHECK(strstr(out, "tasks.free.start") < strstr(out, "tasks.free.radio") &&
	      strstr(out, "tasks.free.audio") < strstr(out, "tasks.free.IDLE"), "creation order: '%s'", out);
}

static void testTieKeepsFirst(void)
{
	fake_n = 0;
	add("ui", 64);
	add("host", 64);
	render();
	CHECK(has("tasks.min_task=ui"), "a tie names the first: '%s'", out);
}

static void testNamesAsKeys(void)
{
	fake_n = 0;
	add("Tmr Svc", 900);	// FreeRTOS's timer task
	add("", 10);
	add("a.b=c", 20);
	add("ABCDEFGHIJKL", 30);	// as long as the field holds
	render();
	CHECK(has("tasks.free.Tmr_Svc=900"), "space made '_': '%s'", out);
	CHECK(has("tasks.free._=10"), "an empty name is '_': '%s'", out);
	CHECK(has("tasks.min_task=_"), "least free with an empty name: '%s'", out);
	CHECK(has("tasks.free.a_b_c=20"), "'.' and '=' made '_': '%s'", out);
	CHECK(has("tasks.free.ABCDEFGHIJKL=30"), "a full-length name: '%s'", out);
}

static void testIrqStack(void)
{
	fake_n = 0;
	add("ui", 64);
	render();
	CHECK(strstr(out, "tasks.irq_free") == NULL, "no key without an interrupt stack: '%s'", out);
	fake_irq = true;
	render();
	CHECK(has("tasks.irq_free=1400"), "the interrupt stack's free bytes: '%s'", out);
	CHECK(has("tasks.min_free=64"), "kept out of the tasks' least: '%s'", out);
	fake_irq = false;
}

static void testUntrackedAndFull(void)
{
	fake_n = 0;
	for (unsigned i = 0; i < TASK_STACK_MAX; i++) {
		char name[13];
		snprintf(name, sizeof(name), "task%02u", i);
		add(name, 1000u + i);
	}
	fake_untracked = 3;
	render();
	CHECK(has("tasks.count=16"), "a full table: '%s'", out);
	CHECK(has("tasks.untracked=3"), "tasks past the table counted: '%s'", out);
	CHECK(has("tasks.min_free=1000") && has("tasks.min_task=task00"), "least of a full table: '%s'", out);
	CHECK(has("tasks.free.task15=1015"), "the last task fits one reply: '%s'", out);
	CHECK(strlen(out) < 600, "a full table stays well inside a reply: %u bytes", (unsigned)strlen(out));
}

static void testCpuNone(void)
{
	have_now = have_hang = have_rec = false;
	render_with(debuglink_view_cpu);
	CHECK(strcmp(out, "cpu.built=1\ncpu.window=0\ncpu.hang=0\n") == 0, "nothing yet: '%s'", out);
}

static void testCpuWindowAndHang(void)
{
	memset(&fake_now, 0, sizeof fake_now);
	memset(&fake_hang, 0, sizeof fake_hang);
	fake_now.span_us = 1000123;
	cpu_add(&fake_now, "dmr", 600000);
	cpu_add(&fake_now, "Tmr Svc", 12);
	cpu_add(&fake_now, "gps", 0);
	fake_hang.span_us = 1400000;
	cpu_add(&fake_hang, "dmr", 1000000);
	cpu_add(&fake_hang, "radio", 105000);
	have_now = true;
	have_rec = true;
	fake_rec.uptime_ms = 4242;
	have_hang = true;
	render_with(debuglink_view_cpu);
	CHECK(has("cpu.window=1") && has("cpu.span_us=1000123"), "the window: '%s'", out);
	CHECK(has("cpu.dmr=600000") && has("cpu.Tmr_Svc=12"), "per task, names as keys: '%s'", out);
	CHECK(strstr(out, "cpu.gps") == NULL, "a task that didn't run is left out: '%s'", out);
	CHECK(has("cpu.hang=1") && has("cpu.hang.span_us=1400000"), "the hang's capture: '%s'", out);
	CHECK(has("cpu.hang.dmr=1000000") && has("cpu.hang.radio=105000"), "per task at the hang: '%s'", out);
	CHECK(asked_uptime == 4242, "the capture matched by the record's uptime: %u", (unsigned)asked_uptime);
	// No record before this start: the capture isn't asked for
	CHECK(strstr(out, "irq.") == NULL, "no marked handler, no irq key: '%s'", out);
	snprintf(fake_hang.irq[1].name, sizeof(fake_hang.irq[1].name), "sys");
	fake_hang.irq[1].us = 900000;
	fake_hang.irq[1].n = 225;
	snprintf(fake_hang.irq[2].name, sizeof(fake_hang.irq[2].name), "rftx");	// marked, never entered
	render_with(debuglink_view_cpu);
	CHECK(has("cpu.hang.irq.sys=900000,225"), "a handler's time and entries: '%s'", out);
	CHECK(strstr(out, "irq.rftx") == NULL, "a handler that never ran is left out: '%s'", out);
	have_rec = false;
	asked_uptime = 0;
	render_with(debuglink_view_cpu);
	CHECK(has("cpu.hang=0") && asked_uptime == 0, "no record, no capture: '%s'", out);
	// A full table, every task busy, in both windows, still fits a reply (DL_REPLY_MAX 1024, the status included).
	// The times add up to the span: 16 tasks share a second, and 2 s at the hang
	memset(&fake_now, 0, sizeof fake_now);
	memset(&fake_hang, 0, sizeof fake_hang);
	fake_now.span_us = 1000000;
	fake_hang.span_us = 2000000;
	for (unsigned i = 0; i < TASK_STACK_MAX; i++) {
		char name[13];
		snprintf(name, sizeof(name), "task%02u", i);
		cpu_add(&fake_now, name, 1000000u / TASK_STACK_MAX);
		cpu_add(&fake_hang, name, 2000000u / TASK_STACK_MAX);
	}
	for (unsigned k = 0; k < TASK_CPU_IRQS; k++) {
		snprintf(fake_now.irq[k].name, sizeof(fake_now.irq[k].name), "ts_bod%u", k);
		fake_now.irq[k].us = 999999;
		fake_now.irq[k].n = 99999;
		fake_hang.irq[k] = fake_now.irq[k];
		fake_hang.irq[k].us = 1999999;
	}
	have_rec = true;
	render_with(debuglink_view_cpu);
	CHECK(strlen(out) < 1000 && has("cpu.hang.task15=125000") && has("cpu.hang.irq.ts_bod3=1999999,99999"),
	      "a full table and every handler fit: %u bytes", (unsigned)strlen(out));
}

int main(void)
{
	testEmpty();
	testTasks();
	testTieKeepsFirst();
	testNamesAsKeys();
	testIrqStack();
	testUntrackedAndFull();
	testCpuNone();
	testCpuWindowAndHang();
	printf("taskStackTest: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
