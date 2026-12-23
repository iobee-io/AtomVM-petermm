/*
 * This file is part of AtomVM.
 *
 * Copyright 2026 Gabriel Mancini <gabriel.mancini@gmail.com>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0 OR LGPL-2.1-or-later
 */

// Keeps what a panic knows about itself in RTC memory that a software reset
// does not clear, so the next boot can report it without a serial cable.
// The ESP-IDF panic handler is wrapped at link time
// (-Wl,--wrap=esp_panic_handler): the wrapper records, then calls the
// original, which prints and resets as before.

#include "panic_info.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <esp_attr.h>
#include <esp_cpu_utils.h>
#include <esp_debug_helpers.h>
#include <esp_private/panic_internal.h>
#include <xtensa_context.h>

#define PANIC_INFO_MAGIC 0x41564d50 /* "AVMP" */

struct PanicRecord
{
    uint32_t magic;
    struct PanicInfo info;
    uint32_t checksum;
};

static RTC_NOINIT_ATTR struct PanicRecord panic_record;

void __real_esp_panic_handler(panic_info_t *info);

// Runs with interrupts off and maybe with the flash cache off: IRAM, and
// nothing that reads constants from flash.
static uint32_t IRAM_ATTR checksum(const struct PanicInfo *info)
{
    const uint8_t *bytes = (const uint8_t *) info;
    uint32_t sum = PANIC_INFO_MAGIC;
    for (size_t i = 0; i < sizeof(*info); i++) {
        sum = (sum << 5) + sum + bytes[i];
    }
    return sum;
}

void IRAM_ATTR __wrap_esp_panic_handler(panic_info_t *info)
{
    struct PanicInfo *record = &panic_record.info;
    const XtExcFrame *xt_frame = (const XtExcFrame *) info->frame;

    record->exception = g_panic_abort ? PANIC_EXCEPTION_ABORT : info->exception;
    // EXCCAUSE and EXCVADDR describe only a fault: after an abort or a
    // watchdog they hold whatever the last fault left, even before a reset.
    bool fault = record->exception == PANIC_EXCEPTION_FAULT && xt_frame;
    record->exccause = fault ? xt_frame->exccause : 0;
    record->excvaddr = fault ? xt_frame->excvaddr : 0;
    record->depth = 0;
    record->details[0] = '\0';

    if (xt_frame) {
        esp_backtrace_frame_t frame = {
            .pc = xt_frame->pc,
            .sp = xt_frame->a1,
            .next_pc = xt_frame->a0,
            .exc_frame = xt_frame
        };
        record->backtrace[record->depth++] = esp_cpu_process_stack_pc(frame.pc);
        while (record->depth < PANIC_INFO_DEPTH && frame.next_pc != 0
            && esp_backtrace_get_next_frame(&frame)) {
            record->backtrace[record->depth++] = esp_cpu_process_stack_pc(frame.pc);
        }
    }

    // The abort message is built in RAM (abort(), assert, esp_system_abort).
    if (g_panic_abort && g_panic_abort_details) {
        size_t i = 0;
        for (; i < PANIC_INFO_DETAILS - 1 && g_panic_abort_details[i] != '\0'; i++) {
            record->details[i] = g_panic_abort_details[i];
        }
        record->details[i] = '\0';
    }

    panic_record.magic = PANIC_INFO_MAGIC;
    panic_record.checksum = checksum(record);

    __real_esp_panic_handler(info);
}

bool panic_info_take(struct PanicInfo *out)
{
    bool valid = panic_record.magic == PANIC_INFO_MAGIC
        && panic_record.checksum == checksum(&panic_record.info)
        && panic_record.info.depth <= PANIC_INFO_DEPTH;
    if (valid) {
        memcpy(out, &panic_record.info, sizeof(*out));
        out->details[PANIC_INFO_DETAILS - 1] = '\0';
    }
    panic_record.magic = 0;
    return valid;
}
