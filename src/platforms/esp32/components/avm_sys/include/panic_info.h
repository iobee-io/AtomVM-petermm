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

#ifndef _PANIC_INFO_H_
#define _PANIC_INFO_H_

#include <stdbool.h>
#include <stdint.h>

#define PANIC_INFO_DEPTH 16
#define PANIC_INFO_DETAILS 96

// What the last panic recorded before the reset.
struct PanicInfo
{
    // panic_exception_t: 0 debug, 1 interrupt watchdog, 2 task watchdog,
    // 3 abort, 4 fault.
    uint32_t exception;
    // Xtensa EXCCAUSE and EXCVADDR of a fault (28 LoadProhibited,
    // 29 StoreProhibited, and the address it touched); 0 otherwise.
    uint32_t exccause;
    uint32_t excvaddr;
    uint32_t depth;
    // The faulting PC first, then the callers.
    uint32_t backtrace[PANIC_INFO_DEPTH];
    // The abort message, empty for other exceptions.
    char details[PANIC_INFO_DETAILS];
};

// Copies the record of the panic before this boot into out and clears it.
// False when there is none (power on, a reset that was not a panic, or a
// record that a power loss corrupted).
bool panic_info_take(struct PanicInfo *out);

#endif
