/* **********************************************************
 * Copyright (c) 2026 Google, Inc.  All rights reserved.
 * **********************************************************/

/*
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * * Redistributions of source code must retain the above copyright notice,
 *   this list of conditions and the following disclaimer.
 *
 * * Redistributions in binary form must reproduce the above copyright notice,
 *   this list of conditions and the following disclaimer in the documentation
 *   and/or other materials provided with the distribution.
 *
 * * Neither the name of VMware, Inc. nor the names of its contributors may be
 *   used to endorse or promote products derived from this software without
 *   specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL VMWARE, INC. OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
 * DAMAGE.
 */

/* See translate_raw_meta.c.  Every block of the application's own module gets
 * raw meta "add x17, x17, #0; cbnz x17, .+4" in front of each of its application
 * instrs, so any point the spinner is suspended at after a block's first instr
 * follows some.
 * They are inserted from drmgr's app2app event, and the insertion event then
 * reads the operands of every instr in the block, as a client scanning its block
 * for register uses does: the read decodes each raw instr in place.  The client never asks
 * DR to store translations, so each suspension rebuilds the spinner's fragment,
 * client events included, on the main thread.
 */

#include "dr_api.h"
#include "drmgr.h"
#include "client_tools.h"

/* add x17, x17, #0 and cbnz x17, .+4: change neither a register nor the flags,
 * and the branch, being pc-relative to the next word, works wherever it lands.
 */
#define RAW_ADD_X17_0 0x91000231u
#define RAW_CBNZ_X17_NEXT 0xb5000031u
#define ROUNDS 200

static app_pc module_start, module_end, pc_suspend_marker;
static int suspensions;

static void
suspend_others(void)
{
    void **drcontexts;
    uint count;
    DR_ASSERT(dr_suspend_all_other_threads(&drcontexts, &count, NULL));
    DR_ASSERT(count == 1);
    DR_ASSERT(dr_resume_all_other_threads(drcontexts, count));
    suspensions++;
}

static dr_emit_flags_t
app2app_event(void *drcontext, void *tag, instrlist_t *bb, bool for_trace,
              bool translating)
{
    app_pc pc = dr_fragment_app_pc(tag);
    instr_t *in;
    if (pc < module_start || pc >= module_end)
        return DR_EMIT_DEFAULT;
    for (in = instrlist_first(bb); in != NULL; in = instr_get_next(in)) {
        instr_t *raw;
        if (!instr_is_app(in))
            continue;
        raw = instr_build_bits(drcontext, OP_UNDECODED, 4);
        instr_set_raw_word(raw, 0, RAW_ADD_X17_0);
        instrlist_meta_preinsert(bb, in, raw);
        raw = instr_build_bits(drcontext, OP_UNDECODED, 4);
        instr_set_raw_word(raw, 0, RAW_CBNZ_X17_NEXT);
        instrlist_meta_preinsert(bb, in, raw);
    }
    return DR_EMIT_DEFAULT;
}

static dr_emit_flags_t
insert_event(void *drcontext, void *tag, instrlist_t *bb, instr_t *inst, bool for_trace,
             bool translating, void *user_data)
{
    app_pc pc = dr_fragment_app_pc(tag);
    instr_t *in;
    if (pc < module_start || pc >= module_end || !drmgr_is_first_instr(drcontext, inst))
        return DR_EMIT_DEFAULT;
    for (in = instrlist_first(bb); in != NULL; in = instr_get_next(in)) {
        if (instr_is_meta(in) && instr_num_dsts(in) > 0 &&
            instr_uses_reg(in, DR_REG_X16))
            dr_fprintf(STDERR, "a raw instr names x16\n");
    }
    if (pc == pc_suspend_marker)
        dr_insert_clean_call(drcontext, bb, inst, (void *)suspend_others, false, 0);
    return DR_EMIT_DEFAULT;
}

static void
event_exit(void)
{
    DR_ASSERT(suspensions == ROUNDS);
    dr_fprintf(STDERR, "suspended the spinner %d times\n", suspensions);
    drmgr_exit();
}

DR_EXPORT void
dr_init(client_id_t id)
{
    module_data_t *app = dr_get_main_module();
    DR_ASSERT(app != NULL);
    module_start = app->start;
    module_end = app->end;
    pc_suspend_marker = (app_pc)dr_get_proc_address(app->handle, "suspend_marker");
    DR_ASSERT(pc_suspend_marker != NULL);
    dr_free_module_data(app);
    DR_ASSERT(drmgr_init());
    DR_ASSERT(drmgr_register_bb_app2app_event(app2app_event, NULL));
    DR_ASSERT(drmgr_register_bb_instrumentation_event(NULL, insert_event, NULL));
    dr_register_exit_event(event_exit);
}
