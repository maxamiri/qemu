/*
 * Xilinx Zynq security6 APB slave protection (synthetic test device)
 *
 * Models the security6_apb_slaves register (offset 0x18 in the 0xE0200000
 * block) as storage and two synthetic test peripherals at 0xE0201000 and
 * 0xE0202000 whose non-secure accessibility is controlled by bits 15 and 14
 * respectively.  This is a test hook for peripheral blocking and per-switch
 * ACL tests, not a faithful TZPC model.
 */

#ifndef ZYNQ_SECURITY6_H
#define ZYNQ_SECURITY6_H

#include "hw/core/sysbus.h"
#include "qom/object.h"

#define TYPE_ZYNQ_SECURITY6 "zynq-security6"
OBJECT_DECLARE_SIMPLE_TYPE(ZynqSecurity6State, ZYNQ_SECURITY6)

struct ZynqSecurity6State {
    /*< private >*/
    SysBusDevice parent_obj;

    /*< public >*/
    MemoryRegion regmr;
    MemoryRegion testiomem;
    uint32_t apb_slaves;
    uint32_t test_reg;
    uint32_t test_reg2;
};

#endif /* ZYNQ_SECURITY6_H */
