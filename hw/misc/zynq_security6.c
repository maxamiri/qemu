/*
 * Xilinx Zynq security6 APB slave protection (synthetic test device)
 *
 * NOTE: this is NOT a faithful Zynq TZPC/security6 implementation.  It models
 * the security6_apb_slaves register as storage and uses bit 15 as a synthetic
 * gate for the test peripheral at 0xE0201000 so the guest test suite can
 * exercise a secure-only MMIO access.  The real Zynq security6/APB slave
 * mapping must be verified against UG585/UG1019 before treating this as a
 * hardware model.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License, version 2.
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "hw/core/sysbus.h"
#include "migration/vmstate.h"
#include "system/memory.h"
#include "hw/misc/zynq_security6.h"

#define ZYNQ_SECURITY6_REG_SIZE 0x1000
#define ZYNQ_SECURITY6_TEST_SIZE 0x2000
#define ZYNQ_SECURITY6_APB_SLAVES_OFFSET 0x18

/*
 * Synthetic prototype mapping: bit 15 enables non-secure access to the first
 * test peripheral at 0xE0201000; bit 14 enables non-secure access to the
 * second test peripheral at 0xE0202000.  Bits 0..13 are storage only for
 * now.  This is deliberately a test hook, not a faithful TZPC/security6 map.
 */
#define ZYNQ_SECURITY6_TEST_A_NS_BIT 15
#define ZYNQ_SECURITY6_TEST_B_NS_BIT 14

static inline bool zynq_security6_attrs_secure(MemTxAttrs attrs)
{
    return attrs.unspecified || attrs.secure;
}

static MemTxResult zynq_security6_reg_read(void *opaque, hwaddr addr,
                                           uint64_t *data, unsigned size,
                                           MemTxAttrs attrs)
{
    ZynqSecurity6State *s = ZYNQ_SECURITY6(opaque);
    uint32_t offset = addr & ~0x3u;

    if (!zynq_security6_attrs_secure(attrs)) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "zynq-security6: blocked NS read of security6 register"
                      " at 0x%" HWADDR_PRIx "\n", addr);
        *data = 0;
        return MEMTX_DECODE_ERROR;
    }

    switch (offset) {
    case ZYNQ_SECURITY6_APB_SLAVES_OFFSET:
        *data = s->apb_slaves;
        break;
    default:
        qemu_log_mask(LOG_GUEST_ERROR,
                      "zynq-security6: bad read offset 0x%" HWADDR_PRIx "\n",
                      addr);
        *data = 0;
        break;
    }
    return MEMTX_OK;
}

static MemTxResult zynq_security6_reg_write(void *opaque, hwaddr addr,
                                            uint64_t value, unsigned size,
                                            MemTxAttrs attrs)
{
    ZynqSecurity6State *s = ZYNQ_SECURITY6(opaque);
    uint32_t offset = addr & ~0x3u;

    if (!zynq_security6_attrs_secure(attrs)) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "zynq-security6: blocked NS write of security6 register"
                      " at 0x%" HWADDR_PRIx "\n", addr);
        return MEMTX_DECODE_ERROR;
    }

    switch (offset) {
    case ZYNQ_SECURITY6_APB_SLAVES_OFFSET: {
        uint32_t old = s->apb_slaves;
        s->apb_slaves = value & 0xFFFF;
        if (old != s->apb_slaves) {
            qemu_log_mask(LOG_GUEST_ERROR,
                          "zynq-security6: security6_apb_slaves 0x%04x -> 0x%04x\n",
                          old, s->apb_slaves);
        }
        break;
    }
    default:
        qemu_log_mask(LOG_GUEST_ERROR,
                      "zynq-security6: bad write offset 0x%" HWADDR_PRIx "\n",
                      addr);
        break;
    }
    return MEMTX_OK;
}

static const MemoryRegionOps zynq_security6_reg_ops = {
    .read_with_attrs = zynq_security6_reg_read,
    .write_with_attrs = zynq_security6_reg_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 4,
    .valid.max_access_size = 4,
    .impl.min_access_size = 4,
    .impl.max_access_size = 4,
};

static inline unsigned zynq_security6_test_bit(hwaddr addr)
{
    return (addr >= 0x1000) ? ZYNQ_SECURITY6_TEST_B_NS_BIT :
                              ZYNQ_SECURITY6_TEST_A_NS_BIT;
}

static inline bool zynq_security6_test_ns_allowed(ZynqSecurity6State *s,
                                                  hwaddr addr)
{
    return (s->apb_slaves >> zynq_security6_test_bit(addr)) & 1;
}

static MemTxResult zynq_security6_test_read(void *opaque, hwaddr addr,
                                            uint64_t *data, unsigned size,
                                            MemTxAttrs attrs)
{
    ZynqSecurity6State *s = ZYNQ_SECURITY6(opaque);
    bool second = addr >= 0x1000;

    if (!zynq_security6_attrs_secure(attrs) &&
        !zynq_security6_test_ns_allowed(s, addr)) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "zynq-security6: blocked NS read of test peripheral"
                      " at 0x%" HWADDR_PRIx "\n", addr);
        *data = 0;
        return MEMTX_DECODE_ERROR;
    }

    *data = second ? s->test_reg2 : s->test_reg;
    return MEMTX_OK;
}

static MemTxResult zynq_security6_test_write(void *opaque, hwaddr addr,
                                             uint64_t value, unsigned size,
                                             MemTxAttrs attrs)
{
    ZynqSecurity6State *s = ZYNQ_SECURITY6(opaque);
    bool second = addr >= 0x1000;

    if (!zynq_security6_attrs_secure(attrs) &&
        !zynq_security6_test_ns_allowed(s, addr)) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "zynq-security6: blocked NS write of test peripheral"
                      " at 0x%" HWADDR_PRIx "\n", addr);
        return MEMTX_DECODE_ERROR;
    }

    if (second) {
        s->test_reg2 = value;
    } else {
        s->test_reg = value;
    }
    return MEMTX_OK;
}

static const MemoryRegionOps zynq_security6_test_ops = {
    .read_with_attrs = zynq_security6_test_read,
    .write_with_attrs = zynq_security6_test_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 4,
    .valid.max_access_size = 4,
    .impl.min_access_size = 4,
    .impl.max_access_size = 4,
};

static void zynq_security6_reset(DeviceState *dev)
{
    ZynqSecurity6State *s = ZYNQ_SECURITY6(dev);

    s->apb_slaves = 0;
    s->test_reg = 0;
    s->test_reg2 = 0;
}

static const VMStateDescription zynq_security6_vmstate = {
    .name = "zynq-security6",
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_UINT32(apb_slaves, ZynqSecurity6State),
        VMSTATE_UINT32(test_reg, ZynqSecurity6State),
        VMSTATE_UINT32(test_reg2, ZynqSecurity6State),
        VMSTATE_END_OF_LIST()
    }
};

static void zynq_security6_init(Object *obj)
{
    ZynqSecurity6State *s = ZYNQ_SECURITY6(obj);
    SysBusDevice *sbd = SYS_BUS_DEVICE(obj);

    memory_region_init_io(&s->regmr, obj, &zynq_security6_reg_ops,
                          s, "zynq-security6-regs", ZYNQ_SECURITY6_REG_SIZE);
    sysbus_init_mmio(sbd, &s->regmr);

    memory_region_init_io(&s->testiomem, obj, &zynq_security6_test_ops,
                          s, "zynq-security6-test-periph",
                          ZYNQ_SECURITY6_TEST_SIZE);
    sysbus_init_mmio(sbd, &s->testiomem);
}

static void zynq_security6_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->vmsd = &zynq_security6_vmstate;
    device_class_set_legacy_reset(dc, zynq_security6_reset);
}

static const TypeInfo zynq_security6_info = {
    .name = TYPE_ZYNQ_SECURITY6,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(ZynqSecurity6State),
    .instance_init = zynq_security6_init,
    .class_init = zynq_security6_class_init,
};

static void zynq_security6_register_types(void)
{
    type_register_static(&zynq_security6_info);
}

type_init(zynq_security6_register_types)
