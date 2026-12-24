/*
 * Xilinx Zynq TrustZone memory firewall emulation, used for the DDR
 * (TZ_DDR_RAM) and for the on-chip memory (TZ_OCM_RAM0/1)
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License, version 2.
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "qemu/bitops.h"
#include "qemu/host-utils.h"
#include "qapi/error.h"
#include "hw/core/sysbus.h"
#include "migration/vmstate.h"
#include "system/memory.h"
#include "hw/core/qdev-properties.h"
#include "hw/misc/zynq_tz_ddr.h"

/* Two IOMMU indexes: secure and non-secure transactions. */
enum {
    IOMMU_IDX_S,
    IOMMU_IDX_NS,
    IOMMU_NUM_INDEXES,
};

static bool zynq_tz_ddr_addr_is_ns_allowed(ZynqTZDDR *s, hwaddr addr)
{
    hwaddr section = addr / s->section_size;

    if (section >= s->num_sections) {
        return false;
    }
    return (s->ns_mask >> section) & 1;
}

/* The chip answers a refused access with a decode error (DFSR 0x008). */
static MemTxResult zynq_tz_ddr_blocked_read(void *opaque, hwaddr addr,
                                            uint64_t *pdata, unsigned size,
                                            MemTxAttrs attrs)
{
    ZynqTZDDR *s = opaque;

    qemu_log_mask(LOG_GUEST_ERROR,
                  "%s: blocked NS read at 0x%" HWADDR_PRIx
                  " (section %u)\n", s->label, addr,
                  (unsigned)(addr / s->section_size));
    *pdata = 0;
    return MEMTX_DECODE_ERROR;
}

static MemTxResult zynq_tz_ddr_blocked_write(void *opaque, hwaddr addr,
                                             uint64_t value, unsigned size,
                                             MemTxAttrs attrs)
{
    ZynqTZDDR *s = opaque;

    qemu_log_mask(LOG_GUEST_ERROR,
                  "%s: blocked NS write at 0x%" HWADDR_PRIx
                  " (section %u)\n", s->label, addr,
                  (unsigned)(addr / s->section_size));
    return MEMTX_DECODE_ERROR;
}

static const MemoryRegionOps zynq_tz_ddr_blocked_ops = {
    .read_with_attrs = zynq_tz_ddr_blocked_read,
    .write_with_attrs = zynq_tz_ddr_blocked_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 8,
    .impl.min_access_size = 1,
    .impl.max_access_size = 8,
};

static IOMMUTLBEntry zynq_tz_ddr_translate(IOMMUMemoryRegion *iommu,
                                           hwaddr addr,
                                           IOMMUAccessFlags flags,
                                           int iommu_idx)
{
    ZynqTZDDR *s = ZYNQ_TZ_DDR(container_of(iommu, ZynqTZDDR, upstream));
    bool ns_allowed = zynq_tz_ddr_addr_is_ns_allowed(s, addr);
    bool ok = (iommu_idx == IOMMU_IDX_S) || ns_allowed;
    hwaddr base = addr & ~((hwaddr)s->section_size - 1);

    IOMMUTLBEntry ret = {
        .iova = base,
        .translated_addr = base,
        .addr_mask = s->section_size - 1,
        .perm = IOMMU_RW,
        .target_as = ok ? &s->downstream_as : &s->blocked_io_as,
    };

    return ret;
}

static int zynq_tz_ddr_attrs_to_index(IOMMUMemoryRegion *iommu,
                                      MemTxAttrs attrs)
{
    /*
     * Treat unspecified attributes as secure, matching the tz-mpc
     * convention (initial image loading uses unspecified attributes).
     */
    return (attrs.unspecified || attrs.secure) ? IOMMU_IDX_S : IOMMU_IDX_NS;
}

static int zynq_tz_ddr_num_indexes(IOMMUMemoryRegion *iommu)
{
    return IOMMU_NUM_INDEXES;
}

static void zynq_tz_ddr_notify_section(ZynqTZDDR *s, unsigned section,
                                       bool ns_allowed)
{
    hwaddr addr = (hwaddr)section * s->section_size;
    IOMMUTLBEvent event = { 0 };

    if (addr >= memory_region_size(MEMORY_REGION(&s->upstream))) {
        return;
    }

    event.entry.iova = addr;
    event.entry.translated_addr = addr;
    event.entry.addr_mask = s->section_size - 1;

    /* An in-place mapping change is notified as UNMAP followed by MAP. */
    event.type = IOMMU_NOTIFIER_UNMAP;
    event.entry.perm = IOMMU_NONE;
    memory_region_notify_iommu(&s->upstream, IOMMU_IDX_S, event);
    memory_region_notify_iommu(&s->upstream, IOMMU_IDX_NS, event);

    event.type = IOMMU_NOTIFIER_MAP;
    event.entry.perm = IOMMU_RW;

    /* Secure transactions always reach downstream. */
    event.entry.target_as = &s->downstream_as;
    memory_region_notify_iommu(&s->upstream, IOMMU_IDX_S, event);

    /* Non-secure transactions reach downstream only if the bit is set. */
    event.entry.target_as = ns_allowed ?
                            &s->downstream_as : &s->blocked_io_as;
    memory_region_notify_iommu(&s->upstream, IOMMU_IDX_NS, event);
}

static uint64_t zynq_tz_ddr_valid_mask(ZynqTZDDR *s)
{
    return MAKE_64BIT_MASK(0, s->num_sections);
}

void zynq_tz_ddr_set_ns_mask(ZynqTZDDR *s, uint64_t ns_mask)
{
    uint64_t old_mask, new_mask, changed;
    unsigned section;

    if (!s) {
        return;
    }

    old_mask = s->ns_mask;
    new_mask = ns_mask & zynq_tz_ddr_valid_mask(s);
    changed = old_mask ^ new_mask;
    s->ns_mask = new_mask;

    for (section = 0; section < s->num_sections; section++) {
        if (!(changed & (1ull << section))) {
            continue;
        }
        zynq_tz_ddr_notify_section(s, section,
                                   (new_mask >> section) & 1);
    }

    if (changed) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "%s: NS mask 0x%04" PRIx64 " -> 0x%04" PRIx64 "\n",
                      s->label, old_mask, new_mask);
    }
}

static void zynq_tz_ddr_reset(DeviceState *dev)
{
    ZynqTZDDR *s = ZYNQ_TZ_DDR(dev);

    zynq_tz_ddr_set_ns_mask(s, 0);
}

static int zynq_tz_ddr_post_load(void *opaque, int version_id)
{
    ZynqTZDDR *s = ZYNQ_TZ_DDR(opaque);
    unsigned section;

    s->ns_mask &= zynq_tz_ddr_valid_mask(s);
    for (section = 0; section < s->num_sections; section++) {
        zynq_tz_ddr_notify_section(s, section,
                                   (s->ns_mask >> section) & 1);
    }
    return 0;
}

static void zynq_tz_ddr_realize(DeviceState *dev, Error **errp)
{
    Object *obj = OBJECT(dev);
    SysBusDevice *sbd = SYS_BUS_DEVICE(dev);
    ZynqTZDDR *s = ZYNQ_TZ_DDR(dev);
    uint64_t size;

    if (!s->downstream) {
        error_setg(errp, "zynq-tz-ddr 'downstream' link not set");
        return;
    }

    if (!is_power_of_2(s->section_size) || !s->num_sections ||
        s->num_sections > 64) {
        error_setg(errp, "zynq-tz-ddr: invalid section size or count");
        return;
    }
    if (!s->label) {
        s->label = g_strdup("zynq-tz-ddr");
    }

    size = memory_region_size(s->downstream);

    memory_region_init_iommu(&s->upstream, sizeof(s->upstream),
                             TYPE_ZYNQ_TZ_DDR_IOMMU_MEMORY_REGION,
                             obj, "zynq-tz-ddr-upstream", size);

    memory_region_init_io(&s->blocked_io, obj, &zynq_tz_ddr_blocked_ops,
                          s, "zynq-tz-ddr-blocked-io", size);

    address_space_init(&s->downstream_as, s->downstream,
                       "zynq-tz-ddr-downstream");
    address_space_init(&s->blocked_io_as, &s->blocked_io,
                       "zynq-tz-ddr-blocked-io");

    sysbus_init_mmio(sbd, MEMORY_REGION(&s->upstream));

    s->ns_mask = 0;
}

static const VMStateDescription zynq_tz_ddr_vmstate = {
    .name = "zynq-tz-ddr",
    .version_id = 2,
    .minimum_version_id = 2,
    .post_load = zynq_tz_ddr_post_load,
    .fields = (const VMStateField[]) {
        VMSTATE_UINT64(ns_mask, ZynqTZDDR),
        VMSTATE_END_OF_LIST()
    }
};

static const Property zynq_tz_ddr_properties[] = {
    DEFINE_PROP_LINK("downstream", ZynqTZDDR, downstream,
                     TYPE_MEMORY_REGION, MemoryRegion *),
    DEFINE_PROP_UINT32("section-size", ZynqTZDDR, section_size,
                       ZYNQ_TZ_DDR_SECTION_SIZE),
    DEFINE_PROP_UINT32("num-sections", ZynqTZDDR, num_sections,
                       ZYNQ_TZ_DDR_NUM_SECTIONS),
    DEFINE_PROP_STRING("label", ZynqTZDDR, label),
};

static void zynq_tz_ddr_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = zynq_tz_ddr_realize;
    dc->vmsd = &zynq_tz_ddr_vmstate;
    device_class_set_legacy_reset(dc, zynq_tz_ddr_reset);
    device_class_set_props(dc, zynq_tz_ddr_properties);
}

static const TypeInfo zynq_tz_ddr_info = {
    .name = TYPE_ZYNQ_TZ_DDR,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(ZynqTZDDR),
    .class_init = zynq_tz_ddr_class_init,
};

static void zynq_tz_ddr_iommu_memory_region_class_init(ObjectClass *klass,
                                                       const void *data)
{
    IOMMUMemoryRegionClass *imrc = IOMMU_MEMORY_REGION_CLASS(klass);

    imrc->translate = zynq_tz_ddr_translate;
    imrc->attrs_to_index = zynq_tz_ddr_attrs_to_index;
    imrc->num_indexes = zynq_tz_ddr_num_indexes;
}

static const TypeInfo zynq_tz_ddr_iommu_memory_region_info = {
    .name = TYPE_ZYNQ_TZ_DDR_IOMMU_MEMORY_REGION,
    .parent = TYPE_IOMMU_MEMORY_REGION,
    .class_init = zynq_tz_ddr_iommu_memory_region_class_init,
};

static void zynq_tz_ddr_register_types(void)
{
    type_register_static(&zynq_tz_ddr_info);
    type_register_static(&zynq_tz_ddr_iommu_memory_region_info);
}

type_init(zynq_tz_ddr_register_types)
