/*
 * Xilinx Zynq TZ_DDR_RAM TrustZone DDR firewall emulation
 *
 * This device models the DDR protection controlled by the Zynq SLCR
 * TZ_DDR_RAM register: 16 sections of 64 MiB each. A set bit allows
 * non-secure access to that section; a clear bit makes it secure-only.
 * With other section properties it also models the on-chip memory
 * protection (TZ_OCM_RAM0/1: 64 pages of 4 KiB).
 *
 * QEMU interface:
 * + sysbus MMIO region 0: upstream IOMMU memory region mapped over DDR
 * + Property "downstream": MemoryRegion defining the downstream memory
 * + Property "section-size": size of a section in bytes (default 64 MiB)
 * + Property "num-sections": number of sections, at most 64 (default 16)
 * + Property "label": name used in log messages (default "zynq-tz-ddr")
 *
 * Attribute limitation: transactions with attrs.unspecified are treated as
 * secure (matching the tz-mpc convention used for image loading and qtest).
 * CPU NS accesses set attrs.secure=false and are filtered.  A future DMA or
 * other bus-master model must propagate MemTxAttrs correctly or it would
 * bypass this CPU-transaction-oriented firewall.
 */

#ifndef ZYNQ_TZ_DDR_H
#define ZYNQ_TZ_DDR_H

#include "hw/core/sysbus.h"
#include "system/memory.h"
#include "qom/object.h"

#define TYPE_ZYNQ_TZ_DDR "zynq-tz-ddr"
OBJECT_DECLARE_SIMPLE_TYPE(ZynqTZDDR, ZYNQ_TZ_DDR)

#define TYPE_ZYNQ_TZ_DDR_IOMMU_MEMORY_REGION "zynq-tz-ddr-iommu-memory-region"

#define ZYNQ_TZ_DDR_SECTION_SIZE (64 * 1024 * 1024)
#define ZYNQ_TZ_DDR_NUM_SECTIONS 16

struct ZynqTZDDR {
    /*< private >*/
    SysBusDevice parent_obj;

    /*< public >*/
    MemoryRegion *downstream;

    IOMMUMemoryRegion upstream;
    MemoryRegion blocked_io;

    AddressSpace downstream_as;
    AddressSpace blocked_io_as;

    uint32_t section_size;
    uint32_t num_sections;
    char *label;

    /* Bit N set means section N is non-secure */
    uint64_t ns_mask;
};

void zynq_tz_ddr_set_ns_mask(ZynqTZDDR *s, uint64_t ns_mask);

#endif /* ZYNQ_TZ_DDR_H */
