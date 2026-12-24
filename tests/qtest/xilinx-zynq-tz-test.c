/*
 * QTests for the Xilinx Zynq TrustZone register models.
 *
 * Note: qtest memory accesses use MemTxAttrs with attrs.unspecified, which
 * the TZ_DDR_RAM firewall treats as secure (matching the image-loading
 * convention).  These tests therefore cover only the registers and secure
 * accesses, not the blocking of non-secure ones.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "libqtest.h"
#include "libqtest-single.h"

#define ZYNQ_SLCR_LOCK           0xF8000004
#define ZYNQ_SLCR_UNLOCK         0xF8000008
#define ZYNQ_TZ_OCM_RAM0         0xF8000400
#define ZYNQ_TZ_OCM_RAM1         0xF8000404
#define ZYNQ_TZ_DDR_RAM          0xF8000430
#define ZYNQ_SECURITY6_APB_SLV   0xE0200018
#define ZYNQ_TZ_TEST_PERIPH      0xE0201000
#define ZYNQ_TZ_TEST_PERIPH2     0xE0202000
#define ZYNQ_TZ_DMA_NS           0xF8000440

#define SLCR_UNLOCK_KEY          0xDF0D
#define SLCR_LOCK_KEY            0x767B

static void test_tz_ddr_ram_register(void)
{
    QTestState *qts = qtest_init("-machine xilinx-zynq-a9 -m 1G");

    /* Reset value is all-secure. */
    g_assert_cmpuint(qtest_readl(qts, ZYNQ_TZ_DDR_RAM), ==, 0);

    /* SLCR writes require unlocking first. */
    qtest_writel(qts, ZYNQ_SLCR_UNLOCK, SLCR_UNLOCK_KEY);
    qtest_writel(qts, ZYNQ_TZ_DDR_RAM, 0xE);
    g_assert_cmpuint(qtest_readl(qts, ZYNQ_TZ_DDR_RAM), ==, 0xE);

    /* Only the low 16 section bits are implemented. */
    qtest_writel(qts, ZYNQ_TZ_DDR_RAM, 0xFFFF1234);
    g_assert_cmpuint(qtest_readl(qts, ZYNQ_TZ_DDR_RAM), ==, 0x1234);

    /* Other SLCR TrustZone registers remain storage in the prototype. */
    qtest_writel(qts, ZYNQ_TZ_DMA_NS, 0xA5A5);
    g_assert_cmpuint(qtest_readl(qts, ZYNQ_TZ_DMA_NS), ==, 0xA5A5);

    /* A locked SLCR rejects TZ_DDR_RAM updates. */
    qtest_writel(qts, ZYNQ_SLCR_LOCK, SLCR_LOCK_KEY);
    qtest_writel(qts, ZYNQ_TZ_DDR_RAM, 0x1);
    g_assert_cmpuint(qtest_readl(qts, ZYNQ_TZ_DDR_RAM), ==, 0x1234);

    /*
     * qtest memory transactions use unspecified attributes, which the
     * firewall treats as secure, so DDR remains accessible even after the
     * mask is changed.
     */
    qtest_writel(qts, ZYNQ_SLCR_UNLOCK, SLCR_UNLOCK_KEY);
    qtest_writel(qts, ZYNQ_TZ_DDR_RAM, 0);
    qtest_writel(qts, 0x00100000, 0x11111111);
    qtest_writel(qts, 0x04000000, 0x22222222);
    qtest_writel(qts, 0x0C000000, 0x33333333);
    g_assert_cmpuint(qtest_readl(qts, 0x00100000), ==, 0x11111111);
    g_assert_cmpuint(qtest_readl(qts, 0x04000000), ==, 0x22222222);
    g_assert_cmpuint(qtest_readl(qts, 0x0C000000), ==, 0x33333333);

    qtest_quit(qts);
}

static void test_tz_ocm_ram_registers(void)
{
    QTestState *qts = qtest_init("-machine xilinx-zynq-a9");

    g_assert_cmpuint(qtest_readl(qts, ZYNQ_TZ_OCM_RAM0), ==, 0);
    g_assert_cmpuint(qtest_readl(qts, ZYNQ_TZ_OCM_RAM1), ==, 0);

    /* All 32 bits of both registers are implemented: 64 pages of 4 KiB. */
    qtest_writel(qts, ZYNQ_SLCR_UNLOCK, SLCR_UNLOCK_KEY);
    qtest_writel(qts, ZYNQ_TZ_OCM_RAM0, 0x80000001);
    qtest_writel(qts, ZYNQ_TZ_OCM_RAM1, 0x80010000);
    g_assert_cmpuint(qtest_readl(qts, ZYNQ_TZ_OCM_RAM0), ==, 0x80000001);
    g_assert_cmpuint(qtest_readl(qts, ZYNQ_TZ_OCM_RAM1), ==, 0x80010000);

    /* A locked SLCR rejects updates. */
    qtest_writel(qts, ZYNQ_SLCR_LOCK, SLCR_LOCK_KEY);
    qtest_writel(qts, ZYNQ_TZ_OCM_RAM1, 0);
    g_assert_cmpuint(qtest_readl(qts, ZYNQ_TZ_OCM_RAM1), ==, 0x80010000);

    /* Secure access works on open and closed pages. */
    qtest_writel(qts, 0xFFFF0000, 0x11111111);
    qtest_writel(qts, 0xFFFF1000, 0x22222222);
    g_assert_cmpuint(qtest_readl(qts, 0xFFFF0000), ==, 0x11111111);
    g_assert_cmpuint(qtest_readl(qts, 0xFFFF1000), ==, 0x22222222);

    qtest_quit(qts);
}

static void test_security6_register_and_peripheral(void)
{
    QTestState *qts = qtest_init("-machine xilinx-zynq-a9");

    /* Reset values. */
    g_assert_cmpuint(qtest_readl(qts, ZYNQ_SECURITY6_APB_SLV), ==, 0);
    g_assert_cmpuint(qtest_readl(qts, ZYNQ_TZ_TEST_PERIPH), ==, 0);

    /* Secure access can write and read back the APB slave security mask. */
    qtest_writel(qts, ZYNQ_SECURITY6_APB_SLV, 0x7FFF);
    g_assert_cmpuint(qtest_readl(qts, ZYNQ_SECURITY6_APB_SLV), ==, 0x7FFF);

    /* Secure access to both synthetic test peripherals succeeds. */
    qtest_writel(qts, ZYNQ_TZ_TEST_PERIPH, 0xCAFEBABE);
    g_assert_cmpuint(qtest_readl(qts, ZYNQ_TZ_TEST_PERIPH), ==, 0xCAFEBABE);
    qtest_writel(qts, ZYNQ_TZ_TEST_PERIPH2, 0xDEADBEEF);
    g_assert_cmpuint(qtest_readl(qts, ZYNQ_TZ_TEST_PERIPH2), ==, 0xDEADBEEF);

    /* Mask width is 16 bits. */
    qtest_writel(qts, ZYNQ_SECURITY6_APB_SLV, 0xABCD1234);
    g_assert_cmpuint(qtest_readl(qts, ZYNQ_SECURITY6_APB_SLV), ==, 0x1234);

    qtest_quit(qts);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    qtest_add_func("xilinx-zynq-tz/tz-ddr-ram-register",
                   test_tz_ddr_ram_register);
    qtest_add_func("xilinx-zynq-tz/tz-ocm-ram-registers",
                   test_tz_ocm_ram_registers);
    qtest_add_func("xilinx-zynq-tz/security6-register-and-peripheral",
                   test_security6_register_and_peripheral);
    return g_test_run();
}
