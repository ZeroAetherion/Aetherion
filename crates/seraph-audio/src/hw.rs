//! Binding to the frame: BAR 0 through `pci::map_bar` (an `MmioRegion`),
//! DMA pages and PCM rings through an IOMMU-enforced `DmaSpace`, the
//! controller's interrupt on MSI-X entry 0 or its MSI.
//!
//! [`attach`] keeps the DMA-firewall order of `seraph_nvme::hw::attach`,
//! with one step in front: the controller is put into reset *through its
//! registers* first ([`crate::hda::quiesce`]), so a controller that
//! firmware left running (CORB / RIRB or a stream pointing at firmware
//! memory) issues no DMA request once it may master the bus. Then: refuse
//! unless an enforcing IOMMU guards the function, attach it to a fresh
//! (default-deny) domain, bus mastering on, and only then the driver's
//! command page. The IOVA window lies below 4 GiB (and below the MSI
//! window), so controllers without 64-bit addressing (`GCAP.64OK` = 0)
//! work too. [`Binding::detach`] undoes it in reverse after the driver
//! closed every stream and left the controller in reset.
//!
//! Not done here: the PCI `TCSEL` traffic-class byte and vendor snoop
//! bits some chipsets want cleared live in configuration space, and the
//! frame has no safe configuration-space write. Controllers come out of
//! reset with traffic class 0 selected, which is what this driver needs.

use alloc::vec::Vec;
use core::sync::atomic::AtomicU64;

use power_iommu::DmaSpace;
use seraph_frame::iommu;
use seraph_frame::irq::{self, IrqHandler};
use seraph_frame::mmio::MmioRegion;
use seraph_frame::paging::FrameSource;
use seraph_frame::pci::{self, PciAddress};
use seraph_frame::shm::SharedMemory;

use crate::hda::{self, Config, Hda};
use crate::{AudioError, Dma, InterruptRouter, Platform, Regs, SharedRing};

/// First IOVA handed to the controller.
pub const IOVA_BASE: u64 = 0x1000_0000;
/// End of the controller's IOVA window (below the MSI window and 4 GiB).
pub const IOVA_LIMIT: u64 = 0xe000_0000;

/// PCI class / subclass of an HDA controller (programming interface 0x00
/// or 0x80).
pub const CLASS: (u8, u8) = (0x04, 0x03);

/// BAR 0.
#[derive(Debug)]
pub struct MmioRegs(MmioRegion);

impl Regs for MmioRegs {
    fn read8(&self, off: u64) -> Option<u8> {
        self.0.read8(off)
    }
    fn read16(&self, off: u64) -> Option<u16> {
        self.0.read16(off)
    }
    fn read32(&self, off: u64) -> Option<u32> {
        self.0.read32(off)
    }
    fn write8(&mut self, off: u64, v: u8) -> bool {
        self.0.write8(off, v)
    }
    fn write16(&mut self, off: u64, v: u16) -> bool {
        self.0.write16(off, v)
    }
    fn write32(&mut self, off: u64, v: u32) -> bool {
        self.0.write32(off, v)
    }
}

impl SharedRing for SharedMemory {
    fn pages(&self) -> usize {
        SharedMemory::pages(self)
    }
    fn words(&self) -> &[AtomicU64] {
        SharedMemory::words(self)
    }
}

/// DMA pages and rings in the controller's IOMMU domain.
pub struct HwDma {
    space: DmaSpace,
    frames: &'static dyn FrameSource,
}

impl core::fmt::Debug for HwDma {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HwDma({:?})", self.space)
    }
}

impl HwDma {
    /// The domain.
    pub fn space(&self) -> &DmaSpace {
        &self.space
    }
}

impl Dma for HwDma {
    type Shared = SharedMemory;

    fn alloc_page(&mut self) -> Option<u64> {
        self.space.alloc_page(self.frames, true).ok()
    }
    fn free_page(&mut self, iova: u64) {
        // On an invalidation failure the domain keeps (leaks) the page.
        let _ = self.space.free_page(self.frames, iova);
    }
    fn read_u32(&self, iova: u64, off: u64) -> Option<u32> {
        self.space.read_u32(iova, off)
    }
    fn write_u32(&mut self, iova: u64, off: u64, v: u32) -> bool {
        self.space.write_u32(iova, off, v)
    }
    fn write_u64(&mut self, iova: u64, off: u64, v: u64) -> bool {
        self.space.write_u64(iova, off, v)
    }
    fn map_shared(&mut self, mem: &SharedMemory, writable: bool) -> Option<u64> {
        self.space.map_shared(mem, writable).ok()
    }
    fn unmap_shared(&mut self, iova: u64, pages: usize) -> bool {
        self.space.unmap_shared(iova, pages as u64).is_ok()
    }
    fn mapped_pages(&self) -> usize {
        self.space.domain().mappings().count()
    }
}

/// The clock: the TSC through the kernel's calibration.
#[derive(Clone, Copy, Debug)]
pub struct Clock(pub fn() -> u64);

impl Platform for Clock {
    fn now_ns(&self) -> u64 {
        (self.0)()
    }
}

/// The controller's interrupt on MSI-X entry 0, else the function's MSI.
#[derive(Debug)]
pub struct Router {
    addr: PciAddress,
    cpu: usize,
    handler: IrqHandler,
    msix: Option<u8>,
    msi: Option<u8>,
}

impl Router {
    /// `"MSI-X"`, `"MSI"` or `"polled"`.
    pub fn mode(&self) -> &'static str {
        match (self.msix, self.msi) {
            (Some(_), _) => "MSI-X",
            (None, Some(_)) => "MSI",
            _ => "polled",
        }
    }
}

impl InterruptRouter for Router {
    fn route(&mut self, entry: u16) -> Option<u8> {
        if entry != 0 || self.msix.is_some() || self.msi.is_some() {
            return None;
        }
        let v = irq::alloc_vector(self.handler)?;
        if pci::msix_entries(self.addr).unwrap_or(0) > 0 && pci::enable_msix(self.addr, 0, self.cpu, v).is_ok() {
            self.msix = Some(v);
            return Some(v);
        }
        if pci::enable_msi(self.addr, self.cpu, v).is_ok() {
            self.msi = Some(v);
            return Some(v);
        }
        irq::free_vector(v);
        None
    }
    fn release(&mut self) {
        if let Some(v) = self.msix.take() {
            let _ = pci::mask_msix(self.addr, 0);
            irq::free_vector(v);
        }
        if let Some(v) = self.msi.take() {
            let _ = pci::disable_msi(self.addr);
            irq::free_vector(v);
        }
    }
}

/// The driver the kernel runs.
pub type HwHda = Hda<MmioRegs, HwDma, Clock>;

/// What [`attach`] set up besides the driver.
#[derive(Debug)]
pub struct Binding {
    addr: PciAddress,
    domain: u16,
    router: Router,
}

impl Binding {
    /// PCI address.
    pub fn addr(&self) -> PciAddress {
        self.addr
    }

    /// IOMMU domain the controller is confined to.
    pub fn domain(&self) -> u16 {
        self.domain
    }

    /// Interrupt delivery.
    pub fn mode(&self) -> &'static str {
        self.router.mode()
    }

    /// Close every stream and reset the controller, then mask and free
    /// the interrupt, stop bus mastering, drop the domain and unmap the BAR.
    pub fn detach(mut self, hda: HwHda) {
        let (regs, dma) = hda.shutdown();
        self.router.release();
        let _ = pci::set_bus_master(self.addr, false);
        drop(dma);
        drop(regs);
    }
}

/// Whether `addr` is an HDA controller (class 04:03).
pub fn is_hda(addr: PciAddress) -> bool {
    pci::read32(addr, 8).is_some_and(|v| ((v >> 24) as u8, (v >> 16) as u8) == CLASS)
}

/// Bring up the HDA controller at `addr` behind its own IOMMU domain, its
/// interrupt raising `handler` on `cpu`.
pub fn attach(
    addr: PciAddress,
    frames: &'static dyn FrameSource,
    handler: IrqHandler,
    cpu: usize,
    clock: fn() -> u64,
    cfg: Config,
) -> Result<(HwHda, Binding), AudioError> {
    // Refuse before touching the device: without an enforcing IOMMU it
    // could DMA anywhere once it masters the bus.
    if !iommu::guards(addr) {
        return Err(AudioError::NoIommu);
    }
    if !is_hda(addr) {
        return Err(AudioError::NotSupported("not an HDA controller"));
    }
    let mut regs = MmioRegs(pci::map_bar(addr, 0).map_err(|_| AudioError::Mmio)?);
    // Whatever firmware left running stops before it can master the bus.
    hda::quiesce(&mut regs, &Clock(clock))?;
    let mut space = DmaSpace::new(IOVA_BASE, IOVA_LIMIT).map_err(|_| AudioError::NoIommu)?;
    space.attach(addr).map_err(|_| AudioError::NoIommu)?;
    let domain = space.domain().id();
    pci::set_bus_master(addr, true).map_err(|_| AudioError::NoIommu)?;
    let mut router = Router { addr, cpu, handler, msix: None, msi: None };
    match Hda::init(regs, HwDma { space, frames }, Clock(clock), &mut router, cfg) {
        Ok(h) => Ok((h, Binding { addr, domain, router })),
        Err((e, regs, dma)) => {
            router.release();
            // Left in reset by init; stop mastering before the domain goes.
            let _ = pci::set_bus_master(addr, false);
            drop(dma);
            drop(regs);
            Err(e)
        }
    }
}

/// Every HDA controller among `devices` (address order), at most `max`.
pub fn find(devices: impl Iterator<Item = PciAddress>, max: usize) -> Vec<PciAddress> {
    devices.filter(|a| is_hda(*a)).take(max).collect()
}
