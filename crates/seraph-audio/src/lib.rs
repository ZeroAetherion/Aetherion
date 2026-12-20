//! Aetherion's low-latency audio, in safe Rust.
//!
//! * [`hda`]: an Intel / AMD High Definition Audio controller driver. It
//!   resets the controller (`GCTL.CRST`), runs the CORB / RIRB command
//!   rings, discovers the codecs `STATESTS` reports, walks each audio
//!   function group's widget graph ([`hda::codec`]: converters, pins,
//!   mixers, selectors, jack presence, rates and sample sizes) into
//!   playback and capture *endpoints*, and runs DMA streams: a Buffer
//!   Descriptor List over a PCM ring, an interrupt on every period (IOC),
//!   and the position (DMA position buffer or `LPIB`) folded into a
//!   free-running frame counter.
//! * [`pcm`]: the PCM ring shared with Ring 3: formats, ring geometry, the
//!   status page the driver publishes (seqlock: hardware pointer, its
//!   timestamp, periods, xruns) and the control page the application
//!   writes (its own pointer), all as 64-bit atomics.
//! * [`uac2`]: the USB Audio Class 2.0 foundation: a strict descriptor
//!   parser (interface association, clock sources / selectors /
//!   multipliers, terminals, feature units, streaming alternate settings,
//!   Format Type I, isochronous data and feedback endpoints), the class
//!   requests, and the isochronous stream state machine over a transport
//!   trait in `seraph-usb`'s terms.
//! * [`service`]: stream capabilities, budget charges and the audit trail
//!   (`Object::Audio` / `Object::AudioStream`).
//! * [`hw`]: the frame binding: BAR 0 as an `MmioRegion`, an IOMMU
//!   `DmaSpace`, MSI-X entry 0 or MSI.
//!
//! **Zero copy, device-confined.** A stream's PCM ring is shared memory
//! mapped three ways: into the application, into the kernel (as atomics)
//! and into the controller's own IOMMU domain, read-only for playback.
//! The domain holds nothing else but the driver's command page and one
//! BDL page per stream; the status and control pages are never in it.
//!
//! The HDA driver is generic over [`Regs`], [`Dma`], [`Platform`] and
//! [`InterruptRouter`], and host-tested against `hda::sim`, a simulated
//! controller with codecs behind an IOMMU model. Every wait is bounded by
//! the platform clock; a controller or codec that misbehaves is reported
//! and left alone, never a panic.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod hda;
pub mod hw;
pub mod pcm;
pub mod service;
pub mod uac2;

use core::fmt;
use core::sync::atomic::AtomicU64;

/// Bytes per page of DMA memory.
pub const PAGE: u64 = 4096;

/// The controller's register BAR. HDA registers are 8, 16 and 32 bits
/// wide and status bits are write-1-to-clear, so every access has the
/// register's own width.
pub trait Regs {
    /// 8-bit read at byte offset `off`.
    fn read8(&self, off: u64) -> Option<u8>;
    /// 16-bit read.
    fn read16(&self, off: u64) -> Option<u16>;
    /// 32-bit read.
    fn read32(&self, off: u64) -> Option<u32>;
    /// 8-bit write; `false` if refused.
    fn write8(&mut self, off: u64, v: u8) -> bool;
    /// 16-bit write.
    fn write16(&mut self, off: u64, v: u16) -> bool;
    /// 32-bit write.
    fn write32(&mut self, off: u64, v: u32) -> bool;
}

/// Memory shared between the kernel, an application and (for a PCM ring)
/// the device: a handle that keeps the pages alive while cloned, exposed
/// only as atomics (kernel: `frame::shm::SharedMemory`).
pub trait SharedRing: Clone {
    /// 4 KiB pages.
    fn pages(&self) -> usize;
    /// The memory as 64-bit words (`pages * 512` of them).
    fn words(&self) -> &[AtomicU64];
}

/// Memory the controller may reach, named by I/O virtual address.
pub trait Dma {
    /// A PCM ring's memory.
    type Shared: SharedRing;
    /// A zeroed page the device may read and write; returns its IOVA.
    fn alloc_page(&mut self) -> Option<u64>;
    /// Give a page back (after the device can no longer use it).
    fn free_page(&mut self, iova: u64);
    /// Naturally aligned read inside page `iova`.
    fn read_u32(&self, iova: u64, off: u64) -> Option<u32>;
    /// Naturally aligned write inside page `iova`.
    fn write_u32(&mut self, iova: u64, off: u64, v: u32) -> bool;
    /// See [`write_u32`](Self::write_u32).
    fn write_u64(&mut self, iova: u64, off: u64, v: u64) -> bool;
    /// Map every page of `mem` at contiguous IOVAs, read-only for the
    /// device unless `writable`; returns the first IOVA. The mapping
    /// holds the memory until [`unmap_shared`](Self::unmap_shared).
    fn map_shared(&mut self, mem: &Self::Shared, writable: bool) -> Option<u64>;
    /// Unmap what [`map_shared`](Self::map_shared) mapped. `false` if the
    /// invalidation did not complete: the device may still reach the
    /// pages, so the caller must keep the memory alive.
    fn unmap_shared(&mut self, iova: u64, pages: usize) -> bool;
    /// IOVA pages mapped now.
    fn mapped_pages(&self) -> usize;
}

/// Clock for every bounded wait and every position timestamp.
pub trait Platform {
    /// Monotonic nanoseconds.
    fn now_ns(&self) -> u64;
}

/// MSI-X (or MSI) routing for the controller's one interrupt.
pub trait InterruptRouter {
    /// Route entry `entry`; returns the CPU vector.
    fn route(&mut self, entry: u16) -> Option<u8>;
    /// Mask and free everything routed.
    fn release(&mut self);
}

/// A router that routes nothing (polling only).
#[derive(Debug, Default)]
pub struct NoInterrupts;

impl InterruptRouter for NoInterrupts {
    fn route(&mut self, _entry: u16) -> Option<u8> {
        None
    }
    fn release(&mut self) {}
}

/// Which way a stream's samples go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// The device reads the ring.
    Playback,
    /// The device writes the ring.
    Capture,
}

/// Driver failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioError {
    /// No enforcing IOMMU covers the controller: refused before touching it.
    NoIommu,
    /// Not an HDA controller, or one this driver cannot drive.
    NotSupported(&'static str),
    /// A register access was refused (BAR too small, hole).
    Mmio,
    /// No DMA page, a DMA page access failed, or a ring could not be mapped.
    Dma,
    /// A bounded wait ran out.
    Timeout(&'static str),
    /// A codec answered with something this driver refuses.
    Codec(&'static str),
    /// A sample format the endpoint (or the ring ABI) does not support.
    BadFormat,
    /// A ring geometry outside the limits, or memory too small for it.
    BadGeometry,
    /// The endpoint (or its converter) already has a stream.
    Busy,
    /// Every stream descriptor of that direction is in use.
    NoDescriptor,
    /// No such endpoint.
    NoEndpoint,
    /// No such stream.
    NoStream,
    /// The stream is in the wrong state for the request.
    State(&'static str),
    /// The controller stopped answering: nothing more is sent to it.
    Broken(&'static str),
    /// A USB transfer or descriptor error (USB audio).
    Usb(seraph_usb::UsbError),
}

impl fmt::Display for AudioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AudioError::NoIommu => write!(f, "no enforcing IOMMU"),
            AudioError::NotSupported(w) => write!(f, "not supported: {w}"),
            AudioError::Mmio => write!(f, "register access refused"),
            AudioError::Dma => write!(f, "DMA memory"),
            AudioError::Timeout(w) => write!(f, "timeout: {w}"),
            AudioError::Codec(w) => write!(f, "codec: {w}"),
            AudioError::BadFormat => write!(f, "sample format not supported"),
            AudioError::BadGeometry => write!(f, "ring geometry refused"),
            AudioError::Busy => write!(f, "endpoint busy"),
            AudioError::NoDescriptor => write!(f, "no free stream descriptor"),
            AudioError::NoEndpoint => write!(f, "no such endpoint"),
            AudioError::NoStream => write!(f, "no such stream"),
            AudioError::State(w) => write!(f, "stream state: {w}"),
            AudioError::Broken(w) => write!(f, "controller given up: {w}"),
            AudioError::Usb(e) => write!(f, "USB: {e}"),
        }
    }
}
