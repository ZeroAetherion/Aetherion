//! Kernel policy for CPU exceptions: dump everything, in red, then stop.

use core::sync::atomic::{AtomicBool, Ordering};

use seraph_frame::trap::{self, PageFaultError, SelectorError, TrapContext, TrapFrame};
use seraph_frame::{cpu, paging, serial, stack};

use crate::{Outcome, console, kprint, kprintln};

/// Register the kernel's handler with the frame.
pub fn init() {
    trap::set_handler(on_trap);
}

fn on_trap(frame: &TrapFrame, ctx: &TrapContext) {
    match frame.vector {
        // RIP as an offset into the image (add the link base for the ELF's
        // symbol): this line is not a dump, so it must not give the KASLR
        // slide away, and no console line holds a kernel virtual address.
        3 => kprintln!(
            "\x1b[93m[trap] #BP Breakpoint at rip kernel+{:#x}; resuming\x1b[0m",
            frame.rip.wrapping_sub(paging::kernel_slide()).wrapping_sub(paging::KERNEL_LINK_BASE)
        ),
        _ => fatal(frame, ctx),
    }
}

static IN_FATAL: AtomicBool = AtomicBool::new(false);

fn fatal(f: &TrapFrame, ctx: &TrapContext) -> ! {
    if IN_FATAL.swap(true, Ordering::AcqRel) {
        // Faulted while dumping a fault: skip every layer that might be broken.
        serial::write_str("\n*** nested CPU exception while reporting a fatal trap; halting ***\n");
        cpu::halt_forever();
    }
    console::enter_panic_mode();

    let (mnemonic, name) =
        trap::exception_info(f.vector).map_or(("IRQ", "Unexpected Interrupt"), |e| (e.mnemonic, e.name));
    kprintln!();
    kprintln!("\x1b[91m*** CPU EXCEPTION: {} {} (vector {}) ***", mnemonic, name, f.vector);
    match f.vector {
        14 => kprintln!("  error  {:#018x}  [{}]", f.error_code, PageFaultError(f.error_code)),
        10..=13 => kprintln!("  error  {:#018x}  [{}]", f.error_code, SelectorError(f.error_code)),
        v if v < 32 && trap::has_error_code(v as u8) => kprintln!("  error  {:#018x}", f.error_code),
        _ => kprintln!("  error  (none)"),
    }
    kprintln!("  cr2    {:#018x}   cr3 {:#018x}", ctx.cr2, ctx.cr3);
    if matches!(f.vector, 8 | 14)
        && let Some(which) = stack::guard_hit(ctx.cr2)
    {
        kprintln!("  cr2 lies in the {} stack guard page: kernel stack overflow", which);
    }
    kprintln!("  rip    {:#018x}   cs  {:#06x}   rflags {:#010x}", f.rip, f.cs, f.rflags);
    kprintln!("  rsp    {:#018x}   ss  {:#06x}", f.rsp, f.ss);
    for row in f.gprs().chunks(4) {
        for (reg, value) in row {
            kprint!("  {:>3} {:#018x}", reg, value);
        }
        kprintln!();
    }
    // As Linux's `Kernel Offset:` line: the registers above hold addresses
    // as loaded; subtract the slide for the ELF's. Only ever printed here,
    // when the machine stops.
    kprintln!("  kernel offset {:#x} from {:#x}", paging::kernel_slide(), paging::KERNEL_LINK_BASE);
    kprintln!("System halted.\x1b[0m");
    crate::stop(Outcome::TrapDumped)
}
