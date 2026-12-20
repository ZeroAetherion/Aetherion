//! The audio service's authority: who may open a stream, who pays for its
//! memory, what is audited, and the table of live streams.
//!
//! * `Object::Audio`: READ lists devices, endpoints and formats; READ |
//!   WRITE opens playback streams; READ | EXECUTE opens capture streams (a
//!   microphone is a separate right: a process that may play need not be
//!   able to listen).
//! * `Object::AudioStream(id)`: minted for the opener as a **child** of the
//!   `Audio` capability it opened through, with that capability's rights
//!   (READ is what the stream's own requests need: status, ring, start,
//!   stop), so revoking the parent revokes every stream opened
//!   through it; [`Table::sweep`] then finds them and the kernel closes
//!   them (device stopped, ring unmapped from the device's IOMMU domain,
//!   memory freed, budget refunded).
//! * A stream's memory (ring, status page, control page, the driver's BDL
//!   page) is charged to a payer's `MemoryBytes` budget before anything is
//!   allocated: the opener, or for a Ring-3 stream the personality's agent
//!   (process agents have no memory budget of their own).
//! * Every opening, closing and refusal is audited in the opener's chain
//!   (`AudioOpened`, `AudioClosed`, `AudioDenied`).
//!
//! The data plane is the driver's ([`crate::hda`]); this module never
//! touches a device.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use cherub_cap::{CapId, Rights};
use ophanim_agent::{AgentId, AuditKind, Object, Registry, Resource};

use crate::Direction;
use crate::pcm::{Layout, PAGE_BYTES};

/// `EACCES`.
pub const EACCES: i64 = 13;
/// `ENOMEM`.
pub const ENOMEM: i64 = 12;

/// Pages charged for a stream beside its ring: the status page, the
/// control page and the driver's descriptor-list page.
pub const OVERHEAD_PAGES: u64 = 3;

/// What a stream of `layout` costs its payer, in bytes.
pub const fn memory_bytes(layout: &Layout) -> u64 {
    (layout.data_pages as u64 + OVERHEAD_PAGES) * PAGE_BYTES
}

/// The rights opening a stream of `direction` needs on `Object::Audio`.
pub fn open_rights(direction: Direction) -> Rights {
    match direction {
        Direction::Playback => Rights::READ | Rights::WRITE,
        Direction::Capture => Rights::READ | Rights::EXECUTE,
    }
}

/// Audit a refusal; the negative errno.
pub fn denied(reg: &mut Registry, client: AgentId, stream: u64, errno: i64) -> i64 {
    let _ = reg.record(client, AuditKind::AudioDenied, stream, errno as u64);
    -errno
}

/// Whether `client`'s `cap` is an `Object::Audio` with `needed`: the
/// service id, or `-EACCES` (audited).
pub fn authorize(reg: &mut Registry, client: AgentId, cap: CapId, needed: Rights) -> Result<u64, i64> {
    match reg.lookup(client, cap, needed) {
        Ok(Object::Audio(id)) => Ok(id),
        _ => Err(denied(reg, client, 0, EACCES)),
    }
}

/// Whether `client`'s `cap` is its capability to stream `id` with
/// `needed`, or `-EACCES` (audited).
pub fn authorize_stream(reg: &mut Registry, client: AgentId, cap: CapId, id: u64, needed: Rights) -> Result<(), i64> {
    match reg.lookup(client, cap, needed) {
        Ok(Object::AudioStream(s)) if s == id => Ok(()),
        _ => Err(denied(reg, client, id, EACCES)),
    }
}

/// Charge `bytes` of stream memory to `payer`; `-ENOMEM` audited in the
/// opener's chain.
pub fn charge(reg: &mut Registry, client: AgentId, payer: AgentId, bytes: u64) -> Result<(), i64> {
    reg.charge(payer, Resource::MemoryBytes, bytes).map_err(|_| denied(reg, client, 0, ENOMEM))
}

/// Mint the opener's capability for new stream `id` as a child of
/// `parent` (its `Audio` capability) and audit the opening. `Err` if it
/// cannot be minted (the caller closes the stream and refunds).
pub fn finish_open(
    reg: &mut Registry,
    client: AgentId,
    parent: CapId,
    id: u64,
    endpoint: u32,
    direction: Direction,
) -> Result<CapId, i64> {
    let rights = parent.rights() & (Rights::READ | Rights::WRITE | Rights::EXECUTE);
    match reg.mint_derived(client, parent, Object::AudioStream(id), rights) {
        Ok(cap) => {
            let capture = u64::from(direction == Direction::Capture) << 32;
            let _ = reg.record(client, AuditKind::AudioOpened, id, u64::from(endpoint) | capture);
            Ok(cap)
        }
        Err(_) => Err(denied(reg, client, id, EACCES)),
    }
}

/// Close stream `e`'s books: its capability deleted (if it still exists),
/// the payer refunded, the closing audited (`periods`: what it completed).
pub fn finish_close(reg: &mut Registry, id: u64, e: &Entry, periods: u64) {
    if reg.lookup(e.owner, e.cap, Rights::NONE) == Ok(Object::AudioStream(id)) {
        let _ = reg.delete(e.owner, e.cap);
    }
    let _ = reg.refund(e.payer, Resource::MemoryBytes, e.charged);
    let _ = reg.record(e.owner, AuditKind::AudioClosed, id, periods);
}

/// A live stream's bookkeeping (the data-plane state is the driver's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Its owner.
    pub owner: AgentId,
    /// The owner's stream capability.
    pub cap: CapId,
    /// Whose `MemoryBytes` budget pays for it.
    pub payer: AgentId,
    /// Bytes charged to the payer.
    pub charged: u64,
    /// The controller (index in the kernel's list) and the driver's
    /// stream id on it.
    pub device: (usize, usize),
    /// The endpoint (the service's global index).
    pub endpoint: u32,
    /// Which way the samples go.
    pub direction: Direction,
}

/// Every live stream.
#[derive(Debug)]
pub struct Table {
    entries: BTreeMap<u64, Entry>,
    next: u64,
}

impl Default for Table {
    fn default() -> Self {
        Self { entries: BTreeMap::new(), next: 1 }
    }
}

impl Table {
    /// A fresh stream id (never reused).
    pub fn next_id(&mut self) -> u64 {
        self.next += 1;
        self.next - 1
    }

    /// Add stream `id`.
    pub fn insert(&mut self, id: u64, e: Entry) {
        self.entries.insert(id, e);
    }

    /// Stream `id`.
    pub fn get(&self, id: u64) -> Option<&Entry> {
        self.entries.get(&id)
    }

    /// Take stream `id` out.
    pub fn remove(&mut self, id: u64) -> Option<Entry> {
        self.entries.remove(&id)
    }

    /// Live streams.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// None live.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every live stream, by id.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &Entry)> {
        self.entries.iter().map(|(&id, e)| (id, e))
    }

    /// The stream on `device` with the driver's stream id `stream`.
    pub fn find(&self, device: usize, stream: usize) -> Option<u64> {
        self.entries.iter().find(|(_, e)| e.device == (device, stream)).map(|(&id, _)| id)
    }

    /// Take out streams whose capability is gone (revoked, deleted, owner
    /// exited); the caller closes them and calls [`finish_close`].
    pub fn sweep(&mut self, reg: &Registry) -> Vec<(u64, Entry)> {
        let dead: Vec<u64> = self
            .entries
            .iter()
            .filter(|(id, e)| reg.lookup(e.owner, e.cap, Rights::NONE) != Ok(Object::AudioStream(**id)))
            .map(|(&id, _)| id)
            .collect();
        dead.into_iter().filter_map(|id| self.entries.remove(&id).map(|e| (id, e))).collect()
    }
}

#[cfg(test)]
mod tests {
    use ophanim_agent::Budget;

    use super::*;
    use crate::pcm::{Format, Geometry};

    struct World {
        reg: Registry,
        init: AgentId,
        /// The personality: pays for Ring-3 streams.
        payer: AgentId,
        player: AgentId,
        orig: CapId,
        /// The player's capabilities: playback, capture, query only.
        play: CapId,
        listen: CapId,
        query: CapId,
    }

    fn world() -> World {
        let mut reg = Registry::new();
        let init = reg.bootstrap("init", Budget::unlimited()).unwrap();
        let auth = reg.agent(init).unwrap().self_cap();
        let (payer, to_payer) = reg.spawn(init, auth, "linux", Budget::ZERO, Rights::READ).unwrap();
        reg.transfer(init, to_payer, Resource::MemoryBytes, 64 * 1024).unwrap();
        let (player, to_player) = reg.spawn(init, auth, "player", Budget::ZERO, Rights::READ).unwrap();
        let orig = reg.grant_original(init, Object::Audio(1), Rights::ALL).unwrap();
        let play = reg.delegate(init, orig, to_player, Rights::READ | Rights::WRITE).unwrap();
        let listen = reg.delegate(init, orig, to_player, Rights::READ | Rights::EXECUTE).unwrap();
        let query = reg.delegate(init, orig, to_player, Rights::READ).unwrap();
        World { reg, init, payer, player, orig, play, listen, query }
    }

    fn count(w: &World, agent: AgentId, kind: AuditKind) -> usize {
        w.reg.agent(agent).unwrap().audit().count(kind)
    }

    fn used(w: &World) -> u64 {
        w.reg.agent(w.payer).unwrap().budget().used(Resource::MemoryBytes)
    }

    #[derive(Clone, Copy)]
    enum Cap {
        Play,
        Listen,
        Query,
    }

    /// Open as the kernel does: authorize, charge, mint, record.
    fn open(w: &mut World, table: &mut Table, cap: Cap, direction: Direction, bytes: u64) -> Result<u64, i64> {
        let cap = match cap {
            Cap::Play => w.play,
            Cap::Listen => w.listen,
            Cap::Query => w.query,
        };
        authorize(&mut w.reg, w.player, cap, open_rights(direction))?;
        charge(&mut w.reg, w.player, w.payer, bytes)?;
        let id = table.next_id();
        match finish_open(&mut w.reg, w.player, cap, id, 2, direction) {
            Ok(stream) => {
                let e = Entry {
                    owner: w.player,
                    cap: stream,
                    payer: w.payer,
                    charged: bytes,
                    device: (0, id as usize),
                    endpoint: 2,
                    direction,
                };
                table.insert(id, e);
                Ok(id)
            }
            Err(e) => {
                let _ = w.reg.refund(w.payer, Resource::MemoryBytes, bytes);
                Err(e)
            }
        }
    }

    #[test]
    fn rights_decide_the_direction() {
        let mut w = world();
        let mut t = Table::default();
        assert_eq!(authorize(&mut w.reg, w.player, w.query, Rights::READ), Ok(1));
        assert_eq!(open(&mut w, &mut t, Cap::Query, Direction::Playback, 4096), Err(-EACCES));
        assert_eq!(open(&mut w, &mut t, Cap::Play, Direction::Capture, 4096), Err(-EACCES));
        assert_eq!(open(&mut w, &mut t, Cap::Listen, Direction::Playback, 4096), Err(-EACCES));
        assert_eq!((count(&w, w.player, AuditKind::AudioDenied), used(&w), t.len()), (3, 0, 0));
        let a = open(&mut w, &mut t, Cap::Play, Direction::Playback, 4096).unwrap();
        let b = open(&mut w, &mut t, Cap::Listen, Direction::Capture, 8192).unwrap();
        assert_eq!((a, b, t.len(), used(&w)), (1, 2, 2, 12_288));
        assert_eq!(count(&w, w.player, AuditKind::AudioOpened), 2);
        let last = w.reg.agent(w.player).unwrap().audit().iter().last().unwrap().args();
        assert_eq!(last, (2, 2 | 1 << 32));
        // A stream capability names its own stream only, with its rights.
        let (ea, eb) = (*t.get(a).unwrap(), *t.get(b).unwrap());
        assert_eq!(authorize_stream(&mut w.reg, w.player, ea.cap, a, Rights::READ | Rights::WRITE), Ok(()));
        assert_eq!(authorize_stream(&mut w.reg, w.player, ea.cap, b, Rights::READ), Err(-EACCES));
        assert_eq!(authorize_stream(&mut w.reg, w.player, ea.cap, a, Rights::EXECUTE), Err(-EACCES));
        assert_eq!(authorize_stream(&mut w.reg, w.init, ea.cap, a, Rights::READ), Err(-EACCES));
        assert_eq!(authorize(&mut w.reg, w.player, eb.cap, Rights::READ), Err(-EACCES));
        assert_eq!((t.find(0, 2), t.find(0, 9), t.find(1, 2)), (Some(2), None, None));
        assert_eq!(t.iter().map(|(id, _)| id).collect::<Vec<u64>>(), [1, 2]);
    }

    #[test]
    fn the_payer_pays_and_is_refunded() {
        let mut w = world();
        let mut t = Table::default();
        let layout = Geometry { period_frames: 1024, periods: 4 }.layout(Format::CD48).unwrap();
        let bytes = memory_bytes(&layout);
        assert_eq!(bytes, (4 + 3) * 4096);
        let a = open(&mut w, &mut t, Cap::Play, Direction::Playback, bytes).unwrap();
        let b = open(&mut w, &mut t, Cap::Play, Direction::Playback, bytes).unwrap();
        assert_eq!(used(&w), 2 * bytes);
        // The budget holds 64 KiB: a third stream of 28 KiB does not fit.
        assert_eq!(open(&mut w, &mut t, Cap::Play, Direction::Playback, bytes), Err(-ENOMEM));
        assert_eq!((used(&w), t.len(), count(&w, w.player, AuditKind::AudioDenied)), (2 * bytes, 2, 1));
        // The opener's own budget was never touched.
        assert_eq!(w.reg.agent(w.player).unwrap().budget().used(Resource::MemoryBytes), 0);
        let e = t.remove(a).unwrap();
        finish_close(&mut w.reg, a, &e, 17);
        assert_eq!((used(&w), t.len()), (bytes, 1));
        assert!(w.reg.lookup(w.player, e.cap, Rights::NONE).is_err());
        let last = w.reg.agent(w.player).unwrap().audit().iter().last().unwrap();
        assert_eq!((last.kind(), last.args()), (AuditKind::AudioClosed, (a, 17)));
        // Room again; ids are never reused.
        let c = open(&mut w, &mut t, Cap::Play, Direction::Playback, bytes).unwrap();
        assert_eq!((b, c), (2, 3));
        assert!(w.reg.agent(w.player).unwrap().audit().verify());
    }

    #[test]
    fn revocation_closes_every_stream_opened_through_the_capability() {
        let mut w = world();
        let mut t = Table::default();
        let a = open(&mut w, &mut t, Cap::Play, Direction::Playback, 4096).unwrap();
        let b = open(&mut w, &mut t, Cap::Play, Direction::Playback, 4096).unwrap();
        let c = open(&mut w, &mut t, Cap::Listen, Direction::Capture, 4096).unwrap();
        assert!(t.sweep(&w.reg).is_empty());
        // The player deletes one stream capability itself.
        w.reg.delete(w.player, t.get(b).unwrap().cap).unwrap();
        let dead = t.sweep(&w.reg);
        assert_eq!(dead.iter().map(|(id, _)| *id).collect::<Vec<u64>>(), [b]);
        for (id, e) in &dead {
            finish_close(&mut w.reg, *id, e, 0);
        }
        assert_eq!(used(&w), 8192);
        // Its playback capability goes (with everything derived from it):
        // the playback stream goes, the capture stream (another
        // capability's child) stays.
        w.reg.delete(w.player, w.play).unwrap();
        let dead = t.sweep(&w.reg);
        assert_eq!(dead.iter().map(|(id, _)| *id).collect::<Vec<u64>>(), [a]);
        dead.iter().for_each(|(id, e)| finish_close(&mut w.reg, *id, e, 0));
        assert_eq!((t.len(), used(&w)), (1, 4096));
        assert_eq!(open(&mut w, &mut t, Cap::Play, Direction::Playback, 4096), Err(-EACCES));
        // init revokes the service capability: everything goes.
        w.reg.revoke(w.init, w.orig).unwrap();
        let dead = t.sweep(&w.reg);
        assert_eq!(dead.iter().map(|(id, _)| *id).collect::<Vec<u64>>(), [c]);
        dead.iter().for_each(|(id, e)| finish_close(&mut w.reg, *id, e, 0));
        assert!(t.is_empty());
        assert_eq!(used(&w), 0);
        assert_eq!(count(&w, w.player, AuditKind::AudioClosed), 3);
        assert_eq!(authorize(&mut w.reg, w.player, w.query, Rights::READ), Err(-EACCES));
    }

    #[test]
    fn an_exited_owner_leaves_streams_to_sweep() {
        let mut w = world();
        let mut t = Table::default();
        let a = open(&mut w, &mut t, Cap::Play, Direction::Playback, 4096).unwrap();
        w.reg.exit(w.player).unwrap();
        let dead = t.sweep(&w.reg);
        assert_eq!(dead.len(), 1);
        // The owner is gone: the refund still reaches the payer.
        finish_close(&mut w.reg, a, &dead[0].1, 3);
        assert_eq!((used(&w), t.len()), (0, 0));
    }
}
