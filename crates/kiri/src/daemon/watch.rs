//! Changes made on the Mac to bind-mounted files, sent into the VM as
//! inotify events.
//!
//! The VM sees the Mac's files over virtiofs, and Apple's virtiofs server
//! tells the guest nothing when a file changes on the Mac: a file watcher in
//! a container (Vite, webpack, nodemon, `cargo watch`) never heard of a save
//! made in an editor on the Mac. Reads were always fresh; only the event was
//! missing.
//!
//! This watches the bind sources of running containers with FSEvents and
//! sends each change to the guest agent as `OP\tPATH` (`Msg::FsEvents`),
//! which raises the inotify event Linux would for a change made in the VM
//! (crates/kiri-init/src/linux/fsnotify.rs, and the guest kernel's
//! /proc/kiri-fsnotify). Nothing is written to the files.
//!
//! A change a container makes itself reaches the Mac too, and comes back as
//! a second event: watchers see it twice, which they take as one change.
//!
//! The same lines let the guest keep names and attributes it looked up past
//! Apple's one-second timeout (guest/kernel/patches/0015), since each change
//! expires what the guest cached for it. `W\tTREE` says a bind source is
//! watched; `L` every quarter second, after flushing FSEvents, that every
//! change up to then has been sent; `E` that changes may have been missed
//! (FSEvents dropped some, the Mac slept, a volume came or went, a watched
//! folder moved), which ends what the guest keeps; `R` that no tree is
//! watched any more (a source went or was replaced, a send failed, the VM is
//! another). `S\tPATH` expires a path FSEvents named without a change Linux
//! would report. Without an `L` for 750 ms, the guest falls back to Apple's
//! timeout.

use std::collections::HashMap;
use std::ffi::{CStr, c_char, c_void};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime};

use super::engine::Engine;
use super::vmlink::VmLink;

/// Where the Mac's filesystem is mounted in the VM.
const MAC_ROOT: &str = "/mnt/mac";
/// How often the guest is told that every change up to then has been sent,
/// and the bind sources are looked at again, while it keeps a tree. What it
/// was told holds for 750 ms (guest/kernel/patches/0015).
const TICK: Duration = Duration::from_millis(250);
/// How often the bind sources are looked at again while no tree is kept.
const IDLE: Duration = Duration::from_secs(1);
/// A tick later than this after the one before: the Mac slept, or this
/// thread stalled.
const LATE: Duration = Duration::from_secs(1);
/// A flush slower than this vouches for nothing: the guest counts its lease
/// from when it hears, not from when the changes were gathered.
const FLUSH_MAX: Duration = Duration::from_millis(100);
/// Keep watching a bind source across back-to-back `docker run --rm -v` gaps
/// longer than virtiofs's 1 s dentry cache timeout (#399).
const KEEP_RECENT: Duration = Duration::from_secs(3);
/// FSEvents' latency: changes within it arrive together.
const LATENCY: f64 = 0.05;
/// At most this many lines per message to the guest.
const BATCH: usize = 512;

static WAKE: OnceLock<Mutex<Option<Sender<Vec<(String, u32)>>>>> = OnceLock::new();

/// Wakes `kiri-watch` immediately when a container with Mac bind mounts starts,
/// so short-lived `docker run --rm -v` containers begin watching right away.
pub fn notify() {
    if let Some(lock) = WAKE.get()
        && let Ok(guard) = lock.lock()
        && let Some(tx) = guard.as_ref()
    {
        let _ = tx.send(Vec::new());
    }
}

pub fn start(engine: Weak<Engine>) {
    let _ = std::thread::Builder::new().name("kiri-watch".into()).spawn(move || run(engine));
}

fn active_sources(now: Vec<String>, recent: &mut HashMap<String, Instant>, at: Instant) -> Vec<String> {
    recent.retain(|_, seen| at.saturating_duration_since(*seen) < KEEP_RECENT);
    for p in &now {
        recent.insert(p.clone(), at);
    }
    let mut all: Vec<String> = now;
    for p in recent.keys() {
        if !all.contains(p) {
            all.push(p.clone());
        }
    }
    all.sort();
    all
}

fn run(engine: Weak<Engine>) {
    let (tx, rx) = channel::<Vec<(String, u32)>>();
    if let Ok(mut slot) = WAKE.get_or_init(|| Mutex::new(None)).lock() {
        *slot = Some(tx.clone());
    }
    let mut stream: Option<Stream> = None;
    let mut roots: Vec<Root> = Vec::new();
    let mut recent: HashMap<String, Instant> = HashMap::new();
    let mut known = Known::new();
    let mut lease = Lease::new();
    let mut next_tick = Instant::now() + TICK;
    loop {
        let Some(e) = engine.upgrade() else { return };
        let now = active_sources(e.mac_bind_sources(), &mut recent, Instant::now());
        if !roots.iter().map(|r| &r.path).eq(now.iter()) {
            // The new stream picks up where the old one stopped, so changes
            // made in between are not lost; Known is kept with it.
            let last = stream.as_ref().map_or(0, Stream::last_id);
            drop(stream.take()); // stops the old one
            // A source new to this stream has nothing from before now: the
            // resumed stream would replay its folder's whole history.
            let cur = current_event_id();
            roots = now.into_iter().map(|path| roots.iter().find(|r| r.path == path).cloned().unwrap_or_else(|| Root::new(path, cur))).collect();
            let since = since_for(last);
            if since == SINCE_NOW {
                known = Known::new();
            }
            known.sync(&roots);
            if !roots.is_empty() {
                let dirs = watch_dirs(&roots.iter().map(|r| r.path.clone()).collect::<Vec<_>>());
                stream = Stream::start(&dirs, roots.clone(), tx.clone(), since, cur).inspect_err(|err| crate::diag::warn!("could not watch bind mounts for changes", error = err)).ok();
            }
            lease.want = if stream.is_some() { keepable(&roots, &mut lease.ids) } else { Vec::new() };
            // A tree no longer watched must not stay kept: tell the guest now.
            next_tick = Instant::now();
        }
        drop(e);
        let first = match rx.recv_timeout(next_tick.saturating_duration_since(Instant::now())) {
            Ok(events) => events,
            Err(RecvTimeoutError::Timeout) => Vec::new(),
            Err(RecvTimeoutError::Disconnected) => return,
        };
        // Once a tick: whatever FSEvents still holds back for its latency,
        // then the guest's lease, if every change up to the flush is sent
        // (a resumed stream has replayed what it missed) and soon enough.
        let mut flushed = None;
        if Instant::now() >= next_tick {
            // A source moved, replaced or unmounted meanwhile is not kept.
            lease.want = if stream.is_some() { keepable(&roots, &mut lease.ids) } else { Vec::new() };
            // With no tree kept there is no lease to renew.
            let idle = lease.want.is_empty() && lease.told.is_empty();
            next_tick = Instant::now() + if idle { IDLE } else { TICK };
            if idle {
                lease.last = None;
            } else if lease.late(SystemTime::now(), Instant::now()) {
                lease.reset = true;
            }
            if !idle && let Some(s) = &stream {
                let replayed = s.replayed();
                let at = Instant::now();
                s.flush();
                flushed = replayed.then_some(at);
            }
        }
        let kept = [lease.want.as_slice(), lease.told.as_slice()].concat();
        let batch = lines(first, &rx, &roots, &kept, &mut known);
        if batch.lost || batch.linked || batch.replaced {
            lease.reset = true;
        }
        if batch.volumes {
            lease.reset = true;
            lease.want = if stream.is_some() { keepable(&roots, &mut lease.ids) } else { Vec::new() };
        }
        if batch.lines.is_empty() && flushed.is_none() && !lease.owed() {
            continue;
        }
        let Some(e) = engine.upgrade() else { return };
        let Some(vm) = e.awake_link() else {
            // Changes the guest won't hear of: what it was told no longer holds.
            lease.forget = true;
            continue;
        };
        lease.over(&vm);
        let mut out = lease.head();
        out.extend(batch.lines);
        if flushed.is_some_and(|at| at.elapsed() <= FLUSH_MAX) && !lease.told.is_empty() {
            out.push(format!("L\t{MAC_ROOT}"));
        }
        for chunk in out.chunks(BATCH) {
            if vm.fs_events(chunk).is_err() {
                lease.forget = true;
                break;
            }
        }
    }
}

/// What the guest was told about the trees it may keep cached
/// (guest/kernel/patches/0015).
struct Lease {
    /// The bind sources it may keep now, as the guest spells them.
    want: Vec<String>,
    /// The ones it was told of (`W`).
    told: Vec<String>,
    /// Each bind source's device and inode when first kept, None once
    /// another folder took its place (`keepable`).
    ids: HashMap<String, Option<(u64, u64)>>,
    /// It must hear `R` first: a tree told is no longer wanted, or what it
    /// was told is unknown (a send failed or found no VM).
    forget: bool,
    /// It must hear `E`: changes may have been missed.
    reset: bool,
    /// The VM link last told: another one is another boot.
    link: Weak<VmLink>,
    /// When the last tick came, by the wall clock and the monotonic one.
    last: Option<(SystemTime, Instant)>,
}

impl Lease {
    fn new() -> Lease {
        // A guest left by an earlier daemon may keep trees: forget them.
        Lease { want: Vec::new(), told: Vec::new(), ids: HashMap::new(), forget: true, reset: false, link: Weak::new(), last: None }
    }

    /// Whether the guest is owed lines before anything else is sent.
    fn owed(&self) -> bool {
        self.forget || self.reset || self.told.iter().any(|t| !self.want.contains(t)) || self.want.iter().any(|w| !self.told.contains(w))
    }

    /// Whether this tick comes late: the Mac slept (the monotonic clock
    /// stopped, the wall clock didn't), or this thread stalled.
    fn late(&mut self, wall: SystemTime, mono: Instant) -> bool {
        let late = self.last.is_some_and(|(w, m)| wall.duration_since(w).unwrap_or_default() > LATE || mono.saturating_duration_since(m) > LATE);
        self.last = Some((wall, mono));
        late
    }

    /// Notes the link the next lines go over: another one is another boot.
    fn over(&mut self, vm: &Arc<VmLink>) {
        if !std::ptr::eq(self.link.as_ptr(), Arc::as_ptr(vm)) {
            self.link = Arc::downgrade(vm);
            self.forget = true;
        }
    }

    /// The lines to send before this batch's changes, taken as told. A
    /// failed send sets `forget` again.
    fn head(&mut self) -> Vec<String> {
        if self.told.iter().any(|t| !self.want.contains(t)) {
            self.forget = true;
        }
        let mut out = Vec::new();
        if self.forget {
            out.push(format!("R\t{MAC_ROOT}"));
            self.told.clear();
        } else if self.reset {
            out.push(format!("E\t{MAC_ROOT}"));
        }
        self.forget = false;
        self.reset = false;
        for w in &self.want {
            if !self.told.contains(w) {
                out.push(format!("W\t{MAC_ROOT}{w}"));
                self.told.push(w.clone());
            }
        }
        out
    }
}

/// The bind sources the guest may keep cached: on a local volume, with no
/// other volume mounted inside (FSEvents hears of no change made to a
/// network volume from another machine), by a path the guest can take
/// (printable ASCII, not "/"), a folder, still the one first kept. None if
/// the mounts can't be listed.
///
/// A container keeps showing the folder it mounted after another takes its
/// place on the Mac, but FSEvents watches the path: changes to the first one
/// go unreported. `ids` holds each source's device and inode when first
/// kept, None once replaced; a replaced source is kept again only once no
/// container uses it. A bind-mounted file isn't kept: FSEvents watches its
/// folder, and names only that folder when the file gets a name elsewhere.
fn keepable(roots: &[Root], ids: &mut HashMap<String, Option<(u64, u64)>>) -> Vec<String> {
    ids.retain(|p, _| roots.iter().any(|r| &r.path == p));
    let Some(mounts) = mount_points() else { return Vec::new() };
    roots
        .iter()
        .filter(|r| r.path != "/" && r.path.bytes().all(|b| (0x20..0x7f).contains(&b)) && local(&r.path))
        .filter(|r| std::path::Path::new(&r.path).is_dir())
        .filter(|r| !mounts.iter().any(|m| m != &r.path && spell(m, &r.path, r.sensitive).is_some()))
        .filter(|r| first_kept(ids, &r.path))
        .map(|r| r.path.clone())
        .collect()
}

/// Whether `path` is still the folder first kept under that name.
fn first_kept(ids: &mut HashMap<String, Option<(u64, u64)>>, path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(m) = std::fs::metadata(path) else { return false };
    let id = (m.dev(), m.ino());
    let first = ids.entry(path.to_owned()).or_insert(Some(id));
    if *first != Some(id) {
        *first = None;
    }
    first.is_some()
}

/// Whether `path` is on a local volume.
fn local(path: &str) -> bool {
    let Ok(c) = std::ffi::CString::new(path) else { return false };
    // SAFETY: a NUL-terminated path and a statfs to fill.
    unsafe {
        let mut st: libc::statfs = std::mem::zeroed();
        libc::statfs(c.as_ptr(), &mut st) == 0 && st.f_flags & libc::MNT_LOCAL as u32 != 0
    }
}

/// Where every volume is mounted, None if that can't be told.
fn mount_points() -> Option<Vec<String>> {
    // SAFETY: a null buffer asks only for the count.
    let n = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if n < 0 {
        return None;
    }
    // Room for a few more, mounted meanwhile.
    let mut buf: Vec<libc::statfs> = Vec::with_capacity(n as usize + 8);
    let size = libc::c_int::try_from(buf.capacity() * std::mem::size_of::<libc::statfs>()).ok()?;
    // SAFETY: `buf` has room for `size` bytes of statfs records.
    let got = unsafe { libc::getfsstat(buf.as_mut_ptr(), size, libc::MNT_NOWAIT) };
    if got < 0 {
        return None;
    }
    // SAFETY: getfsstat filled `got` records, at most the capacity.
    unsafe { buf.set_len(got as usize) };
    // SAFETY: f_mntonname is NUL-terminated.
    Some(buf.iter().map(|m| unsafe { CStr::from_ptr(m.f_mntonname.as_ptr()) }.to_string_lossy().into_owned()).collect())
}

/// The folders to give FSEvents: a bind-mounted folder itself, a bind-mounted
/// file's folder (FSEvents watches folders).
fn watch_dirs(roots: &[String]) -> Vec<String> {
    let mut dirs: Vec<String> = roots
        .iter()
        .map(|r| if std::path::Path::new(r).is_dir() { r.clone() } else { std::path::Path::new(r).parent().map_or_else(|| "/".to_owned(), |p| p.display().to_string()) })
        .collect();
    dirs.sort();
    dirs.dedup();
    dirs
}

/// What a batch of events comes to.
#[derive(Default, Debug)]
struct Batch {
    /// The guest's lines.
    lines: Vec<String>,
    /// FSEvents lost changes.
    lost: bool,
    /// A volume was mounted or unmounted, or a watched folder moved.
    volumes: bool,
    /// A file got another name, here or anywhere on the Mac (`ln`, `ln -f`
    /// over a known name): a write through either name is reported under
    /// that name only.
    linked: bool,
    /// A folder seen for the first time is where one was renamed or deleted
    /// from: the guest may still hold the one that left (a process working
    /// in it), whose changes are reported under its new name or not at all.
    replaced: bool,
}

/// This batch and whatever else is already waiting, as guest lines: each
/// path looked at once, however many times it changed. `kept` are the
/// trees the guest may keep or was told it may.
fn lines(first: Vec<(String, u32)>, rx: &Receiver<Vec<(String, u32)>>, roots: &[Root], kept: &[String], known: &mut Known) -> Batch {
    let mut batch = Batch::default();
    let mut order = Vec::new();
    let mut flags: HashMap<String, u32> = HashMap::new();
    let mut rescan = Vec::new();
    let mut budget = MAX_LINK_CHECK;
    for (path, f) in first.into_iter().chain(rx.try_iter().flatten()) {
        // FSEvents lost changes under `path`: look at the files themselves.
        if f & flag::LOST != 0 {
            rescan.push(path.clone());
            batch.lost = true;
        }
        if f & (flag::MOUNT | flag::UNMOUNT | flag::ROOT_CHANGED) != 0 {
            batch.volumes = true;
        }
        let Some(path) = under(&path, roots) else { continue };
        match flags.get_mut(&path) {
            Some(old) => *old |= f,
            None => {
                flags.insert(path.clone(), f);
                order.push(path);
            }
        }
    }
    for dir in rescan {
        for path in known.rescan(&dir, roots) {
            // Named by a rescan, not by FSEvents: nothing is known to have
            // happened to it.
            if !flags.contains_key(&path) {
                flags.insert(path.clone(), flag::LOST);
                order.push(path);
            }
        }
    }
    for path in order {
        let f = flags[&path];
        let was = known.paths.get(&path).map(|m| (m.ino, m.links));
        let seen = was.is_some();
        let ops = known.check(&path, f);
        if !seen && f & (flag::REMOVED | flag::RENAMED) != 0 && known.paths.get(&path).is_some_and(|m| m.dir) {
            batch.replaced = true;
        }
        // Named by FSEvents with nothing Linux would report (a folder's
        // times, a change undone): what the guest keeps for it is stale.
        if ops.is_empty() && f & flag::LOST == 0 {
            batch.lines.push(format!("S\t{MAC_ROOT}{path}"));
        }
        // A file with more names than when last seen, or another file:
        // whatever the ops (`ln -f` over a known name is an M).
        if known.paths.get(&path).is_some_and(|m| !m.dir && m.links > 1 && was.is_none_or(|(ino, links)| ino != m.ino || links < m.links)) {
            batch.linked = true;
        }
        // A name made outside the bind sources for a file inside: FSEvents
        // names only the file's folder, as changed itself. Looked at even
        // when the batch already ends everything kept, so that the same
        // link doesn't end it again; not where nothing is kept.
        if f & flag::INODE_META_MOD != 0 && known.paths.get(&path).is_some_and(|m| m.dir) && kept.iter().any(|t| spell(&path, t, false).is_some()) && known.linked_in(&path, &mut budget) {
            batch.linked = true;
        }
        // Another file under a known name (renamed onto it, or deleted and
        // made again): its folder changed too, which an M doesn't say.
        let other = !ops.contains(&'D') && was.is_some_and(|(ino, _)| known.paths.get(&path).is_some_and(|m| !m.dir && m.ino != ino));
        for op in ops {
            batch.lines.push(format!("{op}\t{MAC_ROOT}{path}"));
        }
        if other {
            batch.lines.push(format!("S\t{MAC_ROOT}{path}"));
        }
    }
    batch
}

/// Where a new stream starts: after the last event the old one delivered,
/// or now if it delivered none.
fn since_for(last: u64) -> u64 {
    if last == 0 { SINCE_NOW } else { last }
}

/// A bind source being watched.
#[derive(Clone, Debug)]
struct Root {
    path: String,
    /// Its volume tells apart names that differ only by case. Looked at once
    /// here, not per event.
    sensitive: bool,
    /// Events at or below this id happened before the source was added.
    start_id: u64,
}

impl Root {
    fn new(path: String, start_id: u64) -> Root {
        let sensitive = case_sensitive(&path);
        Root { path, sensitive, start_id }
    }
}

/// Whether the volume of `path` is case-sensitive; the macOS default
/// (insensitive) when that can't be told.
fn case_sensitive(path: &str) -> bool {
    let Ok(c) = std::ffi::CString::new(path) else { return false };
    // SAFETY: a NUL-terminated path.
    unsafe { libc::pathconf(c.as_ptr(), libc::_PC_CASE_SENSITIVE) == 1 }
}

/// The newest event id FSEvents has issued so far.
fn current_event_id() -> u64 {
    // SAFETY: takes no arguments.
    unsafe { FSEventsGetCurrentEventId() }
}

/// `path` spelled as `root` if it is or is inside it, else None.
fn spell(path: &str, root: &str, sensitive: bool) -> Option<String> {
    let head = path.get(..root.len())?;
    let rest = &path[root.len()..];
    let same = if sensitive { head == root } else { head.eq_ignore_ascii_case(root) };
    (same && (rest.is_empty() || rest.starts_with('/'))).then(|| format!("{root}{rest}"))
}

/// The bind source `path` is or is inside, and `path` spelled as that source
/// is written. Mac folders ignore case unless their volume says otherwise,
/// and FSEvents may spell a path as it is on disk rather than as the bind
/// source was written.
fn root_of<'a>(path: &str, roots: &'a [Root]) -> Option<(&'a Root, String)> {
    roots.iter().find_map(|r| spell(path, &r.path, r.sensitive).map(|s| (r, s)))
}

fn under(path: &str, roots: &[Root]) -> Option<String> {
    root_of(path, roots).map(|(_, s)| s)
}

/// Whether an event is to be ignored: the end of a history replay, or a
/// change under a source from before the source was added. Root-changed and
/// mount events carry no id and always count; a path under no source (a
/// lost-changes event for a folder above one) is left to the caller. Under
/// nested sources the oldest decides: a parent added later must not hide a
/// change the already-watched child is owed.
fn stale(path: &str, id: u64, flags: u32, roots: &[Root]) -> bool {
    if flags & flag::HISTORY_DONE != 0 {
        return true;
    }
    if flags & (flag::ROOT_CHANGED | flag::MOUNT | flag::UNMOUNT) != 0 {
        return false;
    }
    roots
        .iter()
        .filter(|r| spell(path, &r.path, r.sensitive).is_some())
        .map(|r| r.start_id)
        .min()
        .is_some_and(|start| id <= start)
}

/// `dir` without trailing slashes ("/" stays).
fn trimmed(dir: &str) -> &str {
    let t = dir.trim_end_matches('/');
    if t.is_empty() { "/" } else { t }
}

/// What a path was when last looked at: enough to tell what changed.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Meta {
    dir: bool,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    mode: u32,
    owner: (u32, u32),
    links: u64,
}

impl Meta {
    /// The path's Meta, and whether it was made since `since`.
    fn of(path: &str, since: std::time::SystemTime) -> Option<(Meta, bool)> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(path).ok()?;
        let new = m.created().is_ok_and(|t| t >= since);
        Some((Meta { dir: m.is_dir(), ino: m.ino(), size: m.size(), mtime: (m.mtime(), m.mtime_nsec()), ctime: (m.ctime(), m.ctime_nsec()), mode: m.mode(), owner: (m.uid(), m.gid()), links: m.nlink() }, new))
    }
}

/// What changed, from what the path was and is. FSEvents' flags only say
/// which paths to look at: they keep a path's earlier changes (a chmod
/// after a write still says "modified"), and can be lost in a storm.
/// `new`: the path was made since watching began, so unknown means created.
/// `flags`: FSEvents' flags for the path, used only for a path not known
/// before, where there is nothing to compare with: a created or renamed
/// path that is there is created, a removed or renamed one that is gone is
/// deleted. A rescan (`flags` says changes were lost, with no item flag)
/// only records a path it hasn't seen.
fn ops(was: Option<Meta>, now: Option<Meta>, new: bool, flags: u32) -> Vec<char> {
    let quiet = flags & flag::LOST != 0 && flags & flag::ITEM == 0;
    match (was, now) {
        (None, None) => if flags & (flag::REMOVED | flag::RENAMED) != 0 { vec!['D'] } else { Vec::new() },
        (Some(_), None) => vec!['D'],
        // A file made with content: created, then written, as in the VM.
        (None, Some(n)) if new => if n.dir { vec!['C'] } else { vec!['C', 'M'] },
        // Here before watching began and not seen since: the flags say what
        // happened (a folder gets nothing but its creation: children say more).
        (None, Some(n)) if flags & (flag::CREATED | flag::RENAMED) != 0 => if n.dir { vec!['C'] } else { vec!['C', 'M'] },
        (None, Some(_)) if quiet => Vec::new(),
        (None, Some(n)) => if n.dir { Vec::new() } else { vec!['M'] },
        // Folders: a child's change moves a folder's times, which Linux
        // doesn't report on the folder; only its own mode or owner count,
        // and another folder taking its name (rm -rf and mkdir, or mv onto
        // it), which the guest must look up again.
        (Some(w), Some(n)) if n.dir => {
            if !w.dir || w.ino != n.ino {
                vec!['D', 'C']
            } else if (w.mode, w.owner) != (n.mode, n.owner) {
                vec!['A']
            } else {
                Vec::new()
            }
        }
        (Some(w), Some(n)) => {
            if w.dir {
                vec!['D', 'C', 'M']
            } else if w.ino != n.ino || w.size != n.size || w.mtime != n.mtime {
                // Written, or replaced by a rename onto it (how editors save).
                vec!['M']
            } else if w.ctime != n.ctime || (w.mode, w.owner) != (n.mode, n.owner) {
                vec!['A']
            } else {
                Vec::new()
            }
        }
    }
}

/// Every path looked at since watching began, as it was then.
struct Known {
    paths: HashMap<String, Meta>,
    /// Used for a path under no source in `starts`.
    since: std::time::SystemTime,
    /// When each source began to be watched: a file made before that isn't new.
    starts: Vec<(String, std::time::SystemTime)>,
    /// Files with several links the link check saw: inode and ctime.
    linked: HashMap<String, (u64, (i64, i64))>,
}

/// Paths remembered at most; past it, the oldest knowledge is dropped (a
/// path then counts as "here before watching began").
const MAX_KNOWN: usize = 200_000;
/// Paths a rescan looks at at most.
const MAX_RESCAN: usize = 100_000;
/// Entries looked at for a new link at most, per batch; past it, one is
/// assumed.
const MAX_LINK_CHECK: usize = 10_000;

impl Known {
    fn new() -> Known {
        // A second back: a file made just before the stream started is new.
        Known { paths: HashMap::new(), since: std::time::SystemTime::now() - Duration::from_secs(1), starts: Vec::new(), linked: HashMap::new() }
    }

    /// Follows the set of sources: a source new here starts being watched
    /// now, one gone has its paths forgotten.
    fn sync(&mut self, roots: &[Root]) {
        self.starts.retain(|(p, _)| roots.iter().any(|r| r.path == *p));
        for r in roots {
            if !self.starts.iter().any(|(p, _)| *p == r.path) {
                // A second back: a file made just before it was added is new.
                self.starts.push((r.path.clone(), std::time::SystemTime::now() - Duration::from_secs(1)));
            }
        }
        self.paths.retain(|p, _| under(p, roots).is_some());
        self.linked.retain(|p, _| under(p, roots).is_some());
    }

    /// The time before which a file under the source of `path` isn't new.
    fn since_of(&self, path: &str) -> std::time::SystemTime {
        // `path` is spelled as its source, so an exact match is right.
        self.starts.iter().find(|(r, _)| spell(path, r, true).is_some()).map_or(self.since, |(_, t)| *t)
    }

    /// What changed at `path` since it was last looked at, remembering now.
    fn check(&mut self, path: &str, flags: u32) -> Vec<char> {
        let now = Meta::of(path, self.since_of(path));
        let was = match now {
            Some((m, _)) => {
                if self.paths.len() >= MAX_KNOWN && !self.paths.contains_key(path) {
                    self.paths.clear();
                }
                self.paths.insert(path.to_owned(), m)
            }
            None => self.paths.remove(path),
        };
        ops(was, now.map(|n| n.0), now.is_some_and(|n| n.1), flags)
    }

    /// Whether a file in folder `dir` may have got a name the guest wasn't
    /// told of: one with several links, whose links changed (`link` and
    /// `unlink` move its ctime) since its source began to be watched and
    /// since this last saw it. Assumed once `budget` entries were looked at
    /// in this batch. What it saw is kept apart from `paths`, where a file's
    /// own event, maybe in a later batch, must still find it as it was.
    fn linked_in(&mut self, dir: &str, budget: &mut usize) -> bool {
        use std::os::unix::fs::MetadataExt;
        // Nothing is kept under a name the guest can't be told of.
        if !dir.bytes().all(|b| (0x20..0x7f).contains(&b)) {
            return false;
        }
        let since = self.starts.iter().filter(|(r, _)| spell(dir, r, true).is_some()).map(|(_, t)| *t).min().unwrap_or(self.since);
        let since = since.duration_since(std::time::UNIX_EPOCH).map_or((0, 0), |d| (i64::try_from(d.as_secs()).unwrap_or(i64::MAX), i64::from(d.subsec_nanos())));
        let Ok(entries) = std::fs::read_dir(dir) else { return false };
        let mut linked = false;
        for e in entries.flatten() {
            if *budget == 0 {
                return true;
            }
            *budget -= 1;
            // Not followed: a symlink's own metadata.
            let Ok(m) = e.metadata() else { continue };
            // Links unchanged since before anything was kept: never kept
            // with one.
            if m.is_dir() || m.nlink() < 2 || (m.ctime(), m.ctime_nsec()) < since {
                continue;
            }
            let child = format!("{dir}/{}", e.file_name().to_string_lossy());
            let seen = (m.ino(), (m.ctime(), m.ctime_nsec()));
            if self.linked.get(&child) != Some(&seen) {
                if self.linked.len() >= MAX_KNOWN && !self.linked.contains_key(&child) {
                    self.linked.clear();
                }
                self.linked.insert(child, seen);
                linked = true;
            }
        }
        linked
    }

    /// The paths to look at after FSEvents lost changes under `dir`: what's
    /// there now and what was known there, inside the bind sources only.
    fn rescan(&self, dir: &str, roots: &[Root]) -> Vec<String> {
        let dir = trimmed(dir);
        // Every source `dir` is, or is above ("/" is above all of them) ...
        let mut tops: Vec<String> = roots.iter().filter(|r| dir == "/" || spell(&r.path, dir, r.sensitive).is_some()).map(|r| r.path.clone()).collect();
        // ... and `dir` itself when it is inside one.
        if let Some(d) = under(dir, roots) {
            tops.push(d);
        }
        let mut out = Vec::new();
        for top in tops {
            out.extend(self.paths.keys().filter(|p| spell(p, &top, true).is_some()).cloned());
            let mut stack = vec![top];
            while let Some(p) = stack.pop() {
                if out.len() >= MAX_RESCAN {
                    break;
                }
                if let Ok(entries) = std::fs::read_dir(&p) {
                    for e in entries.flatten() {
                        let child = format!("{p}/{}", e.file_name().to_string_lossy());
                        if e.file_type().is_ok_and(|t| t.is_dir()) {
                            stack.push(child.clone());
                        }
                        out.push(child);
                    }
                }
                out.push(p);
            }
        }
        out
    }
}

mod flag {
    pub const MUST_SCAN_SUB_DIRS: u32 = 0x1;
    pub const USER_DROPPED: u32 = 0x2;
    pub const KERNEL_DROPPED: u32 = 0x4;
    /// Changes under the path were lost.
    pub const LOST: u32 = MUST_SCAN_SUB_DIRS | USER_DROPPED | KERNEL_DROPPED;
    pub const CREATED: u32 = 0x100;
    pub const REMOVED: u32 = 0x200;
    pub const INODE_META_MOD: u32 = 0x400;
    pub const RENAMED: u32 = 0x800;
    pub const HISTORY_DONE: u32 = 0x10;
    pub const ROOT_CHANGED: u32 = 0x20;
    pub const MOUNT: u32 = 0x40;
    pub const UNMOUNT: u32 = 0x80;
    /// Every flag that says what happened to an item.
    pub const ITEM: u32 = 0xff00;
}

// FSEvents (CoreServices), CoreFoundation and libdispatch, as much as this uses.
type FSEventStreamRef = *mut c_void;
type CFRef = *const c_void;

#[repr(C)]
struct FSEventStreamContext {
    version: isize,
    info: *mut c_void,
    retain: *const c_void,
    release: *const c_void,
    copy_description: *const c_void,
}

type Callback = extern "C" fn(FSEventStreamRef, *mut c_void, usize, *mut c_void, *const u32, *const u64);

#[link(name = "CoreServices", kind = "framework")]
unsafe extern "C" {
    fn FSEventStreamCreate(alloc: CFRef, cb: Callback, ctx: *const FSEventStreamContext, paths: CFRef, since: u64, latency: f64, flags: u32) -> FSEventStreamRef;
    fn FSEventStreamSetDispatchQueue(stream: FSEventStreamRef, queue: *mut c_void);
    fn FSEventStreamStart(stream: FSEventStreamRef) -> u8;
    fn FSEventStreamStop(stream: FSEventStreamRef);
    fn FSEventStreamFlushSync(stream: FSEventStreamRef);
    fn FSEventStreamInvalidate(stream: FSEventStreamRef);
    fn FSEventStreamRelease(stream: FSEventStreamRef);
    fn FSEventsGetCurrentEventId() -> u64;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeArrayCallBacks: u8;
    fn CFStringCreateWithBytes(alloc: CFRef, bytes: *const u8, len: isize, encoding: u32, external: u8) -> CFRef;
    fn CFArrayCreate(alloc: CFRef, values: *const CFRef, count: isize, callbacks: *const u8) -> CFRef;
    fn CFRelease(cf: CFRef);
}

unsafe extern "C" {
    fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> *mut c_void;
    fn dispatch_sync_f(queue: *mut c_void, ctx: *mut c_void, work: extern "C" fn(*mut c_void));
}

const UTF8: u32 = 0x0800_0100;
const SINCE_NOW: u64 = u64::MAX;
const CREATE_NO_DEFER: u32 = 0x2;
const CREATE_FILE_EVENTS: u32 = 0x10;
/// Root-changed events when a watched folder, or one above it, moves.
const CREATE_WATCH_ROOT: u32 = 0x4;

/// What the callback has: where to send changes, and the bind sources, so
/// only their changes are copied out of FSEvents (a bind-mounted file is
/// watched through its whole folder, often the home folder).
struct Info {
    tx: Sender<Vec<(String, u32)>>,
    roots: Vec<Root>,
    warned: AtomicBool,
    /// The highest event id delivered so far.
    last: Arc<AtomicU64>,
    /// Set once the history a resumed stream replays has been sent on.
    replayed: Arc<AtomicBool>,
}

/// A running FSEvents stream; dropping it stops it.
struct Stream(FSEventStreamRef, Arc<AtomicU64>, Arc<AtomicBool>);

impl Stream {
    /// The last event id the stream delivered, 0 if none.
    fn last_id(&self) -> u64 {
        self.1.load(Ordering::Relaxed)
    }

    /// Whether the changes a resumed stream replays have all been sent on.
    fn replayed(&self) -> bool {
        self.2.load(Ordering::Acquire)
    }

    /// Delivers every change made so far that FSEvents still holds back for
    /// its latency; the callback has run for them all on return.
    fn flush(&self) {
        // SAFETY: a started stream, never flushed from its own queue (only
        // from kiri-watch), whose callback doesn't block.
        unsafe { FSEventStreamFlushSync(self.0) };
    }
}

// SAFETY: the stream is only started and torn down from the thread that
// owns this, and FSEvents' calls are thread-safe.
unsafe impl Send for Stream {}

extern "C" fn on_events(_: FSEventStreamRef, info: *mut c_void, n: usize, paths: *mut c_void, flags: *const u32, ids: *const u64) {
    // SAFETY: FSEvents passes `n` C strings and `n` flags, and `info` is the
    // Info this stream was made with, freed only by `release_info` once the
    // stream is gone.
    let (info, paths, flags) = unsafe { (&*(info as *const Info), std::slice::from_raw_parts(paths as *const *const c_char, n), std::slice::from_raw_parts(flags, n)) };
    // SAFETY: as above, `n` ids.
    let ids = unsafe { std::slice::from_raw_parts(ids, n) };
    if let Some(&max) = ids.iter().max() {
        info.last.fetch_max(max, Ordering::Relaxed);
    }
    let mut events = Vec::new();
    let mut replayed = false;
    for ((p, &f), &id) in paths.iter().zip(flags).zip(ids) {
        replayed |= f & flag::HISTORY_DONE != 0;
        let lost = f & flag::LOST != 0;
        if lost && !info.warned.swap(true, Ordering::Relaxed) {
            crate::diag::info!("FSEvents dropped changes to bind mounts; looking at the files again");
        }
        // SAFETY: a NUL-terminated path from FSEvents.
        let Ok(path) = unsafe { CStr::from_ptr(*p) }.to_str() else { continue };
        if stale(path, id, f, &info.roots) {
            continue;
        }
        // A lost-changes or mount event may name a folder above a bind source.
        if lost || f & (flag::MOUNT | flag::UNMOUNT | flag::ROOT_CHANGED) != 0 || under(path, &info.roots).is_some() {
            events.push((path.to_owned(), f));
        }
    }
    if !events.is_empty() {
        let _ = info.tx.send(events);
    }
    // After the replay's last changes are sent on.
    if replayed {
        info.replayed.store(true, Ordering::Release);
    }
}

/// The context's release: FSEvents calls it once the stream is released and
/// no callback can run again.
extern "C" fn release_info(info: *const c_void) {
    // SAFETY: the Box made in Stream::start, released once.
    drop(unsafe { Box::from_raw(info as *mut Info) });
}

fn queue() -> *mut c_void {
    static QUEUE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    // SAFETY: a serial queue made once and kept for the process's life.
    *QUEUE.get_or_init(|| unsafe { dispatch_queue_create(c"dev.kiri.watch".as_ptr(), std::ptr::null()) } as usize) as *mut c_void
}

impl Stream {
    fn start(dirs: &[String], roots: Vec<Root>, tx: Sender<Vec<(String, u32)>>, since: u64, cur: u64) -> std::io::Result<Stream> {
        // Until an event comes, a restart resumes from where this one began.
        let last = Arc::new(AtomicU64::new(if since == SINCE_NOW { cur } else { since }));
        // A stream started from now replays nothing (and says nothing of it).
        let replayed = Arc::new(AtomicBool::new(since == SINCE_NOW));
        let info = Box::into_raw(Box::new(Info { tx, roots, warned: AtomicBool::new(false), last: last.clone(), replayed: replayed.clone() }));
        // SAFETY: CoreFoundation objects made and released here. FSEvents
        // owns `info` from FSEventStreamCreate on and frees it through
        // `release_info`; before that it is still ours.
        unsafe {
            let strings: Vec<CFRef> = dirs.iter().map(|d| CFStringCreateWithBytes(std::ptr::null(), d.as_ptr(), d.len() as isize, UTF8, 0)).filter(|s| !s.is_null()).collect();
            let array = CFArrayCreate(std::ptr::null(), strings.as_ptr(), strings.len() as isize, &raw const kCFTypeArrayCallBacks);
            for s in &strings {
                CFRelease(*s);
            }
            let ctx = FSEventStreamContext { version: 0, info: info.cast(), retain: std::ptr::null(), release: release_info as *const c_void, copy_description: std::ptr::null() };
            let stream = FSEventStreamCreate(std::ptr::null(), on_events, &ctx, array, since, LATENCY, CREATE_FILE_EVENTS | CREATE_NO_DEFER | CREATE_WATCH_ROOT);
            CFRelease(array);
            if stream.is_null() {
                drop(Box::from_raw(info));
                return Err(std::io::Error::other("FSEventStreamCreate failed"));
            }
            FSEventStreamSetDispatchQueue(stream, queue());
            if FSEventStreamStart(stream) == 0 {
                FSEventStreamInvalidate(stream);
                FSEventStreamRelease(stream);
                return Err(std::io::Error::other("FSEventStreamStart failed"));
            }
            Ok(Stream(stream, last, replayed))
        }
    }
}

extern "C" fn tear_down(stream: *mut c_void) {
    // SAFETY: a started stream, torn down once.
    unsafe {
        FSEventStreamStop(stream);
        FSEventStreamInvalidate(stream);
        FSEventStreamRelease(stream);
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        // On the stream's own serial queue, so no callback is running while
        // it stops. Never called from that queue (only from kiri-watch).
        // SAFETY: the queue lives for the process; the stream is ours.
        unsafe { dispatch_sync_f(queue(), self.0, tear_down) };
    }
}

#[cfg(test)]
mod tests {
    use super::{Known, Lease, Meta, Root, flag, keepable, lines, ops, since_for, stale, trimmed, under, SINCE_NOW};
    use std::collections::HashMap;
    use std::time::{Duration, Instant, SystemTime};

    fn root(path: &str, sensitive: bool, start_id: u64) -> Root {
        Root { path: path.to_owned(), sensitive, start_id }
    }

    fn file(size: u64, mtime: i64, ctime: i64, mode: u32) -> Option<Meta> {
        Some(Meta { dir: false, ino: 1, size, mtime: (mtime, 0), ctime: (ctime, 0), mode, owner: (501, 20), links: 1 })
    }

    #[test]
    fn what_each_change_means() {
        // Made since watching began: created and written; a folder created.
        assert_eq!(ops(None, file(1, 1, 1, 0o644), true, 0), ['C', 'M']);
        assert_eq!(ops(None, Some(Meta { dir: true, ..file(0, 1, 1, 0o755).unwrap() }), true, 0), ['C']);
        // Written, or replaced by a rename (a new inode).
        assert_eq!(ops(file(1, 1, 1, 0o644), file(2, 2, 2, 0o644), false, 0), ['M']);
        assert_eq!(ops(file(1, 1, 1, 0o644), Some(Meta { ino: 2, ..file(1, 1, 1, 0o644).unwrap() }), false, 0), ['M']);
        // chmod after a write: only the attributes, whatever FSEvents' flags say.
        assert_eq!(ops(file(2, 2, 2, 0o644), file(2, 2, 3, 0o600), false, 0), ['A']);
        // Nothing changed (a stale event): nothing.
        assert!(ops(file(1, 1, 1, 0o644), file(1, 1, 1, 0o644), false, 0).is_empty());
        // Gone.
        assert_eq!(ops(file(1, 1, 1, 0o644), None, false, 0), ['D']);
        assert!(ops(None, None, false, 0).is_empty());
        // A folder's times move with its children: not reported.
        let d = Meta { dir: true, ..file(0, 1, 1, 0o755).unwrap() };
        assert!(ops(Some(d), Some(Meta { mtime: (9, 0), ctime: (9, 0), ..d }), false, 0).is_empty());
        // Another folder under its name: the old one deleted, a new one created.
        assert_eq!(ops(Some(d), Some(Meta { ino: 2, ..d }), false, 0), ['D', 'C']);
        // Here before watching began, first seen now.
        assert_eq!(ops(None, file(1, 1, 1, 0o644), false, 0), ['M']);
    }

    #[test]
    fn known_paths() {
        let dir = std::env::temp_dir().join(format!("kiri-watch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("f").display().to_string();
        let mut k = Known::new();
        std::fs::write(&f, "a").unwrap();
        assert_eq!(k.check(&f, 0), ['C', 'M']);
        assert!(k.check(&f, 0).is_empty());
        std::fs::write(&f, "bb").unwrap();
        assert_eq!(k.check(&f, 0), ['M']);
        std::fs::remove_file(&f).unwrap();
        assert_eq!(k.check(&f, 0), ['D']);
        // A lost-changes rescan finds a file FSEvents never named.
        std::fs::write(&f, "c").unwrap();
        let roots = [root(&dir.display().to_string(), false, 0)];
        assert!(k.rescan(&roots[0].path, &roots).contains(&f));
        // From "/", or a path with a trailing slash, too.
        assert!(k.rescan("/", &roots).contains(&f));
        assert!(k.rescan(&format!("{}/", roots[0].path), &roots).contains(&f));
        assert!(k.rescan(&format!("{}//", roots[0].path), &roots).contains(&f));
        assert_eq!(trimmed("///"), "/");
        assert_eq!(trimmed("/a/b//"), "/a/b");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unknown_paths_by_flags() {
        let was_here = file(1, 1, 1, 0o644);
        let d = Some(Meta { dir: true, ..file(0, 1, 1, 0o755).unwrap() });
        // Gone and never looked at: removed or renamed says deleted.
        assert_eq!(ops(None, None, false, flag::REMOVED), ['D']);
        assert_eq!(ops(None, None, false, flag::RENAMED), ['D']);
        assert!(ops(None, None, false, flag::CREATED).is_empty());
        assert!(ops(None, None, false, 0).is_empty());
        // There and never looked at: created or renamed (the new name of a
        // rename, whose birth is old) is created; a plain write is modified.
        assert_eq!(ops(None, was_here, false, flag::RENAMED), ['C', 'M']);
        assert_eq!(ops(None, was_here, false, flag::CREATED), ['C', 'M']);
        assert_eq!(ops(None, d, false, flag::RENAMED), ['C']);
        assert_eq!(ops(None, was_here, false, 0x1000), ['M']);
    }

    #[test]
    fn deleting_and_renaming_what_was_never_looked_at() {
        let dir = std::env::temp_dir().join(format!("kiri-watch-del-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let (a, b, c) = (dir.join("a").display().to_string(), dir.join("b").display().to_string(), dir.join("sub/c").display().to_string());
        std::fs::write(&a, "x").unwrap();
        std::fs::write(&c, "x").unwrap();
        let mut k = Known::new();
        k.since += std::time::Duration::from_secs(3600); // everything here predates watching
        std::fs::rename(&a, &b).unwrap();
        assert_eq!(k.check(&a, flag::RENAMED), ['D']);
        assert_eq!(k.check(&b, flag::RENAMED), ['C', 'M']);
        // rm -rf: the file and then the folder, both reported removed.
        std::fs::remove_dir_all(dir.join("sub")).unwrap();
        assert_eq!(k.check(&c, flag::REMOVED), ['D']);
        assert_eq!(k.check(&dir.join("sub").display().to_string(), flag::REMOVED), ['D']);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_folder_replaced_by_another_is_deleted_and_created() {
        let dir = std::env::temp_dir().join(format!("kiri-watch-dir-{}", std::process::id()));
        let (a, b) = (dir.join("a"), dir.join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let p = a.display().to_string();
        let mut k = Known::new();
        assert_eq!(k.check(&p, flag::CREATED), ['C']);
        // Its mode alone: attributes.
        std::fs::set_permissions(&a, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        assert_eq!(k.check(&p, 0), ['A']);
        // `mv b a` onto the empty folder: same name and kind, another folder.
        std::fs::rename(&b, &a).unwrap();
        assert_eq!(k.check(&p, flag::RENAMED), ['D', 'C']);
        assert!(k.check(&p, 0).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_rescan_stays_silent_about_files_it_never_saw() {
        let dir = std::env::temp_dir().join(format!("kiri-watch-rescan-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (old, young) = (dir.join("old").display().to_string(), dir.join("young").display().to_string());
        std::fs::write(&old, "x").unwrap();
        let mut k = Known::new();
        k.since += std::time::Duration::from_secs(3600);
        assert!(k.check(&old, flag::LOST).is_empty());
        // Remembered now, so a real change is seen.
        std::fs::write(&old, "yy").unwrap();
        assert_eq!(k.check(&old, 0), ['M']);
        // Born since watching began: created even in a rescan.
        k.since -= std::time::Duration::from_secs(7200);
        std::fs::write(&young, "x").unwrap();
        assert_eq!(k.check(&young, flag::LOST), ['C', 'M']);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_new_stream_starts_where_the_old_one_stopped() {
        assert_eq!(since_for(0), SINCE_NOW);
        assert_eq!(since_for(12345), 12345);
    }

    #[test]
    fn only_inside_bind_sources() {
        let roots = [root("/Users/a/app", false, 0), root("/Users/a/.env", false, 0)];
        assert_eq!(under("/Users/a/app/src/main.js", &roots).as_deref(), Some("/Users/a/app/src/main.js"));
        assert_eq!(under("/Users/a/.env", &roots).as_deref(), Some("/Users/a/.env"));
        assert_eq!(under("/users/A/App/src/main.js", &roots).as_deref(), Some("/Users/a/app/src/main.js"));
        assert_eq!(under("/Users/a/application/x", &roots), None);
        assert_eq!(under("/Users/a/.envrc", &roots), None);
    }

    #[test]
    fn case_is_kept_on_case_sensitive_volumes() {
        let roots = [root("/Volumes/cs/app", true, 0)];
        assert_eq!(under("/Volumes/cs/app/x", &roots).as_deref(), Some("/Volumes/cs/app/x"));
        assert_eq!(under("/Volumes/cs/App/x", &roots), None);
        assert_eq!(under("/volumes/cs/app", &roots), None);
        let roots = [root("/Volumes/cs/app", false, 0)];
        assert_eq!(under("/Volumes/cs/App/x", &roots).as_deref(), Some("/Volumes/cs/app/x"));
    }

    #[test]
    fn events_from_before_a_source_was_added_are_dropped() {
        let roots = [root("/a", false, 0), root("/b", false, 100)];
        // The old source loses nothing; the new one nothing at or before 100.
        assert!(!stale("/a/x", 5, flag::CREATED, &roots));
        assert!(stale("/b/x", 100, flag::CREATED, &roots));
        assert!(stale("/b", 50, flag::CREATED, &roots));
        assert!(!stale("/b/x", 101, flag::CREATED, &roots));
        // History done, whatever its path or id.
        assert!(stale("/a/x", 500, flag::HISTORY_DONE, &roots));
        // Root changed and mounts have no id and always count.
        assert!(!stale("/b", 0, flag::ROOT_CHANGED, &roots));
        assert!(!stale("/b", 0, flag::MOUNT, &roots));
        assert!(!stale("/b", 0, flag::UNMOUNT, &roots));
        // A folder above a source (changes lost) is not under one.
        assert!(!stale("/", 1, flag::MUST_SCAN_SUB_DIRS, &roots));
    }

    #[test]
    fn a_new_parent_source_does_not_hide_its_watched_childs_changes() {
        // /u/app was watched from id 5; a container then binds /u (from 100).
        let roots = [root("/u", false, 100), root("/u/app", false, 5)];
        assert!(!stale("/u/app/x", 50, flag::CREATED, &roots));
        assert!(stale("/u/other", 50, flag::CREATED, &roots));
        assert!(stale("/u/app/x", 5, flag::CREATED, &roots));
    }

    #[test]
    fn a_new_source_counts_only_files_made_after_it_was_added() {
        let dir = std::env::temp_dir().join(format!("kiri-watch-new-{}", std::process::id()));
        let (old_root, new_root) = (dir.join("old"), dir.join("new"));
        std::fs::create_dir_all(&old_root).unwrap();
        std::fs::create_dir_all(&new_root).unwrap();
        let (fo, fnw) = (old_root.join("f").display().to_string(), new_root.join("f").display().to_string());
        std::fs::write(&fo, "x").unwrap();
        std::fs::write(&fnw, "x").unwrap();
        let mut k = Known::new();
        k.sync(&[root(&old_root.display().to_string(), false, 0)]);
        // The second source is added an hour from now, by the clock of its start.
        k.sync(&[root(&old_root.display().to_string(), false, 0), root(&new_root.display().to_string(), false, 9)]);
        for (_, t) in k.starts.iter_mut().filter(|(p, _)| p.ends_with("new")) {
            *t += std::time::Duration::from_secs(3600);
        }
        // Both files were made a moment ago: new in the first source, not in the second.
        assert!(k.since_of(&fo) < k.since_of(&fnw));
        assert_eq!(k.check(&fo, 0), ['C', 'M']);
        assert_eq!(k.check(&fnw, 0), ['M']);
        // Dropping a source forgets its paths and start.
        k.sync(&[root(&old_root.display().to_string(), false, 0)]);
        assert!(!k.paths.contains_key(&fnw) && k.paths.contains_key(&fo));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keeps_recently_unmounted_sources_across_short_container_gaps() {
        let mut recent = std::collections::HashMap::new();
        let t0 = std::time::Instant::now();
        assert_eq!(super::active_sources(vec!["/tmp/d".into()], &mut recent, t0), vec!["/tmp/d"]);
        // Container exited 50 ms later (`docker run --rm -v`): still watched.
        assert_eq!(super::active_sources(Vec::new(), &mut recent, t0 + std::time::Duration::from_millis(50)), vec!["/tmp/d"]);
        // Expired past KEEP_RECENT (3 s): dropped.
        assert!(super::active_sources(Vec::new(), &mut recent, t0 + std::time::Duration::from_secs(4)).is_empty());
    }

    #[test]
    fn the_guest_hears_which_trees_to_keep_and_when_to_forget() {
        let mut l = Lease::new();
        // A new daemon first forgets whatever a guest kept for the last one.
        assert!(l.owed());
        l.want = vec!["/a".into(), "/b".into()];
        assert_eq!(l.head(), ["R\t/mnt/mac", "W\t/mnt/mac/a", "W\t/mnt/mac/b"]);
        assert!(!l.owed());
        assert!(l.head().is_empty());
        // Another tree: only its W.
        l.want.push("/c".into());
        assert!(l.owed());
        assert_eq!(l.head(), ["W\t/mnt/mac/c"]);
        // Changes may have been missed: E, and the trees stay.
        l.reset = true;
        assert!(l.owed());
        assert_eq!(l.head(), ["E\t/mnt/mac"]);
        // A tree no longer watched: forget them all, then the others again.
        l.want.retain(|w| w != "/b");
        assert!(l.owed());
        assert_eq!(l.head(), ["R\t/mnt/mac", "W\t/mnt/mac/a", "W\t/mnt/mac/c"]);
        // R ends what is kept too: no E after it.
        l.reset = true;
        l.forget = true;
        assert_eq!(l.head(), ["R\t/mnt/mac", "W\t/mnt/mac/a", "W\t/mnt/mac/c"]);
        // Nothing left to watch: R once, then nothing.
        l.want.clear();
        assert_eq!(l.head(), ["R\t/mnt/mac"]);
        assert!(!l.owed() && l.head().is_empty());
    }

    #[test]
    fn a_late_tick_means_changes_may_have_been_missed() {
        let mut l = Lease::new();
        let (w, m) = (SystemTime::now(), Instant::now());
        assert!(!l.late(w, m));
        assert!(!l.late(w + Duration::from_secs(1), m + Duration::from_secs(1)));
        // The Mac slept: the wall clock moved on, the monotonic one didn't.
        assert!(l.late(w + Duration::from_secs(60), m + Duration::from_secs(2)));
        // This thread stalled.
        assert!(l.late(w + Duration::from_secs(64), m + Duration::from_secs(6)));
        // The wall clock set back is not late by itself.
        assert!(!l.late(w, m + Duration::from_secs(7)));
    }

    #[test]
    fn only_local_trees_the_guest_can_name_are_kept() {
        let dir = std::env::temp_dir().join(format!("kiri-watch-keep-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("é")).unwrap();
        let d = dir.display().to_string();
        std::fs::write(dir.join("file"), "f").unwrap();
        let roots = [root(&d, false, 0), root("/", false, 0), root(&format!("{d}/é"), false, 0), root(&format!("{d}/missing"), false, 0), root(&format!("{d}/file"), false, 0)];
        assert_eq!(keepable(&roots, &mut HashMap::new()), [d]);
        // Other volumes are mounted inside it.
        assert!(keepable(&[root("/System/Volumes", false, 0)], &mut HashMap::new()).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_source_replaced_while_in_use_is_kept_no_more() {
        let dir = std::env::temp_dir().join(format!("kiri-watch-replaced-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("a")).unwrap();
        let (a, old) = (format!("{}/a", dir.display()), dir.join("old"));
        let roots = [root(&a, false, 0)];
        let mut ids = HashMap::new();
        assert_eq!(keepable(&roots, &mut ids), std::slice::from_ref(&a));
        // Moved away: not kept. Moved back: the same folder, kept again.
        std::fs::rename(&a, &old).unwrap();
        assert!(keepable(&roots, &mut ids).is_empty());
        std::fs::rename(&old, &a).unwrap();
        assert_eq!(keepable(&roots, &mut ids), std::slice::from_ref(&a));
        // Another folder in its place: a container still shows the first.
        std::fs::rename(&a, &old).unwrap();
        std::fs::create_dir(&a).unwrap();
        assert!(keepable(&roots, &mut ids).is_empty());
        assert!(keepable(&roots, &mut ids).is_empty());
        // Once no container uses it, it starts afresh.
        assert!(keepable(&[], &mut ids).is_empty());
        assert_eq!(keepable(&roots, &mut ids), [a]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn what_a_batch_tells_the_guest_and_the_lease() {
        let dir = std::env::temp_dir().join(format!("kiri-watch-batch-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("s")).unwrap();
        let d = dir.display().to_string();
        let (s, f, g) = (format!("{d}/s"), format!("{d}/f"), format!("{d}/g"));
        std::fs::write(&f, "x").unwrap();
        let roots = [root(&d, false, 0)];
        // As another source would spell it: case doesn't count.
        let kept = [d.to_uppercase()];
        let mut k = Known::new();
        k.check(&s, 0);
        k.check(&f, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        // Named with nothing Linux reports (a folder's times): expired only.
        let b = lines(vec![(s.clone(), 0x1000)], &rx, &roots, &kept, &mut k);
        assert_eq!(b.lines, [format!("S\t/mnt/mac{s}")]);
        assert!(!b.lost && !b.volumes && !b.linked && !b.replaced);
        // Events already waiting join the batch.
        std::fs::write(&f, "yy").unwrap();
        tx.send(vec![(f.clone(), 0x1000)]).unwrap();
        let b = lines(Vec::new(), &rx, &roots, &kept, &mut k);
        // Written in place: its folder didn't change.
        assert_eq!(b.lines, [format!("M\t/mnt/mac{f}")]);
        // A second name for a file: a write through one is named by it only.
        std::fs::hard_link(&f, &g).unwrap();
        let b = lines(vec![(g.clone(), flag::CREATED)], &rx, &roots, &kept, &mut k);
        assert!(b.linked && b.lines.contains(&format!("C\t/mnt/mac{g}")));
        // Written through one of its names again: nothing new.
        std::fs::write(&g, "zzz").unwrap();
        let b = lines(vec![(g.clone(), 0x1000)], &rx, &roots, &kept, &mut k);
        assert!(!b.linked && b.lines == [format!("M\t/mnt/mac{g}")]);
        // `ln -f` over a known file: an M for the name, and an S for its
        // folder.
        let h = format!("{d}/h");
        std::fs::write(&h, "h").unwrap();
        k.check(&h, 0);
        std::fs::remove_file(&h).unwrap();
        std::fs::hard_link(&f, &h).unwrap();
        let b = lines(vec![(h.clone(), flag::REMOVED | flag::CREATED)], &rx, &roots, &kept, &mut k);
        assert!(b.linked && b.lines == [format!("M\t/mnt/mac{h}"), format!("S\t/mnt/mac{h}")]);
        // An editor's save, a new file renamed onto a known one: the same,
        // with one link.
        let (e, swp) = (format!("{d}/e"), format!("{d}/.e.swp"));
        std::fs::write(&e, "e").unwrap();
        k.check(&e, 0);
        std::fs::write(&swp, "ee").unwrap();
        std::fs::rename(&swp, &e).unwrap();
        let b = lines(vec![(e.clone(), flag::RENAMED)], &rx, &roots, &kept, &mut k);
        assert!(!b.linked && b.lines == [format!("M\t/mnt/mac{e}"), format!("S\t/mnt/mac{e}")]);
        // A name made outside the bind sources for a file inside, when
        // FSEvents names the file.
        let (o, out) = (format!("{d}/o"), dir.with_extension("out"));
        std::fs::write(&o, "o").unwrap();
        k.check(&o, 0);
        std::fs::create_dir_all(&out).unwrap();
        std::fs::hard_link(&o, out.join("o")).unwrap();
        let b = lines(vec![(o.clone(), 0x400)], &rx, &roots, &kept, &mut k);
        assert!(b.linked && b.lines == [format!("A\t/mnt/mac{o}")]);
        // ... and when it names only the file's folder, as it does.
        let p = format!("{s}/p");
        std::fs::write(&p, "p").unwrap();
        k.check(&p, 0);
        let b = lines(vec![(s.clone(), flag::INODE_META_MOD)], &rx, &roots, &kept, &mut k);
        assert!(!b.linked && b.lines == [format!("S\t/mnt/mac{s}")]);
        std::fs::hard_link(&p, out.join("p")).unwrap();
        // Not looked at where nothing is kept.
        let b = lines(vec![(s.clone(), flag::INODE_META_MOD)], &rx, &roots, &[format!("{s}x")], &mut k);
        assert!(!b.linked);
        let b = lines(vec![(s.clone(), flag::INODE_META_MOD)], &rx, &roots, &kept, &mut k);
        assert!(b.linked && b.lines == [format!("S\t/mnt/mac{s}")]);
        // Once seen, not again (a folder's times set by `touch`, `tar x`).
        let b = lines(vec![(s.clone(), flag::INODE_META_MOD)], &rx, &roots, &kept, &mut k);
        assert!(!b.linked);
        // Linked again with as many links as when last seen.
        std::fs::remove_file(out.join("p")).unwrap();
        std::fs::hard_link(&p, out.join("p2")).unwrap();
        let b = lines(vec![(s.clone(), flag::INODE_META_MOD)], &rx, &roots, &kept, &mut k);
        assert!(b.linked);
        // Again, in a batch that already ends everything kept: seen all
        // the same.
        std::fs::remove_file(out.join("p2")).unwrap();
        std::fs::hard_link(&p, out.join("p")).unwrap();
        let (r, r2) = (format!("{d}/r"), format!("{d}/r2"));
        std::fs::write(&r, "r").unwrap();
        k.check(&r, 0);
        std::fs::hard_link(&r, &r2).unwrap();
        let b = lines(vec![(r2.clone(), flag::CREATED), (s.clone(), flag::INODE_META_MOD)], &rx, &roots, &kept, &mut k);
        assert!(b.linked);
        let b = lines(vec![(s.clone(), flag::INODE_META_MOD)], &rx, &roots, &kept, &mut k);
        assert!(!b.linked);
        // Links last changed before the source began to be watched: never
        // kept with one.
        std::fs::hard_link(&p, out.join("p3")).unwrap();
        k.sync(&roots);
        for (_, t) in &mut k.starts {
            *t += std::time::Duration::from_secs(3600);
        }
        let b = lines(vec![(s.clone(), flag::INODE_META_MOD)], &rx, &roots, &kept, &mut k);
        assert!(!b.linked);
        k.starts.clear();
        let mut budget = super::MAX_LINK_CHECK;
        assert!(k.linked_in(&s, &mut budget) && !k.linked_in(&s, &mut budget));
        // Past the batch's budget, a link is assumed.
        assert!(k.linked_in(&s, &mut 0));
        // Nothing is kept under a name beyond ASCII: not looked at.
        let q = dir.join("é");
        std::fs::create_dir(&q).unwrap();
        std::fs::write(q.join("q"), "q").unwrap();
        std::fs::hard_link(q.join("q"), out.join("q")).unwrap();
        let mut budget = super::MAX_LINK_CHECK;
        assert!(!k.linked_in(&q.display().to_string(), &mut budget) && budget == super::MAX_LINK_CHECK);
        std::fs::remove_dir_all(&out).unwrap();
        // A folder never seen, renamed away and another made in its place in
        // one go: only C for the name, so the guest must forget what it kept.
        let (u, u2) = (format!("{d}/u"), format!("{d}/u2"));
        std::fs::create_dir(&u).unwrap();
        std::fs::rename(&u, &u2).unwrap();
        std::fs::create_dir(&u).unwrap();
        let b = lines(vec![(u.clone(), flag::RENAMED | flag::CREATED)], &rx, &roots, &kept, &mut k);
        assert!(b.replaced && b.lines == [format!("C\t/mnt/mac{u}")]);
        // A folder made where there was none: nothing to forget.
        let n = format!("{d}/n");
        std::fs::create_dir(&n).unwrap();
        let b = lines(vec![(n.clone(), flag::CREATED)], &rx, &roots, &kept, &mut k);
        assert!(!b.replaced && b.lines == [format!("C\t/mnt/mac{n}")]);
        // Changes lost under the tree, a volume mounted elsewhere.
        let b = lines(vec![(d.clone(), flag::MUST_SCAN_SUB_DIRS), ("/Volumes/x".into(), flag::MOUNT)], &rx, &roots, &kept, &mut k);
        assert!(b.lost && b.volumes);
        assert!(!b.lines.iter().any(|l| l.starts_with('S') || l.contains("/Volumes/x")));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
