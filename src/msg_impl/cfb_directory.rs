//! A bounded, single-walk index over an already validated in-memory CFB
//! directory, plus sequential stream readers over the validated FAT and
//! MiniFAT chains.
//!
//! `open_guarded` still runs `cfb`'s full open-time validation (header, FAT,
//! DIFAT, directory tree ordering, and duplicate-pointee alias rejection)
//! before this index is built. The index exists because `cfb 0.14` exposes no
//! stream-by-directory-entry handle: every `entry`/`open_stream` lookup walks
//! sibling trees from the root, which is quadratic for the message's
//! recipient/attachment loops on an unbalanced sibling spine. Building the
//! index once turns every later lookup into a bounded binary search and every
//! stream read into a sequential chain walk over the same in-memory bytes,
//! without weakening the open-time checks or the caller's read budget.

#[cfg(test)]
use std::cell::Cell;
use std::cmp::Ordering;
use std::io;
use std::sync::OnceLock;

use super::{
    CFB_DIFAT_SECTOR, CFB_END_OF_CHAIN, CFB_FAT_SECTOR, CFB_FREE_SECTOR, CFB_HEADER_LEN, CFB_MAGIC,
    CFB_MAX_REGULAR_SECTOR, HEADER_BYTE_ORDER, HEADER_DIFAT, HEADER_DIFAT_ENTRIES,
    HEADER_FIRST_DIR_SECTOR, HEADER_FIRST_MINIFAT_SECTOR, HEADER_MAJOR_VERSION,
    HEADER_NUM_FAT_SECTORS, HEADER_SECTOR_SHIFT, MAX_DIRECTORY_ENTRIES, MsgError, le16, le32,
    read_fat_sector_ids, sector_offset,
};

/// The root directory entry's stream id, matching [MS-CFB] 2.6.4.
pub(super) const ROOT: NodeId = 0;

pub(super) type NodeId = usize;

const DIR_ENTRY_LEN: usize = 128;
const MINI_SECTOR_LEN: usize = 64;
const MINI_STREAM_CUTOFF: u64 = 4096;

const NO_STREAM: u32 = 0xFFFF_FFFF;
const OBJECT_TYPE_STORAGE: u8 = 1;
const OBJECT_TYPE_STREAM: u8 = 2;
const OBJECT_TYPE_ROOT: u8 = 5;

#[cfg(test)]
thread_local! {
    // Deterministic work evidence for the scaling regression test: counts
    // actual name comparisons performed by indexed child lookups.
    static NAME_COMPARISONS: Cell<usize> = const { Cell::new(0) };
}

/// One reachable directory entry. Storage nodes keep their children in a
/// name-sorted list so lookup is a binary search instead of a tree walk.
struct DirectoryNode {
    name: String,
    kind: NodeKind,
}

enum NodeKind {
    Stream { start_sector: u32, len: u64 },
    Storage { children: Vec<NodeId> },
}

/// The single-walk directory index for one validated in-memory CFB container.
pub(super) struct DirectoryIndex<'a> {
    bytes: &'a [u8],
    sector_size: usize,
    total_sectors: u32,
    fat: Vec<u32>,
    minifat: Vec<u32>,
    mini_stream_start_sector: u32,
    mini_stream_len: u64,
    mini_stream_sectors: OnceLock<Vec<u32>>,
    nodes: Vec<DirectoryNode>,
}

impl<'a> DirectoryIndex<'a> {
    /// Build the index from the container bytes. `open_guarded` must already
    /// have validated the container; this walk enforces the same
    /// `MAX_DIRECTORY_ENTRIES` bound defensively.
    pub(super) fn build(bytes: &'a [u8]) -> Result<Self, MsgError> {
        let header = bytes.get(..CFB_HEADER_LEN).ok_or(MsgError::NotMsg)?;
        if header.get(..8) != Some(CFB_MAGIC.as_slice()) {
            return Err(MsgError::NotMsg);
        }
        let major = le16(header, HEADER_MAJOR_VERSION).ok_or(MsgError::NotMsg)?;
        let byte_order = le16(header, HEADER_BYTE_ORDER).ok_or(MsgError::NotMsg)?;
        let sector_shift = le16(header, HEADER_SECTOR_SHIFT).ok_or(MsgError::NotMsg)?;
        let expected_shift = match major {
            3 => 9,
            4 => 12,
            _ => return Err(MsgError::NotMsg),
        };
        if byte_order != 0xFFFE || sector_shift != expected_shift {
            return Err(MsgError::NotMsg);
        }
        let sector_size = 1usize << sector_shift;
        let stream_len_mask = if major == 3 {
            u64::from(u32::MAX)
        } else {
            u64::MAX
        };
        let entries_per_sector = sector_size / DIR_ENTRY_LEN;
        let entries_per_fat_sector = sector_size / 4;
        let total_sectors = bytes.len().div_ceil(sector_size).saturating_sub(1);
        if total_sectors == 0 {
            return Err(MsgError::NotMsg);
        }
        let total_sectors = u32::try_from(total_sectors).map_err(|_| {
            container_error("the container's sector count does not fit in a CFB sector id")
        })?;
        let total_sectors_u64 = u64::from(total_sectors);

        let mut reader = io::Cursor::new(bytes);
        let (_, difat_sector_ids) = read_fat_sector_ids(
            &mut reader,
            header,
            total_sectors_u64,
            sector_size,
            entries_per_fat_sector,
        )?;
        // Reconstruct cfb's effective DIFAT, not just the NUMFAT entries the
        // pre-open guard walks. Permissive open reads every header slot and
        // every entry in the validated DIFAT chain, then trims zero padding
        // beyond the declared count and trailing free slots.
        let mut fat_sector_ids = Vec::new();
        for slot in 0..HEADER_DIFAT_ENTRIES {
            fat_sector_ids.push(le32(header, HEADER_DIFAT + slot * 4).ok_or(MsgError::NotMsg)?);
        }
        for &difat_sector in &difat_sector_ids {
            let sector = sector_bytes(bytes, difat_sector, sector_size, total_sectors)
                .map_err(MsgError::Container)?;
            for slot in 0..entries_per_fat_sector - 1 {
                fat_sector_ids.push(
                    le32(sector, slot * 4)
                        .ok_or_else(|| container_error("the DIFAT sector is truncated"))?,
                );
            }
        }
        let declared_fat_sectors =
            le32(header, HEADER_NUM_FAT_SECTORS).ok_or(MsgError::NotMsg)? as usize;
        while fat_sector_ids.len() > HEADER_DIFAT_ENTRIES
            && fat_sector_ids.len() > declared_fat_sectors
            && fat_sector_ids.last() == Some(&0)
        {
            fat_sector_ids.pop();
        }
        while fat_sector_ids.last() == Some(&CFB_FREE_SECTOR) {
            fat_sector_ids.pop();
        }
        let mut fat = Vec::new();
        fat.try_reserve_exact(
            fat_sector_ids
                .len()
                .checked_mul(entries_per_fat_sector)
                .ok_or_else(|| container_error("the FAT entry count overflows"))?,
        )
        .map_err(|_| container_error("the FAT is too large to allocate"))?;
        for &fat_sector_id in &fat_sector_ids {
            let sector = sector_bytes(bytes, fat_sector_id, sector_size, total_sectors)
                .map_err(MsgError::Container)?;
            for slot in 0..entries_per_fat_sector {
                fat.push(
                    le32(sector, slot * 4)
                        .ok_or_else(|| container_error("the FAT sector is truncated"))?,
                );
            }
        }
        fat.truncate(total_sectors as usize);
        while fat.len() < total_sectors as usize {
            fat.push(CFB_FREE_SECTOR);
        }
        // Match cfb's Allocator::validate, which marks the DIFAT chain and FAT
        // sectors in its FAT copy under permissive validation too.
        for &sector in &difat_sector_ids {
            let Some(entry) = fat.get_mut(sector as usize) else {
                return Err(container_error("a DIFAT sector id is outside the FAT"));
            };
            *entry = CFB_DIFAT_SECTOR;
        }
        for &sector in &fat_sector_ids {
            let Some(entry) = fat.get_mut(sector as usize) else {
                return Err(container_error("a FAT sector id is outside the FAT"));
            };
            *entry = CFB_FAT_SECTOR;
        }

        let first_dir_sector = le32(header, HEADER_FIRST_DIR_SECTOR).ok_or(MsgError::NotMsg)?;
        let dir_sector_ids =
            chain_sector_ids(&fat, first_dir_sector, total_sectors).map_err(MsgError::Container)?;
        let entry_count = dir_sector_ids
            .len()
            .checked_mul(entries_per_sector)
            .ok_or_else(|| container_error("the directory entry count overflows"))?;
        if entry_count > MAX_DIRECTORY_ENTRIES {
            return Err(MsgError::DirectoryTooLarge {
                entries: entry_count,
            });
        }
        if entry_count == 0 {
            return Err(container_error("the directory has no root entry"));
        }

        let root_raw = read_dir_entry(
            bytes,
            &dir_sector_ids,
            entries_per_sector,
            sector_size,
            total_sectors,
            0,
            stream_len_mask,
        )
        .map_err(MsgError::Container)?;
        if root_raw.obj_type != OBJECT_TYPE_ROOT {
            return Err(container_error(
                "the directory root entry has the wrong type",
            ));
        }
        let mini_stream_start_sector = root_raw.start_sector;
        let mini_stream_len = root_raw.stream_len;

        let first_minifat_sector =
            le32(header, HEADER_FIRST_MINIFAT_SECTOR).ok_or(MsgError::NotMsg)?;
        let minifat_sector_ids = chain_sector_ids(&fat, first_minifat_sector, total_sectors)
            .map_err(MsgError::Container)?;
        let mut minifat = Vec::new();
        minifat
            .try_reserve_exact(
                minifat_sector_ids
                    .len()
                    .checked_mul(entries_per_fat_sector)
                    .ok_or_else(|| container_error("the MiniFAT entry count overflows"))?,
            )
            .map_err(|_| container_error("the MiniFAT is too large to allocate"))?;
        for &minifat_sector_id in &minifat_sector_ids {
            let sector = sector_bytes(bytes, minifat_sector_id, sector_size, total_sectors)
                .map_err(MsgError::Container)?;
            for slot in 0..entries_per_fat_sector {
                minifat.push(
                    le32(sector, slot * 4)
                        .ok_or_else(|| container_error("the MiniFAT sector is truncated"))?,
                );
            }
        }
        while minifat.last() == Some(&CFB_FREE_SECTOR) {
            minifat.pop();
        }
        let root_mini_sectors = mini_stream_len / MINI_SECTOR_LEN as u64;
        if root_mini_sectors < minifat.len() as u64 {
            minifat.truncate(root_mini_sectors as usize);
        }

        let mut nodes = Vec::with_capacity(entry_count);
        nodes.push(DirectoryNode {
            name: root_raw.name,
            kind: NodeKind::Storage {
                children: Vec::new(),
            },
        });
        let mut visited = vec![false; entry_count];
        visited[0] = true;
        let mut pending: Vec<(NodeId, u32)> = Vec::new();
        if root_raw.child != NO_STREAM {
            pending.push((ROOT, root_raw.child));
        }
        let mut stack = Vec::new();
        while let Some((parent, start_child)) = pending.pop() {
            let mut children = Vec::new();
            stack.push(start_child);
            while let Some(index) = stack.pop() {
                let entry_index = index as usize;
                if entry_index >= entry_count {
                    return Err(container_error(
                        "a directory entry points past the end of the directory",
                    ));
                }
                if visited[entry_index] {
                    return Err(container_error("the directory tree contains a loop"));
                }
                visited[entry_index] = true;
                let raw = read_dir_entry(
                    bytes,
                    &dir_sector_ids,
                    entries_per_sector,
                    sector_size,
                    total_sectors,
                    entry_index,
                    stream_len_mask,
                )
                .map_err(MsgError::Container)?;
                let is_storage = match raw.obj_type {
                    OBJECT_TYPE_STREAM => false,
                    OBJECT_TYPE_STORAGE => true,
                    _ => {
                        return Err(container_error(
                            "a reachable directory entry is neither a stream nor a storage",
                        ));
                    }
                };
                let node_id = nodes.len();
                let kind = if is_storage {
                    NodeKind::Storage {
                        children: Vec::new(),
                    }
                } else {
                    NodeKind::Stream {
                        start_sector: raw.start_sector,
                        len: raw.stream_len,
                    }
                };
                nodes.push(DirectoryNode {
                    name: raw.name,
                    kind,
                });
                children.push(node_id);
                if raw.left != NO_STREAM {
                    stack.push(raw.left);
                }
                if raw.right != NO_STREAM {
                    stack.push(raw.right);
                }
                if is_storage && raw.child != NO_STREAM {
                    pending.push((node_id, raw.child));
                }
            }
            children.sort_by(|&left, &right| compare_names(&nodes[left].name, &nodes[right].name));
            match &mut nodes[parent].kind {
                NodeKind::Storage { children: slot } => *slot = children,
                NodeKind::Stream { .. } => {
                    return Err(container_error(
                        "a directory stream entry carries child entries",
                    ));
                }
            }
        }

        Ok(Self {
            bytes,
            sector_size,
            total_sectors,
            fat,
            minifat,
            mini_stream_start_sector,
            mini_stream_len,
            mini_stream_sectors: OnceLock::new(),
            nodes,
        })
    }

    pub(super) fn root_children(&self) -> &[NodeId] {
        self.children(ROOT)
    }

    fn children(&self, storage: NodeId) -> &[NodeId] {
        match self.nodes.get(storage).map(|node| &node.kind) {
            Some(NodeKind::Storage { children }) => children,
            _ => &[],
        }
    }

    pub(super) fn node_name(&self, id: NodeId) -> &str {
        &self.nodes[id].name
    }

    pub(super) fn is_stream(&self, id: NodeId) -> bool {
        matches!(self.nodes[id].kind, NodeKind::Stream { .. })
    }

    pub(super) fn stream_len(&self, id: NodeId) -> Option<u64> {
        match self.nodes[id].kind {
            NodeKind::Stream { len, .. } => Some(len),
            NodeKind::Storage { .. } => None,
        }
    }

    /// Find a direct child of `storage` by name. Every production query is
    /// ASCII, so this uses CFB's shortlex, case-insensitive ASCII ordering.
    /// Non-ASCII entries need only deterministic ordering here: the guarded
    /// open has already applied `cfb`'s full Unicode name validation.
    pub(super) fn find_child(&self, storage: NodeId, name: &str) -> Option<NodeId> {
        let children = self.children(storage);
        children
            .binary_search_by(|&id| {
                #[cfg(test)]
                note_name_comparison();
                compare_names(&self.nodes[id].name, name)
            })
            .ok()
            .map(|position| children[position])
    }

    /// The path label used in stream error messages, matching this reader's
    /// prior `name` / `"{storage}/{name}"` arguments.
    pub(super) fn stream_path(&self, storage: Option<NodeId>, name: &str) -> String {
        match storage {
            Some(storage) => format!("{}/{}", self.nodes[storage].name, name),
            None => name.to_string(),
        }
    }

    pub(super) fn stream_reader(&self, id: NodeId) -> Option<IndexedStreamReader<'_>> {
        let NodeKind::Stream { start_sector, len } = self.nodes[id].kind else {
            return None;
        };
        let mode = if len < MINI_STREAM_CUTOFF {
            StreamMode::Mini
        } else {
            StreamMode::Regular
        };
        Some(IndexedStreamReader {
            bytes: self.bytes,
            fat: &self.fat,
            minifat: &self.minifat,
            mini_stream_start_sector: self.mini_stream_start_sector,
            mini_stream_len: self.mini_stream_len,
            mini_stream_sectors: &self.mini_stream_sectors,
            sector_size: self.sector_size,
            total_sectors: self.total_sectors,
            len,
            pos: 0,
            loaded_sector: start_sector,
            loaded_index: 0,
            steps: 0,
            validated: false,
            mode,
        })
    }
}

/// Sequential stream reader over one indexed stream's validated chain. The
/// chain is validated on the first actual read, after the caller has applied
/// its ceiling and budget checks, matching `cfb`'s `Stream` read order.
pub(super) struct IndexedStreamReader<'a> {
    bytes: &'a [u8],
    fat: &'a [u32],
    minifat: &'a [u32],
    mini_stream_start_sector: u32,
    mini_stream_len: u64,
    mini_stream_sectors: &'a OnceLock<Vec<u32>>,
    sector_size: usize,
    total_sectors: u32,
    len: u64,
    pos: u64,
    loaded_sector: u32,
    loaded_index: u64,
    steps: usize,
    validated: bool,
    mode: StreamMode,
}

enum StreamMode {
    Regular,
    Mini,
}

impl IndexedStreamReader<'_> {
    pub(super) fn len(&self) -> u64 {
        self.len
    }

    fn validate_chain(&mut self) -> io::Result<()> {
        if self.validated || self.len == 0 {
            self.validated = true;
            return Ok(());
        }
        self.validated = true;
        let first = self.loaded_sector;
        let mut current = first;
        let mut steps = 0usize;
        let limit = match self.mode {
            StreamMode::Regular => self.fat.len(),
            StreamMode::Mini => self.minifat.len(),
        };
        while current != CFB_END_OF_CHAIN {
            steps += 1;
            if steps > limit {
                return Err(invalid_data("stream chain contains a cycle"));
            }
            let next = match self.mode {
                StreamMode::Regular => self.fat_next(current)?,
                StreamMode::Mini => self.minifat_next(current)?,
            };
            if next == first {
                return Err(invalid_data(format!(
                    "stream chain contained duplicate sector id {next}"
                )));
            }
            current = next;
        }
        if matches!(self.mode, StreamMode::Mini)
            && self.mini_stream_len > 0
            && self.mini_stream_sectors.get().is_none()
        {
            // cfb validates the stream's mini chain first, then opens the
            // root chain when the first mini sector is actually read. Cache
            // that chain so later streams do not repeat the walk.
            let sectors =
                chain_sector_ids(self.fat, self.mini_stream_start_sector, self.total_sectors)?;
            let _ = self.mini_stream_sectors.set(sectors);
        }
        Ok(())
    }

    fn fat_next(&self, sector: u32) -> io::Result<u32> {
        let index = sector as usize;
        let Some(&next) = self.fat.get(index) else {
            return Err(invalid_data(format!(
                "Found reference to sector {}, but FAT has only {} entries",
                index,
                self.fat.len()
            )));
        };
        if next != CFB_END_OF_CHAIN
            && (next > CFB_MAX_REGULAR_SECTOR || next as usize >= self.fat.len())
        {
            return Err(invalid_data(format!("next_id ({next}) is invalid")));
        }
        Ok(next)
    }

    fn minifat_next(&self, mini_sector: u32) -> io::Result<u32> {
        let index = mini_sector as usize;
        let Some(&next) = self.minifat.get(index) else {
            return Err(invalid_data(format!(
                "Found reference to mini sector {}, but MiniFAT has only {} entries",
                index,
                self.minifat.len()
            )));
        };
        if next != CFB_END_OF_CHAIN
            && (next > CFB_MAX_REGULAR_SECTOR || next as usize >= self.minifat.len())
        {
            return Err(invalid_data(format!("next_id ({next}) is invalid")));
        }
        Ok(next)
    }

    fn advance_chain(&mut self, target_index: u64) -> io::Result<()> {
        while self.loaded_index < target_index {
            let next = match self.mode {
                StreamMode::Regular => self.fat_next(self.loaded_sector)?,
                StreamMode::Mini => self.minifat_next(self.loaded_sector)?,
            };
            if next == CFB_END_OF_CHAIN {
                return Err(invalid_data(
                    "the stream chain ended before its declared length",
                ));
            }
            self.loaded_sector = next;
            self.loaded_index += 1;
            self.steps += 1;
            let limit = match self.mode {
                StreamMode::Regular => self.fat.len(),
                StreamMode::Mini => self.minifat.len(),
            };
            if self.steps > limit {
                return Err(invalid_data("stream chain contains a cycle"));
            }
        }
        Ok(())
    }

    fn read_regular(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let sector_size = self.sector_size as u64;
        let sector_index = self.pos / sector_size;
        self.advance_chain(sector_index)?;
        let offset = (self.pos % sector_size) as usize;
        let sector = sector_bytes(
            self.bytes,
            self.loaded_sector,
            self.sector_size,
            self.total_sectors,
        )?;
        if offset >= sector.len() {
            return Err(invalid_data(
                "the stream sector is shorter than its declared length",
            ));
        }
        let remaining = self.len - self.pos;
        let max_len = buf
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let available = max_len.min(sector.len() - offset);
        buf[..available].copy_from_slice(&sector[offset..offset + available]);
        self.pos += available as u64;
        Ok(available)
    }

    fn read_mini(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mini_sector = self.pos / MINI_SECTOR_LEN as u64;
        self.advance_chain(mini_sector)?;
        if self.loaded_sector > CFB_MAX_REGULAR_SECTOR {
            return Err(invalid_data("invalid mini sector id"));
        }
        let mini_start = u64::from(self.loaded_sector)
            .checked_mul(MINI_SECTOR_LEN as u64)
            .ok_or_else(|| invalid_data("mini sector offset overflows"))?;
        let root_sector_index = (mini_start / self.sector_size as u64) as usize;
        let offset_in_mini = (self.pos % MINI_SECTOR_LEN as u64) as usize;
        let root_offset = (mini_start % self.sector_size as u64) as usize + offset_in_mini;
        let root_sector = *self
            .mini_stream_sectors
            .get()
            .and_then(|sectors| sectors.get(root_sector_index))
            .ok_or_else(|| invalid_data("invalid sector id"))?;
        let sector = sector_bytes(
            self.bytes,
            root_sector,
            self.sector_size,
            self.total_sectors,
        )?;
        if root_offset >= sector.len() {
            return Err(invalid_data(
                "the mini stream sector is shorter than its declared length",
            ));
        }
        let remaining = self.len - self.pos;
        let max_len = buf
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let available = max_len
            .min(MINI_SECTOR_LEN - offset_in_mini)
            .min(sector.len() - root_offset);
        buf[..available].copy_from_slice(&sector[root_offset..root_offset + available]);
        self.pos += available as u64;
        Ok(available)
    }
}

impl io::Read for IndexedStreamReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len || buf.is_empty() {
            return Ok(0);
        }
        self.validate_chain()?;
        match self.mode {
            StreamMode::Regular => self.read_regular(buf),
            StreamMode::Mini => self.read_mini(buf),
        }
    }
}

struct RawDirEntry {
    name: String,
    obj_type: u8,
    left: u32,
    right: u32,
    child: u32,
    start_sector: u32,
    stream_len: u64,
}

fn read_dir_entry(
    bytes: &[u8],
    dir_sector_ids: &[u32],
    entries_per_sector: usize,
    sector_size: usize,
    total_sectors: u32,
    entry_index: usize,
    stream_len_mask: u64,
) -> io::Result<RawDirEntry> {
    let sector_id = *dir_sector_ids
        .get(entry_index / entries_per_sector)
        .ok_or_else(|| invalid_data("directory entry index is past the directory chain"))?;
    let sector = sector_bytes(bytes, sector_id, sector_size, total_sectors)?;
    let slot_offset = (entry_index % entries_per_sector) * DIR_ENTRY_LEN;
    let entry = sector
        .get(slot_offset..slot_offset + DIR_ENTRY_LEN)
        .ok_or_else(|| invalid_data("directory sector is truncated"))?;
    let name_len =
        le16(entry, 64).ok_or_else(|| invalid_data("directory entry name length is truncated"))?;
    if name_len > DIR_ENTRY_LEN as u16 / 2 || name_len % 2 != 0 {
        return Err(invalid_data(format!(
            "Malformed directory entry (name length too large or odd: {name_len})"
        )));
    }
    let name_chars = if name_len > 0 {
        (name_len / 2 - 1) as usize
    } else {
        0
    };
    let mut units = [0u16; 32];
    for (position, unit) in units.iter_mut().take(name_chars).enumerate() {
        *unit = le16(entry, position * 2)
            .ok_or_else(|| invalid_data("directory entry name is truncated"))?;
    }
    let name = String::from_utf16(&units[..name_chars])
        .map_err(|_| invalid_data("Malformed directory entry (name not valid UTF-16)"))?;
    let obj_type = *entry
        .get(66)
        .ok_or_else(|| invalid_data("directory entry type is truncated"))?;
    if !matches!(
        obj_type,
        0 | OBJECT_TYPE_STORAGE | OBJECT_TYPE_STREAM | OBJECT_TYPE_ROOT
    ) {
        return Err(invalid_data(format!(
            "Malformed directory entry (invalid object type: {obj_type})"
        )));
    }
    let left =
        le32(entry, 68).ok_or_else(|| invalid_data("directory entry left sibling is truncated"))?;
    let right = le32(entry, 72)
        .ok_or_else(|| invalid_data("directory entry right sibling is truncated"))?;
    let child =
        le32(entry, 76).ok_or_else(|| invalid_data("directory entry child is truncated"))?;
    let start_sector = le32(entry, 116)
        .ok_or_else(|| invalid_data("directory entry start sector is truncated"))?;
    let stream_len = u64::from_le_bytes(
        entry[120..128]
            .try_into()
            .map_err(|_| invalid_data("directory entry stream length is truncated"))?,
    ) & stream_len_mask;
    Ok(RawDirEntry {
        name,
        obj_type,
        left,
        right,
        child,
        start_sector,
        stream_len,
    })
}

fn compare_names(left: &str, right: &str) -> Ordering {
    if left.is_ascii() && right.is_ascii() {
        return left.len().cmp(&right.len()).then_with(|| {
            left.bytes()
                .map(|byte| byte.to_ascii_uppercase())
                .cmp(right.bytes().map(|byte| byte.to_ascii_uppercase()))
        });
    }
    left.encode_utf16()
        .count()
        .cmp(&right.encode_utf16().count())
        .then_with(|| {
            left.chars()
                .map(cfb_uppercase)
                .cmp(right.chars().map(cfb_uppercase))
        })
}

fn cfb_uppercase(character: char) -> char {
    let mut uppercase = character.to_uppercase();
    match (uppercase.next(), uppercase.next()) {
        (Some(first), None) => first,
        _ => character,
    }
}

/// Follow a regular FAT chain from `start` to `END_OF_CHAIN`, rejecting
/// out-of-range sectors, invalid FAT values, and cycles.
fn chain_sector_ids(fat: &[u32], start: u32, total_sectors: u32) -> io::Result<Vec<u32>> {
    let mut ids = Vec::new();
    let mut current = start;
    let first = start;
    while current != CFB_END_OF_CHAIN {
        if current > CFB_MAX_REGULAR_SECTOR || current >= total_sectors {
            return Err(invalid_data(format!(
                "Found reference to sector {}, but sector count is only {}",
                current, total_sectors
            )));
        }
        if ids.len() >= fat.len() {
            return Err(invalid_data("directory or stream chain contains a cycle"));
        }
        ids.push(current);
        let next = *fat
            .get(current as usize)
            .ok_or_else(|| invalid_data(format!("FAT has no entry for sector {current}")))?;
        if next == CFB_END_OF_CHAIN {
            break;
        }
        if next > CFB_MAX_REGULAR_SECTOR || next >= total_sectors {
            return Err(invalid_data(format!("next_id ({next}) is invalid")));
        }
        if next == first {
            return Err(invalid_data(format!(
                "Chain contained duplicate sector id {next}"
            )));
        }
        current = next;
    }
    Ok(ids)
}

fn sector_bytes(
    bytes: &[u8],
    sector_id: u32,
    sector_size: usize,
    total_sectors: u32,
) -> io::Result<&[u8]> {
    if sector_id > CFB_MAX_REGULAR_SECTOR || sector_id >= total_sectors {
        return Err(invalid_data(format!(
            "Tried to seek to sector {sector_id}, but sector count is only {total_sectors}"
        )));
    }
    let offset = sector_offset(sector_id, sector_size)
        .ok_or_else(|| invalid_data("the sector id overflows the file offset"))?;
    let start = usize::try_from(offset)
        .map_err(|_| invalid_data("the sector offset does not fit the address space"))?;
    if start >= bytes.len() {
        return Err(invalid_data(
            "the sector starts past the end of the container",
        ));
    }
    let end = start.saturating_add(sector_size).min(bytes.len());
    Ok(&bytes[start..end])
}

fn container_error(what: &str) -> MsgError {
    MsgError::Container(io::Error::new(io::ErrorKind::InvalidData, what))
}

fn invalid_data(what: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.into())
}

#[cfg(test)]
fn note_name_comparison() {
    NAME_COMPARISONS.with(|count| count.set(count.get() + 1));
}

#[cfg(test)]
pub(super) fn reset_name_comparisons() {
    NAME_COMPARISONS.with(|count| count.set(0));
}

#[cfg(test)]
pub(super) fn name_comparisons() -> usize {
    NAME_COMPARISONS.with(Cell::get)
}
